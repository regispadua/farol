//! Motor de sessao do controlador para a GUI: conecta, autentica, recebe e
//! decodifica video continuo e envia entrada, numa thread propria (tokio).
//! Tambem cuida dos recursos da sessao: modo privacidade, gravacao `.frec`,
//! chat, arquivos (envio e download da pasta compartilhada do host), troca de
//! monitor e Wake-on-LAN pelo agente.
//!
//! A GUI so troca mensagens com o motor ([`Command`], [`EngineEvent`] e o
//! ultimo quadro em [`FrameSlot`]); nenhum tipo do egui entra aqui, entao o
//! motor e testado sem janela. Os passos de rede sao os mesmos do
//! `farol-client` (registro assinado + TOFU, oferta hibrida X25519+ML-KEM,
//! hole punching opcional, relay, fallback WSS).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use farol_core::crypto::session::SessionCipher;
use farol_core::framing::{LEN_PREFIX, decode_frame, encode_frame, read_len_prefix};
use farol_core::ids::{DeviceId, SessionId};
use farol_core::protocol::{
    Envelope, Message, Permissions, RejectReason, SessionRole, auth_signing_payload,
    hello_ack_signing_payload, session_offer_signing_payload, verify_session_accept,
};
use farol_core::session_proto::{
    CHUNK_DATA_MAX, FileReceiver, InputKind, MonitorInfo, SHARED_FILE_MAX, SessionMessage,
    SharedFile, VideoChunkAssembler, VideoCodec,
};
use tokio::sync::mpsc;

use crate::fase6::Recorder;
use crate::identity_store;

/// Parametros de conexao ja validados.
#[derive(Debug, Clone)]
pub struct ConnectParams {
    /// Servidor de sinalizacao.
    pub server: SocketAddr,
    /// Host a controlar.
    pub target: DeviceId,
    /// Diretorio de dados do cliente (identidade, TOFU).
    pub data_dir: PathBuf,
    /// CA do QUIC.
    pub quic_ca: Option<PathBuf>,
    /// Nome no certificado QUIC.
    pub quic_name: Option<String>,
    /// Modo inseguro explicito (desenvolvimento/TOFU).
    pub insecure: bool,
    /// Fallback WSS (`host[:porta]`).
    pub wss: Option<String>,
    /// CA do WSS.
    pub wss_ca: Option<PathBuf>,
    /// Nome no certificado WSS.
    pub wss_name: Option<String>,
    /// Pula o QUIC direto e usa WSS.
    pub force_wss: bool,
    /// Prazo do QUIC antes do WSS.
    pub quic_timeout: Duration,
    /// Desliga o caminho direto P2P.
    pub no_p2p: bool,
    /// Prazo do hole punching.
    pub p2p_timeout: Duration,
    /// Senha (acesso nao assistido), se ja informada.
    pub password: Option<String>,
    /// Codigo TOTP, se ja informado.
    pub totp: Option<String>,
    /// Codec pedido.
    pub codec: VideoCodec,
    /// Quadros por segundo.
    pub fps: u8,
    /// Taxa alvo.
    pub bitrate_kbps: u32,
    /// Binario OpenH264 da Cisco.
    pub openh264_lib: Option<PathBuf>,
    /// Permissoes pedidas ao host (o host concede no maximo o `--grant`).
    pub permissions: Permissions,
    /// Pedir video (`false` = sessao curta so para Wake-on-LAN).
    pub video: bool,
    /// Monitor do host (`None` = padrao do agente).
    pub monitor: Option<u32>,
    /// Wake-on-LAN pedido ao conectar: MAC e destino opcional.
    pub wake: Option<(String, Option<String>)>,
}

/// Comando da GUI para o motor.
#[derive(Debug, Clone)]
pub enum Command {
    /// Evento de entrada (pixels do quadro recebido).
    Input(InputKind),
    /// Credenciais pedidas pelo host.
    Auth {
        /// Senha.
        password: Option<String>,
        /// Codigo TOTP.
        totp: Option<String>,
    },
    /// Liga (ou renova) e desliga o modo privacidade.
    Privacy {
        /// Ligar/renovar (`true`) ou desligar.
        enabled: bool,
        /// Validade pedida (s).
        lease_secs: u32,
    },
    /// Comeca a gravar a sessao neste arquivo (`.frec`, nao sobrescreve).
    StartRecording(PathBuf),
    /// Para e sela a gravacao.
    StopRecording,
    /// Mensagem de chat.
    Chat(String),
    /// Envia um arquivo local ao host.
    SendFile(PathBuf),
    /// Pede a lista da pasta compartilhada do host.
    ListRemoteFiles,
    /// Baixa um arquivo da pasta compartilhada para `dest_dir`.
    Download {
        /// Nome como listado.
        name: String,
        /// Pasta local.
        dest_dir: PathBuf,
    },
    /// Pede a lista de monitores do host.
    RequestMonitors,
    /// Passa a ver outro monitor.
    SelectMonitor(u32),
    /// Wake-on-LAN pelo host.
    Wake {
        /// MAC.
        mac: String,
        /// Destino `ip[:porta]`.
        target: Option<String>,
    },
    /// Encerrar a sessao.
    Disconnect,
}

/// Caminho efetivo da sessao.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathKind {
    /// QUIC direto entre as pontas.
    Direct,
    /// Relay do servidor por QUIC.
    RelayQuic,
    /// Relay do servidor por QUIC tunelado em WSS.
    RelayWss,
}

impl PathKind {
    /// Rotulo curto para a barra de status.
    pub fn label(self) -> &'static str {
        match self {
            PathKind::Direct => "P2P direto",
            PathKind::RelayQuic => "Relay (QUIC)",
            PathKind::RelayWss => "Relay (WSS)",
        }
    }
}

/// Andamento da gravacao.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordingEvent {
    /// Host avisado e arquivo criado.
    Started {
        /// Arquivo.
        path: PathBuf,
    },
    /// Quadros gravados ate agora.
    Progress {
        /// Quadros.
        frames: u64,
    },
    /// Gravacao selada.
    Stopped {
        /// Arquivo.
        path: PathBuf,
        /// Quadros.
        frames: u64,
        /// Bytes de video.
        bytes: u64,
        /// Duracao (ms).
        duration_ms: u64,
    },
    /// Nao comecou ou falhou.
    Failed(String),
}

/// Andamento de uma transferencia (id local do motor).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferEvent {
    /// Comecou.
    Started {
        /// Id local.
        id: u64,
        /// Nome do arquivo.
        name: String,
        /// Tamanho.
        size: u64,
        /// Envio (`true`) ou download.
        upload: bool,
    },
    /// Bytes confirmados (envio) ou recebidos (download).
    Progress {
        /// Id local.
        id: u64,
        /// Bytes.
        done: u64,
    },
    /// Concluida (`path` = onde o download foi gravado).
    Done {
        /// Id local.
        id: u64,
        /// Arquivo local (download).
        path: Option<PathBuf>,
    },
    /// Falhou.
    Failed {
        /// Id local (0 = antes de comecar).
        id: u64,
        /// Motivo.
        error: String,
    },
}

/// Evento do motor para a GUI.
#[derive(Debug, Clone, PartialEq)]
pub enum EngineEvent {
    /// Etapa em andamento.
    Status(String),
    /// Sessao estabelecida (cifra E2E pronta).
    Connected {
        /// Caminho.
        path: PathKind,
        /// Host.
        peer: String,
        /// Impressao digital da chave do host.
        fingerprint: String,
    },
    /// O host pede senha/TOTP (ou recusou as informadas).
    AuthRequired {
        /// Motivo.
        reason: String,
    },
    /// Acesso liberado (permissoes efetivas).
    AccessGranted {
        /// Permissoes efetivas.
        permissions: Permissions,
    },
    /// Midia aberta no host.
    MediaInfo {
        /// Captura.
        capture: String,
        /// Encoder.
        encoder: String,
        /// Codec.
        codec: VideoCodec,
        /// Motivo do fallback.
        fallback: Option<String>,
    },
    /// Acao negada.
    PermissionDenied(String),
    /// RTT do caminho ativo (ms).
    Rtt(f64),
    /// Estado do modo privacidade aplicado pelo host.
    Privacy {
        /// Ativo?
        enabled: bool,
        /// Tela local coberta.
        screen_hidden: bool,
        /// Entrada local bloqueada.
        input_blocked: bool,
        /// Segundos ate expirar.
        expires_in_secs: u32,
        /// Detalhe do host.
        detail: String,
    },
    /// Gravacao.
    Recording(RecordingEvent),
    /// Mensagem de chat do host.
    Chat {
        /// Remetente.
        sender: String,
        /// Texto.
        text: String,
        /// Horario (Unix, ms).
        timestamp_ms: u64,
    },
    /// Transferencia de arquivo.
    Transfer(TransferEvent),
    /// Lista da pasta compartilhada do host.
    RemoteFiles {
        /// Arquivos.
        files: Vec<SharedFile>,
        /// Observacao do host.
        detail: String,
    },
    /// Monitores do host.
    Monitors(Vec<MonitorInfo>),
    /// Monitor dos quadros recebidos.
    ActiveMonitor(u32),
    /// Resultado do Wake-on-LAN.
    WakeResult {
        /// Enviado?
        sent: bool,
        /// Detalhe.
        detail: String,
    },
    /// Sessao terminou (`error` = motivo, se falhou).
    Ended {
        /// Motivo da falha.
        error: Option<String>,
    },
}

/// Quadro decodificado pronto para a tela.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedImage {
    /// Largura.
    pub width: u32,
    /// Altura.
    pub height: u32,
    /// RGBA 8 bits.
    pub rgba: Vec<u8>,
    /// Codec de origem.
    pub codec: VideoCodec,
}

/// Ultimo quadro e contadores (a GUI pega o mais recente a cada desenho).
#[derive(Debug, Default)]
pub struct FrameSlot {
    /// Quadro novo ainda nao exibido.
    pub latest: Option<DecodedImage>,
    /// Quadros decodificados.
    pub decoded: u64,
    /// Falhas de decodificacao.
    pub errors: u64,
    /// Bytes de video recebidos (codificados).
    pub bytes: u64,
}

/// Funcao para acordar a GUI (pedir redesenho).
pub type Waker = Arc<dyn Fn() + Send + Sync>;

/// Motor em execucao.
pub struct Engine {
    cmd: mpsc::UnboundedSender<Command>,
    events: std::sync::mpsc::Receiver<EngineEvent>,
    /// Ultimo quadro.
    pub frames: Arc<Mutex<FrameSlot>>,
    cancel: Arc<tokio::sync::Notify>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Engine {
    /// Inicia a conexao numa thread propria.
    pub fn start(params: ConnectParams, wake: Waker) -> Self {
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let (ev_tx, ev_rx) = std::sync::mpsc::channel();
        let frames = Arc::new(Mutex::new(FrameSlot::default()));
        let slot = frames.clone();
        let cancel = Arc::new(tokio::sync::Notify::new());
        let cancelled = cancel.clone();
        let thread =
            std::thread::Builder::new()
                .name("farol-gui-sessao".into())
                .spawn(move || {
                    let events = Events {
                        tx: ev_tx,
                        wake: wake.clone(),
                    };
                    let rt = match tokio::runtime::Builder::new_multi_thread()
                        .worker_threads(2)
                        .enable_all()
                        .build()
                    {
                        Ok(rt) => rt,
                        Err(e) => {
                            events.send(EngineEvent::Ended {
                                error: Some(format!("runtime: {e}")),
                            });
                            return;
                        }
                    };
                    let in_session = Arc::new(std::sync::atomic::AtomicBool::new(false));
                    let result = rt.block_on(async {
                    let fut = run(params, cmd_rx, events.clone(), slot, wake, in_session.clone());
                    tokio::pin!(fut);
                    tokio::select! {
                        r = &mut fut => r,
                        _ = cancelled.notified() => {
                            // na sessao, o Disconnect ja enviado encerra em ordem
                            // (sela a gravacao); na conexao, aborta na hora
                            if in_session.load(std::sync::atomic::Ordering::SeqCst) {
                                match tokio::time::timeout(Duration::from_secs(3), &mut fut).await {
                                    Ok(r) => r,
                                    Err(_) => Err(anyhow::anyhow!("cancelado")),
                                }
                            } else {
                                Err(anyhow::anyhow!("cancelado"))
                            }
                        }
                    }
                });
                    events.send(EngineEvent::Ended {
                        error: result.err().map(|e| format!("{e:#}")),
                    });
                    rt.shutdown_timeout(Duration::from_secs(1));
                })
                .expect("thread da sessao");
        Self {
            cmd: cmd_tx,
            events: ev_rx,
            frames,
            cancel,
            thread: Some(thread),
        }
    }

    /// Envia um comando (ignorado se a sessao ja terminou).
    pub fn send(&self, cmd: Command) {
        let _ = self.cmd.send(cmd);
    }

    /// Interrompe ja (inclusive durante a conexao ou a espera do aceite).
    /// Uma gravacao em andamento e selada antes de encerrar.
    pub fn cancel(&self) {
        // pede o encerramento ordenado; se o motor estiver preso na conexao,
        // o cancelamento direto vem logo depois
        let _ = self.cmd.send(Command::Disconnect);
        self.cancel.notify_one();
    }

    /// Eventos pendentes.
    pub fn poll(&self) -> Vec<EngineEvent> {
        self.events.try_iter().collect()
    }

    /// Espera um evento (testes).
    pub fn recv_timeout(&self, t: Duration) -> Option<EngineEvent> {
        self.events.recv_timeout(t).ok()
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        let _ = self.cmd.send(Command::Disconnect);
        self.cancel.notify_one();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

#[derive(Clone)]
struct Events {
    tx: std::sync::mpsc::Sender<EngineEvent>,
    wake: Waker,
}

impl Events {
    fn send(&self, e: EngineEvent) {
        let _ = self.tx.send(e);
        (self.wake)();
    }
    fn status(&self, s: impl Into<String>) {
        self.send(EngineEvent::Status(s.into()));
    }
    fn transfer(&self, t: TransferEvent) {
        self.send(EngineEvent::Transfer(t));
    }
}

/// Texto para a recusa do servidor/host.
pub fn reject_text(reason: &RejectReason) -> &'static str {
    match reason {
        RejectReason::Busy => "host ocupado em outra sessao",
        RejectReason::Denied => {
            "recusado pelo host (o usuario recusou, nao respondeu a tempo ou o host nao aceita sem senha)"
        }
        RejectReason::UnknownDevice => "ID desconhecido ou host desconectado",
        RejectReason::Unauthorized => "este dispositivo nao esta na lista de permitidos do host",
        RejectReason::Version => "versao de protocolo incompativel",
        RejectReason::Timeout => "o host nao respondeu a tempo",
        RejectReason::Locked => "dispositivo bloqueado temporariamente por falhas de autenticacao",
    }
}

async fn read_envelope(recv: &mut quinn::RecvStream) -> Result<Envelope> {
    let mut prefix = [0u8; LEN_PREFIX];
    recv.read_exact(&mut prefix).await?;
    let len = read_len_prefix(prefix);
    if len > farol_core::protocol::MAX_CONTROL_FRAME {
        bail!("frame grande demais: {len} bytes");
    }
    let mut payload = vec![0u8; len];
    recv.read_exact(&mut payload).await?;
    Ok(decode_frame(&payload)?)
}

async fn write_envelope(send: &mut quinn::SendStream, envelope: &Envelope) -> Result<()> {
    send.write_all(&encode_frame(envelope)?).await?;
    Ok(())
}

fn tofu_check(
    data_dir: &Path,
    server: &SocketAddr,
    key: &farol_core::crypto::PublicKey,
) -> Result<()> {
    let dir = data_dir.join("known_servers");
    std::fs::create_dir_all(&dir)?;
    let name = server.to_string().replace([':', '[', ']'], "_");
    let path = dir.join(format!("{name}.key"));
    let current = key.to_string();
    if path.exists() {
        let saved = std::fs::read_to_string(&path)?;
        if saved.trim() != current {
            bail!(
                "a chave do servidor mudou (recebida {}). Se a troca foi intencional, remova {}",
                key.fingerprint(),
                path.display()
            );
        }
        return Ok(());
    }
    std::fs::write(&path, &current)?;
    Ok(())
}

/// Caminhos da sessao: envia pelo direto quando ativo.
#[derive(Clone)]
struct Link {
    server: quinn::Connection,
    direct: Option<quinn::Connection>,
}

impl Link {
    fn sender(&self) -> &quinn::Connection {
        match &self.direct {
            Some(d) if d.close_reason().is_none() => d,
            _ => &self.server,
        }
    }
}

#[derive(Clone)]
struct Sess {
    link: Link,
    device: DeviceId,
    session: SessionId,
    cipher: Arc<SessionCipher>,
}

impl Sess {
    async fn send(&self, msg: &SessionMessage) -> Result<()> {
        let (seq, payload) = self.cipher.encrypt_next(&msg.encode()?)?;
        let env = Envelope::new(Message::Relay {
            session: self.session,
            from: self.device,
            seq,
            payload,
        });
        let (mut s, mut r) = self.link.sender().open_bi().await?;
        write_envelope(&mut s, &env).await?;
        s.finish()?;
        // o host fecha o stream depois de processar: preserva a ordem
        let _ = tokio::time::timeout(Duration::from_secs(2), r.read_to_end(256)).await;
        Ok(())
    }
}

fn quality(p: &ConnectParams) -> SessionMessage {
    SessionMessage::QualityConfig {
        max_fps: p.fps,
        bitrate_kbps: p.bitrate_kbps,
        codec: p.codec,
        frames: 0,
        monitor: p.monitor,
    }
}

/// Renovacao do video continuo (o host encerra sozinho apos 60 s).
const QUALITY_RENEW: Duration = Duration::from_secs(50);
/// Download sem progresso por este tempo falha.
const DOWNLOAD_STALL: Duration = Duration::from_secs(30);
/// Blocos de arquivo em voo no envio.
const UPLOAD_WINDOW: usize = 16;

fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Nome seguro para gravar um arquivo recebido (sem caminho).
pub fn safe_file_name(name: &str) -> String {
    let partes: Vec<&str> = name.split(['/', '\\']).filter(|p| !p.is_empty()).collect();
    let base = partes.last().copied().unwrap_or("");
    let cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_control() || "<>:\"/\\|?*".contains(c) {
                '_'
            } else {
                c
            }
        })
        .collect();
    let cleaned = cleaned.trim().trim_end_matches('.').to_string();
    if cleaned.is_empty() || cleaned == ".." {
        "arquivo".into()
    } else {
        cleaned
    }
}

/// Caminho livre em `dir` para `name` (acrescenta ` (n)` se ja existir).
pub fn unique_path(dir: &Path, name: &str) -> PathBuf {
    let first = dir.join(name);
    if !first.exists() {
        return first;
    }
    let p = Path::new(name);
    let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or(name);
    let ext = p.extension().and_then(|s| s.to_str());
    for n in 1..10_000 {
        let candidate = match ext {
            Some(e) => format!("{stem} ({n}).{e}"),
            None => format!("{stem} ({n})"),
        };
        let path = dir.join(candidate);
        if !path.exists() {
            return path;
        }
    }
    dir.join(format!("{stem}-{}", unix_ms()))
}

/// Download em andamento.
struct Download {
    id: u64,
    name: String,
    dest_dir: PathBuf,
    receiver: Option<FileReceiver>,
    last_progress: Instant,
    reported: u64,
}

async fn run(
    mut p: ConnectParams,
    mut cmd_rx: mpsc::UnboundedReceiver<Command>,
    ev: Events,
    slot: Arc<Mutex<FrameSlot>>,
    wake: Waker,
    in_session: Arc<std::sync::atomic::AtomicBool>,
) -> Result<()> {
    rustls::crypto::ring::default_provider()
        .install_default()
        .ok();
    let (identity, _) = identity_store::load_or_create(&p.data_dir)?;
    let device = identity.public_key().device_id();

    // 1. servidor (QUIC, ou QUIC via WSS)
    ev.status(format!("conectando a {}", p.server));
    let tls = farol_net::tls::QuicTls::from_options(
        p.quic_ca.as_deref(),
        p.quic_name.as_deref(),
        p.server,
        p.insecure,
    )?;
    let endpoint = farol_net::tls::client_endpoint(&tls)?;
    let wss = match p.wss.as_deref() {
        Some(text) => Some((
            farol_wss::parse_wss_target(text)?,
            farol_wss::ClientTls::from_options(
                p.wss_ca.as_deref(),
                p.wss_name.as_deref(),
                text,
                p.insecure,
            )?,
        )),
        None => None,
    };
    let (connection, transport) = farol_wss::connect_with_fallback(
        &endpoint,
        p.server,
        tls.server_name(),
        wss,
        p.force_wss,
        p.quic_timeout,
    )
    .await?;
    let via_wss = matches!(transport, farol_wss::Transport::Wss(_));

    // Fase 5: mantem o registro vivo no servidor durante sessoes longas.
    farol_net::keepalive::spawn(connection.clone());

    // 2. registro assinado
    ev.status("autenticando no servidor");
    let (mut send, mut recv) = connection.open_bi().await?;
    let mut client_nonce = [0u8; 32];
    getrandom::fill(&mut client_nonce).context("nonce")?;
    let hello = Envelope::new(Message::Hello {
        device,
        public_key: identity.public_key(),
        nonce: client_nonce,
    });
    write_envelope(&mut send, &hello).await?;
    let ack = read_envelope(&mut recv).await?;
    ack.validate()?;
    let Message::HelloAck {
        server_key,
        nonce: server_nonce,
        echo,
        signature,
    } = ack.message
    else {
        bail!("resposta inesperada do servidor");
    };
    if echo != client_nonce {
        bail!("servidor ecoou nonce errado");
    }
    server_key
        .verify(
            &hello_ack_signing_payload(
                farol_core::PROTOCOL_VERSION,
                &client_nonce,
                &server_nonce,
                device,
                &identity.public_key(),
            ),
            &signature.to_signature(),
        )
        .context("assinatura do servidor invalida")?;
    tofu_check(&p.data_dir, &p.server, &server_key)?;
    let auth = Envelope::new(Message::Authenticate {
        device,
        signature: identity.sign_bytes(&auth_signing_payload(
            farol_core::PROTOCOL_VERSION,
            &server_nonce,
            &client_nonce,
            device,
            &server_key,
        )),
    });
    write_envelope(&mut send, &auth).await?;
    send.finish()?;
    match read_envelope(&mut recv).await?.message {
        Message::AuthOk { .. } => {}
        Message::Error { message, .. } => bail!("servidor recusou: {message}"),
        other => bail!("resposta inesperada: {other:?}"),
    }

    // 3. oferta de sessao (o host pode pedir aceite ao usuario local)
    ev.status("aguardando o host aceitar a sessao");
    let (mut send, mut recv) = connection.open_bi().await?;
    let session = farol_core::ids::new_session_id();
    let eph = farol_core::crypto::session::EphemeralKeyPair::generate()?;
    let p2p_sock = if p.no_p2p || via_wss || !p.video {
        None
    } else {
        farol_net::p2p::bind().await.ok()
    };
    let candidates = p2p_sock
        .as_ref()
        .map(|s| farol_net::p2p::local_candidates(s, p.server))
        .unwrap_or_default();
    let my_public = identity.public_key();
    let my_ephemeral = eph.public_bytes();
    let my_ml_kem_public = eph.ml_kem_public_bytes();
    // Fase 2: assina a oferta para o host recusar qualquer troca do servidor.
    let signature = identity.sign_bytes(&session_offer_signing_payload(
        farol_core::PROTOCOL_VERSION,
        session,
        device,
        &my_public,
        p.target,
        &my_ephemeral,
        &my_ml_kem_public,
    ));
    write_envelope(
        &mut send,
        &Envelope::new(Message::Connect {
            target: p.target,
            session,
            permissions: p.permissions,
            ephemeral_key: my_ephemeral,
            ml_kem_public_key: my_ml_kem_public.clone(),
            candidates,
            signature,
        }),
    )
    .await?;
    send.finish()?;
    let response = read_envelope(&mut recv).await?;
    response.validate()?;
    let (peer, peer_key, peer_eph, peer_ct, peer_candidates, punch, ready_sig, ready_role) =
        match response.message {
            Message::SessionReady {
                session: s,
                peer,
                peer_key,
                role,
                peer_ephemeral_key,
                peer_ml_kem_ciphertext,
                peer_candidates,
                punch,
                signature,
                ..
            } if s == session => (
                peer,
                peer_key,
                peer_ephemeral_key,
                peer_ml_kem_ciphertext,
                peer_candidates,
                punch,
                signature,
                role,
            ),
            Message::ConnectReject { reason, .. } => bail!("{}", reject_text(&reason)),
            Message::Error { message, .. } => bail!("servidor: {message}"),
            other => bail!("resposta inesperada: {other:?}"),
        };
    // Fase 2: verifica o aceite assinado pelo host antes de derivar a chave.
    if ready_role != SessionRole::Controller {
        bail!("papel inesperado no aceite: {ready_role:?}");
    }
    if peer_key.device_id() != peer {
        bail!("ID do host nao corresponde a chave publica apresentada");
    }
    verify_session_accept(
        farol_core::PROTOCOL_VERSION,
        session,
        device,
        &my_public,
        &my_ephemeral,
        &my_ml_kem_public,
        peer,
        &peer_key,
        &peer_eph,
        &peer_ct,
        &ready_sig,
    )
    .context("assinatura do host invalida")?;
    let shared = eph.decapsulate_ml_kem(&peer_ct)?;
    let cipher = Arc::new(eph.derive_cipher_hybrid(&peer_eph, &shared, &session, true));

    // 4. caminho direto (opcional)
    let direct = match p2p_sock {
        Some(sock) => {
            ev.status("tentando caminho direto (P2P)");
            let cfg = farol_net::p2p::PunchConfig {
                session,
                rendezvous: punch.map(|o| (SocketAddr::new(p.server.ip(), o.port), o.token)),
                peer_candidates: farol_net::p2p::parse_candidates(&peer_candidates),
                timeout: p.p2p_timeout,
            };
            farol_net::p2p::connect_controller(sock, cfg, cipher.p2p_key())
                .await
                .ok()
        }
        None => None,
    };
    let path = match (&direct, via_wss) {
        (Some(_), _) => PathKind::Direct,
        (None, true) => PathKind::RelayWss,
        (None, false) => PathKind::RelayQuic,
    };
    let link = Link {
        server: connection.clone(),
        direct: direct.as_ref().map(|d| d.connection.clone()),
    };
    let sess = Sess {
        link: link.clone(),
        device,
        session,
        cipher: cipher.clone(),
    };
    ev.send(EngineEvent::Connected {
        path,
        peer: peer.to_string(),
        fingerprint: peer_key.fingerprint(),
    });

    // 5. recepcao: um leitor por conexao, envelopes num canal
    let (env_tx, mut env_rx) = mpsc::channel::<Envelope>(256);
    for conn in std::iter::once(link.server.clone()).chain(link.direct.clone()) {
        let env_tx = env_tx.clone();
        tokio::spawn(async move {
            while let Ok((mut s, mut r)) = conn.accept_bi().await {
                let env_tx = env_tx.clone();
                tokio::spawn(async move {
                    if let Ok(env) = read_envelope(&mut r).await {
                        let _ = env_tx.send(env).await;
                    }
                    let _ = s.finish();
                });
            }
        });
    }
    drop(env_tx);

    // envio de entrada em ordem, juntando movimentos
    let (in_tx, mut in_rx) = mpsc::unbounded_channel::<InputKind>();
    {
        let sess = sess.clone();
        tokio::spawn(async move {
            while let Some(first) = in_rx.recv().await {
                let mut batch = vec![first];
                while let Ok(more) = in_rx.try_recv() {
                    batch.push(more);
                }
                for e in crate::input_map::coalesce(batch) {
                    if sess
                        .send(&SessionMessage::InputEvent { event: e })
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            }
        });
    }

    // decodificacao numa thread do SO
    let (dec_tx, dec_rx) = std::sync::mpsc::channel::<(VideoCodec, u32, u32, bool, Vec<u8>)>();
    {
        let slot = slot.clone();
        let lib = p.openh264_lib.clone();
        let wake = wake.clone();
        std::thread::Builder::new()
            .name("farol-gui-decoder".into())
            .spawn(move || decoder_loop(dec_rx, slot, lib, wake))?;
    }

    // 6. credenciais ou video/wake
    let mut authed = false;
    let has_creds = p.password.is_some() || p.totp.is_some();
    let mut wake_sent = false;
    if has_creds {
        ev.status("enviando credenciais ao host");
        sess.send(&SessionMessage::AccessAuth {
            password: p.password.clone(),
            totp: p.totp.clone(),
        })
        .await?;
    } else {
        if p.video {
            sess.send(&quality(&p)).await?;
        }
        if let Some((mac, target)) = p.wake.clone() {
            wake_sent = true;
            sess.send(&SessionMessage::WakeOnLan { mac, target })
                .await?;
        }
    }
    let mut streaming = p.video && !has_creds;
    let mut got_video = false;
    let mut last_quality = Instant::now();
    let mut assembler = VideoChunkAssembler::default();
    let mut tick = tokio::time::interval(Duration::from_secs(1));

    // recursos da sessao
    let mut last_media_json: Option<String> = None;
    let mut recorder: Option<Recorder> = None;
    let mut record_pending: Option<PathBuf> = None;
    let mut await_keyframe = false;
    let mut rec_reported = 0u64;
    let mut uploads: HashMap<u64, mpsc::UnboundedSender<u64>> = HashMap::new();
    let mut download: Option<Download> = None;
    let mut active_monitor: Option<u32> = None;
    let mut next_id = 1u64;
    in_session.store(true, std::sync::atomic::Ordering::SeqCst);

    let result: Result<()> = loop {
        tokio::select! {
            env = env_rx.recv() => {
                let Some(env) = env else { break Err(anyhow::anyhow!("conexao encerrada")); };
                let Message::Relay { session: s, seq, payload, .. } = env.message else { continue };
                if s != session { continue; }
                let Ok(pt) = cipher.decrypt(seq, &payload) else { continue };
                let Ok(msg) = SessionMessage::decode(&pt) else { continue };
                match msg {
                    SessionMessage::AccessResult { granted: true, permissions, .. } => {
                        authed = true;
                        ev.send(EngineEvent::AccessGranted { permissions });
                        if !streaming && p.video {
                            streaming = true;
                            last_quality = Instant::now();
                            sess.send(&quality(&p)).await?;
                        }
                        if !wake_sent && let Some((mac, target)) = p.wake.clone() {
                            wake_sent = true;
                            sess.send(&SessionMessage::WakeOnLan { mac, target }).await?;
                        }
                    }
                    SessionMessage::AccessResult { granted: false, reason, .. } => {
                        ev.send(EngineEvent::AuthRequired { reason });
                    }
                    SessionMessage::PermissionDenied { action } => {
                        let a = format!("{action:?}").to_lowercase();
                        if a == "view" && !got_video && !authed {
                            streaming = false;
                            ev.send(EngineEvent::AuthRequired {
                                reason: "o host exige senha/TOTP (acesso nao assistido)".into(),
                            });
                            continue;
                        }
                        match a.as_str() {
                            "record" if record_pending.take().is_some() => {
                                ev.send(EngineEvent::Recording(RecordingEvent::Failed(
                                    "o host nao concedeu a permissao de gravacao (record)".into(),
                                )));
                            }
                            "files" => {
                                // encerra os envios (a tarefa reporta a falha)
                                uploads.clear();
                                if let Some(d) = download.take() {
                                    ev.transfer(TransferEvent::Failed {
                                        id: d.id,
                                        error: "o host nao concedeu a permissao de arquivos (files)".into(),
                                    });
                                }
                            }
                            "wake" if !p.video => {
                                ev.send(EngineEvent::WakeResult {
                                    sent: false,
                                    detail: "o host nao concedeu a permissao wake".into(),
                                });
                                break Ok(());
                            }
                            _ => {}
                        }
                        ev.send(EngineEvent::PermissionDenied(a));
                    }
                    m @ SessionMessage::MediaInfo { .. } => {
                        last_media_json = serde_json::to_string(&m).ok();
                        if let (Some(r), Some(json)) = (recorder.as_mut(), last_media_json.as_deref())
                            && let Err(e) = r.media_info(json)
                        {
                            fail_recording(&mut recorder, &identity, &ev, &sess, format!("{e:#}")).await;
                        }
                        if let SessionMessage::MediaInfo { capture, encoder, codec, fallback, .. } = m {
                            ev.send(EngineEvent::MediaInfo { capture, encoder, codec, fallback });
                        }
                    }
                    m @ SessionMessage::VideoChunk { .. } => {
                        if let Some(SessionMessage::VideoFrame { monitor_id, width, height, codec, keyframe, data }) = assembler.push(m) {
                            got_video = true;
                            if active_monitor != Some(monitor_id) {
                                active_monitor = Some(monitor_id);
                                ev.send(EngineEvent::ActiveMonitor(monitor_id));
                            }
                            if let Some(r) = recorder.as_mut() {
                                if await_keyframe && keyframe {
                                    await_keyframe = false;
                                }
                                if !await_keyframe
                                    && let Err(e) = r.frame(codec, keyframe, width, height, &data)
                                {
                                    fail_recording(&mut recorder, &identity, &ev, &sess, format!("{e:#}")).await;
                                }
                            }
                            let _ = dec_tx.send((codec, width, height, keyframe, data));
                        }
                    }
                    SessionMessage::VideoFrame { monitor_id, width, height, codec, keyframe, data } => {
                        got_video = true;
                        if active_monitor != Some(monitor_id) {
                            active_monitor = Some(monitor_id);
                            ev.send(EngineEvent::ActiveMonitor(monitor_id));
                        }
                        if let Some(r) = recorder.as_mut()
                            && (keyframe || !await_keyframe)
                        {
                            await_keyframe = false;
                            if let Err(e) = r.frame(codec, keyframe, width, height, &data) {
                                fail_recording(&mut recorder, &identity, &ev, &sess, format!("{e:#}")).await;
                            }
                        }
                        let _ = dec_tx.send((codec, width, height, keyframe, data));
                    }
                    SessionMessage::PrivacyStatus { enabled, screen_hidden, input_blocked, expires_in_secs, detail } => {
                        ev.send(EngineEvent::Privacy { enabled, screen_hidden, input_blocked, expires_in_secs, detail });
                    }
                    SessionMessage::RecordingAck { active: true } => {
                        if let Some(path) = record_pending.take() {
                            match start_recorder(&path, &identity, device, session, &peer.to_string()) {
                                Ok(mut r) => {
                                    if let Some(json) = &last_media_json {
                                        let _ = r.media_info(json);
                                    }
                                    recorder = Some(r);
                                    rec_reported = 0;
                                    // pipeline novo no host comeca com keyframe
                                    await_keyframe = true;
                                    if streaming {
                                        last_quality = Instant::now();
                                        sess.send(&quality(&p)).await?;
                                    }
                                    ev.send(EngineEvent::Recording(RecordingEvent::Started { path }));
                                }
                                Err(e) => {
                                    let _ = sess.send(&SessionMessage::RecordingNotice { active: false }).await;
                                    ev.send(EngineEvent::Recording(RecordingEvent::Failed(format!("{e:#}"))));
                                }
                            }
                        }
                    }
                    SessionMessage::ChatMessage { sender, text, timestamp_ms } => {
                        ev.send(EngineEvent::Chat { sender, text, timestamp_ms });
                    }
                    SessionMessage::MonitorList { monitors } => {
                        ev.send(EngineEvent::Monitors(monitors));
                    }
                    SessionMessage::FileAck { transfer_id, offset } => {
                        if let Some(tx) = uploads.get(&transfer_id) && tx.send(offset).is_err() {
                            uploads.remove(&transfer_id);
                        }
                    }
                    SessionMessage::FileReject { transfer_id, reason } => {
                        // Oferta recusada pelos limites do host (tamanho,
                        // transferencias simultaneas, bloco duplicado...).
                        let applies = download.as_ref().is_some_and(|d| {
                            d.receiver
                                .as_ref()
                                .is_none_or(|r| r.transfer_id == transfer_id)
                        });
                        if applies && let Some(d) = download.take() {
                            ev.transfer(TransferEvent::Failed { id: d.id, error: reason });
                        }
                    }
                    SessionMessage::FileList { files, detail } => {
                        if detail.starts_with("arquivo recusado")
                            && let Some(d) = download.take_if(|d| d.receiver.is_none())
                        {
                            ev.transfer(TransferEvent::Failed { id: d.id, error: detail });
                            continue;
                        }
                        ev.send(EngineEvent::RemoteFiles { files, detail });
                    }
                    SessionMessage::FileOffer { transfer_id, name, size, sha256 } => {
                        // so aceita o que foi pedido (nada nao solicitado e gravado)
                        let Some(d) = download.as_mut() else { continue };
                        if d.receiver.is_some() || d.name != name {
                            continue;
                        }
                        if size > SHARED_FILE_MAX || size == 0 {
                            let id = d.id;
                            download = None;
                            ev.transfer(TransferEvent::Failed {
                                id,
                                error: format!("tamanho recusado: {size} bytes"),
                            });
                            continue;
                        }
                        d.receiver = Some(FileReceiver::new(transfer_id, name.clone(), size, sha256));
                        d.last_progress = Instant::now();
                        ev.transfer(TransferEvent::Started { id: d.id, name, size, upload: false });
                    }
                    SessionMessage::FileChunk { transfer_id, offset, data } => {
                        let Some(d) = download.as_mut() else { continue };
                        let Some(r) = d.receiver.as_mut().filter(|r| r.transfer_id == transfer_id) else { continue };
                        if r.push_chunk(offset, data).is_none() {
                            continue;
                        }
                        d.last_progress = Instant::now();
                        let done = r.next_offset();
                        if !r.complete() {
                            if done - d.reported >= 256 * 1024 {
                                d.reported = done;
                                ev.transfer(TransferEvent::Progress { id: d.id, done });
                            }
                            continue;
                        }
                        let d = download.take().expect("download ativo");
                        let r = d.receiver.expect("receptor");
                        match r.finish() {
                            None => ev.transfer(TransferEvent::Failed {
                                id: d.id,
                                error: "SHA-256 nao confere: arquivo descartado".into(),
                            }),
                            Some(bytes) => {
                                ev.transfer(TransferEvent::Progress { id: d.id, done: r.size });
                                match save_download(&d.dest_dir, &d.name, &bytes).await {
                                    Ok(path) => ev.transfer(TransferEvent::Done { id: d.id, path: Some(path) }),
                                    Err(e) => ev.transfer(TransferEvent::Failed { id: d.id, error: format!("{e:#}") }),
                                }
                            }
                        }
                    }
                    SessionMessage::WakeResult { sent, detail } => {
                        ev.send(EngineEvent::WakeResult { sent, detail });
                        if !p.video {
                            break Ok(());
                        }
                    }
                    _ => {}
                }
            }
            cmd = cmd_rx.recv() => match cmd {
                None | Some(Command::Disconnect) => break Ok(()),
                Some(Command::Input(e)) => { let _ = in_tx.send(e); }
                Some(Command::Auth { password, totp }) => {
                    ev.status("enviando credenciais ao host");
                    sess.send(&SessionMessage::AccessAuth { password, totp }).await?;
                }
                Some(Command::Privacy { enabled, lease_secs }) => {
                    sess.send(&SessionMessage::PrivacyMode { enabled, lease_secs }).await?;
                }
                Some(Command::StartRecording(path)) => {
                    if recorder.is_some() || record_pending.is_some() {
                        continue;
                    }
                    if path.exists() {
                        ev.send(EngineEvent::Recording(RecordingEvent::Failed(format!(
                            "{} ja existe (a gravacao nunca sobrescreve)", path.display()
                        ))));
                        continue;
                    }
                    record_pending = Some(path);
                    sess.send(&SessionMessage::RecordingNotice { active: true }).await?;
                }
                Some(Command::StopRecording) => {
                    if let Some(r) = recorder.take() {
                        ev.send(EngineEvent::Recording(seal(r, &identity)));
                        sess.send(&SessionMessage::RecordingNotice { active: false }).await?;
                    }
                }
                Some(Command::Chat(text)) => {
                    sess.send(&SessionMessage::ChatMessage {
                        sender: device.to_string(),
                        text,
                        timestamp_ms: unix_ms(),
                    })
                    .await?;
                }
                Some(Command::SendFile(path)) => {
                    let id = next_id;
                    next_id += 1;
                    let mut raw = [0u8; 8];
                    getrandom::fill(&mut raw).context("id da transferencia")?;
                    let wire_id = u64::from_be_bytes(raw);
                    let (tx, rx) = mpsc::unbounded_channel();
                    uploads.insert(wire_id, tx);
                    tokio::spawn(upload(sess.clone(), id, wire_id, path, rx, ev.clone()));
                }
                Some(Command::ListRemoteFiles) => {
                    sess.send(&SessionMessage::FileListRequest).await?;
                }
                Some(Command::Download { name, dest_dir }) => {
                    let id = next_id;
                    next_id += 1;
                    if download.is_some() {
                        ev.transfer(TransferEvent::Failed {
                            id,
                            error: "aguarde o download atual terminar".into(),
                        });
                        continue;
                    }
                    download = Some(Download {
                        id,
                        name: name.clone(),
                        dest_dir,
                        receiver: None,
                        last_progress: Instant::now(),
                        reported: 0,
                    });
                    sess.send(&SessionMessage::FileRequest { name }).await?;
                }
                Some(Command::RequestMonitors) => {
                    sess.send(&SessionMessage::MonitorList { monitors: Vec::new() }).await?;
                }
                Some(Command::SelectMonitor(m)) => {
                    p.monitor = Some(m);
                    if streaming {
                        last_quality = Instant::now();
                        await_keyframe = recorder.is_some();
                        sess.send(&quality(&p)).await?;
                    }
                }
                Some(Command::Wake { mac, target }) => {
                    sess.send(&SessionMessage::WakeOnLan { mac, target }).await?;
                }
            },
            _ = tick.tick() => {
                if link.server.close_reason().is_some() && link.direct.as_ref().is_none_or(|d| d.close_reason().is_some()) {
                    break Err(anyhow::anyhow!("conexao encerrada"));
                }
                ev.send(EngineEvent::Rtt(link.sender().rtt().as_secs_f64() * 1000.0));
                if streaming && last_quality.elapsed() >= QUALITY_RENEW {
                    last_quality = Instant::now();
                    sess.send(&quality(&p)).await?;
                }
                if let Some(r) = &recorder && r.frames() != rec_reported {
                    rec_reported = r.frames();
                    ev.send(EngineEvent::Recording(RecordingEvent::Progress { frames: rec_reported }));
                }
                if let Some(d) = download.take_if(|d| d.last_progress.elapsed() > DOWNLOAD_STALL) {
                    ev.transfer(TransferEvent::Failed {
                        id: d.id,
                        error: "o host nao enviou o arquivo (tempo esgotado)".into(),
                    });
                }
            }
        }
    };

    // gravacao em andamento e selada mesmo se a sessao caiu
    if let Some(r) = recorder.take() {
        ev.send(EngineEvent::Recording(seal(r, &identity)));
        let _ = tokio::time::timeout(
            Duration::from_secs(1),
            sess.send(&SessionMessage::RecordingNotice { active: false }),
        )
        .await;
    }
    drop(dec_tx);
    if let Some(d) = &link.direct {
        d.close(0u32.into(), b"fim");
    }
    connection.close(0u32.into(), b"fim");
    let _ = tokio::time::timeout(Duration::from_millis(500), endpoint.wait_idle()).await;
    drop(direct);
    result
}

fn start_recorder(
    path: &Path,
    identity: &farol_core::crypto::Identity,
    device: DeviceId,
    session: SessionId,
    host: &str,
) -> Result<Recorder> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("nao foi possivel criar {}", dir.display()))?;
    }
    let header = farol_core::recording::RecordingHeader {
        session: session.to_string(),
        recorder: device.to_string(),
        recorder_key: farol_core::access::hex_lower(&identity.public_key().to_bytes()),
        host: host.to_string(),
        started_at_unix_ms: unix_ms(),
        farol_version: farol_core::VERSION.to_string(),
    };
    Recorder::create(path, &header)
}

fn seal(r: Recorder, identity: &farol_core::crypto::Identity) -> RecordingEvent {
    let path = r.path().to_path_buf();
    match r.finish(identity) {
        Ok((path, end)) => RecordingEvent::Stopped {
            path,
            frames: end.frames,
            bytes: end.bytes,
            duration_ms: end.duration_ms,
        },
        Err(e) => RecordingEvent::Failed(format!(
            "falha ao selar {}: {e:#} (o arquivo fica sem selo)",
            path.display()
        )),
    }
}

async fn fail_recording(
    recorder: &mut Option<Recorder>,
    identity: &farol_core::crypto::Identity,
    ev: &Events,
    sess: &Sess,
    error: String,
) {
    if let Some(r) = recorder.take() {
        // sela o que ja foi gravado e avisa o erro
        let sealed = seal(r, identity);
        ev.send(EngineEvent::Recording(RecordingEvent::Failed(format!(
            "gravacao interrompida: {error}"
        ))));
        ev.send(EngineEvent::Recording(sealed));
        let _ = sess
            .send(&SessionMessage::RecordingNotice { active: false })
            .await;
    }
}

async fn save_download(dir: &Path, name: &str, bytes: &[u8]) -> Result<PathBuf> {
    std::fs::create_dir_all(dir)
        .with_context(|| format!("nao foi possivel criar {}", dir.display()))?;
    let path = unique_path(dir, &safe_file_name(name));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .with_context(|| format!("nao foi possivel criar {}", path.display()))?;
    std::io::Write::write_all(&mut f, bytes)?;
    std::io::Write::flush(&mut f)?;
    Ok(path)
}

async fn upload(
    sess: Sess,
    id: u64,
    wire_id: u64,
    path: PathBuf,
    acks: mpsc::UnboundedReceiver<u64>,
    ev: Events,
) {
    match upload_inner(&sess, id, wire_id, &path, acks, &ev).await {
        Ok(()) => ev.transfer(TransferEvent::Done { id, path: None }),
        Err(e) => ev.transfer(TransferEvent::Failed {
            id,
            error: format!("{e:#}"),
        }),
    }
}

async fn upload_inner(
    sess: &Sess,
    id: u64,
    wire_id: u64,
    path: &Path,
    mut acks: mpsc::UnboundedReceiver<u64>,
    ev: &Events,
) -> Result<()> {
    let meta =
        std::fs::metadata(path).with_context(|| format!("{}: nao encontrado", path.display()))?;
    if !meta.is_file() {
        bail!("{}: nao e um arquivo", path.display());
    }
    if meta.len() == 0 {
        bail!("{}: arquivo vazio", path.display());
    }
    if meta.len() > SHARED_FILE_MAX {
        bail!(
            "{}: {} bytes, acima do limite de {} bytes",
            path.display(),
            meta.len(),
            SHARED_FILE_MAX
        );
    }
    let data = std::fs::read(path)?;
    let name = safe_file_name(&path.to_string_lossy());
    let size = data.len() as u64;
    ev.transfer(TransferEvent::Started {
        id,
        name: name.clone(),
        size,
        upload: true,
    });
    sess.send(&SessionMessage::FileOffer {
        transfer_id: wire_id,
        name,
        size,
        sha256: farol_core::ops::sha256_bytes(&data),
    })
    .await?;
    let gone = || anyhow::anyhow!("envio interrompido (permissao negada ou sessao encerrada)");
    match tokio::time::timeout(Duration::from_secs(10), acks.recv()).await {
        Ok(Some(_)) => {}
        Ok(None) => return Err(gone()),
        Err(_) => bail!("o host nao respondeu a oferta do arquivo"),
    }
    let mut acked = 0u64;
    let mut reported = 0u64;
    let mut set = tokio::task::JoinSet::new();
    for (i, part) in data.chunks(CHUNK_DATA_MAX).enumerate() {
        let s = sess.clone();
        let msg = SessionMessage::FileChunk {
            transfer_id: wire_id,
            offset: (i * CHUNK_DATA_MAX) as u64,
            data: part.to_vec(),
        };
        set.spawn(async move { s.send(&msg).await });
        while set.len() >= UPLOAD_WINDOW {
            if let Some(r) = set.join_next().await {
                r.context("tarefa de envio")??;
            }
        }
        loop {
            match acks.try_recv() {
                Ok(o) => acked = acked.max(o),
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => return Err(gone()),
            }
        }
        if acked - reported >= 256 * 1024 {
            reported = acked;
            ev.transfer(TransferEvent::Progress { id, done: acked });
        }
    }
    while let Some(r) = set.join_next().await {
        r.context("tarefa de envio")??;
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while acked < size {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(remaining, acks.recv()).await {
            Ok(Some(o)) => acked = acked.max(o),
            Ok(None) => return Err(gone()),
            Err(_) => bail!("o host nao confirmou o arquivo completo ({acked} de {size} bytes)"),
        }
    }
    ev.transfer(TransferEvent::Progress { id, done: size });
    Ok(())
}

fn decoder_loop(
    rx: std::sync::mpsc::Receiver<(VideoCodec, u32, u32, bool, Vec<u8>)>,
    slot: Arc<Mutex<FrameSlot>>,
    lib: Option<PathBuf>,
    wake: Waker,
) {
    let mut decoder = farol_codec::SessionDecoder::new(lib);
    while let Ok((codec, w, h, key, data)) = rx.recv() {
        let result = decoder.decode(codec, w, h, key, &data);
        let mut s = slot.lock().unwrap_or_else(|p| p.into_inner());
        s.bytes += data.len() as u64;
        match result {
            Ok(Some(f)) => {
                s.decoded += 1;
                s.latest = Some(DecodedImage {
                    width: f.width,
                    height: f.height,
                    rgba: bgra_to_rgba(f.bgra),
                    codec,
                });
            }
            Ok(None) => {}
            Err(_) => s.errors += 1,
        }
        drop(s);
        wake();
    }
}

/// BGRA -> RGBA (opaco) no lugar.
pub fn bgra_to_rgba(mut px: Vec<u8>) -> Vec<u8> {
    for c in px.as_chunks_mut::<4>().0 {
        c.swap(0, 2);
        c[3] = 255;
    }
    px
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conversao_bgra_rgba() {
        assert_eq!(
            bgra_to_rgba(vec![1, 2, 3, 0, 10, 20, 30, 7]),
            vec![3, 2, 1, 255, 30, 20, 10, 255]
        );
    }

    #[test]
    fn rotulos_de_caminho_e_recusa() {
        assert_eq!(PathKind::Direct.label(), "P2P direto");
        assert_eq!(PathKind::RelayWss.label(), "Relay (WSS)");
        assert!(reject_text(&RejectReason::Denied).contains("recusou"));
    }

    #[test]
    fn nomes_de_arquivo_recebido_sao_seguros_e_unicos() {
        assert_eq!(safe_file_name("../../etc/passwd"), "passwd");
        assert_eq!(safe_file_name("C:\\x\\rel.pdf"), "rel.pdf");
        assert_eq!(safe_file_name("a:b?.txt"), "a_b_.txt");
        assert_eq!(safe_file_name(".."), "arquivo");
        assert_eq!(safe_file_name("nome. "), "nome");
        let dir = std::env::temp_dir().join(format!("farol-gui-unique-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(unique_path(&dir, "a.txt"), dir.join("a.txt"));
        std::fs::write(dir.join("a.txt"), b"1").unwrap();
        assert_eq!(unique_path(&dir, "a.txt"), dir.join("a (1).txt"));
        std::fs::write(dir.join("a (1).txt"), b"1").unwrap();
        assert_eq!(unique_path(&dir, "a.txt"), dir.join("a (2).txt"));
        assert_eq!(unique_path(&dir, "sem"), dir.join("sem"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
