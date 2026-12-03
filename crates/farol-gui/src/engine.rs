//! Motor de sessao do controlador para a GUI: conecta, autentica, recebe e
//! decodifica video continuo e envia entrada, numa thread propria (tokio).
//!
//! A GUI so troca mensagens com o motor ([`Command`], [`EngineEvent`] e o
//! ultimo quadro em [`FrameSlot`]); nenhum tipo do egui entra aqui, entao o
//! motor e testado sem janela. Os passos de rede sao os mesmos do
//! `farol-client` (registro assinado + TOFU, oferta hibrida X25519+ML-KEM,
//! hole punching opcional, relay, fallback WSS).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use farol_core::crypto::session::SessionCipher;
use farol_core::framing::{LEN_PREFIX, decode_frame, encode_frame, read_len_prefix};
use farol_core::ids::{DeviceId, SessionId};
use farol_core::protocol::{
    Envelope, Message, Permissions, RejectReason, auth_signing_payload, hello_ack_signing_payload,
};
use farol_core::session_proto::{InputKind, SessionMessage, VideoChunkAssembler, VideoCodec};
use tokio::sync::mpsc;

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
    /// Acesso liberado.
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
        let thread = std::thread::Builder::new()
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
                let result = rt.block_on(async {
                    tokio::select! {
                        r = run(params, cmd_rx, events.clone(), slot, wake) => r,
                        _ = cancelled.notified() => Err(anyhow::anyhow!("cancelado")),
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
    pub fn cancel(&self) {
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
    }
}

/// Renovacao do video continuo (o host encerra sozinho apos 60 s).
const QUALITY_RENEW: Duration = Duration::from_secs(50);

async fn run(
    p: ConnectParams,
    mut cmd_rx: mpsc::UnboundedReceiver<Command>,
    ev: Events,
    slot: Arc<Mutex<FrameSlot>>,
    wake: Waker,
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
    let p2p_sock = if p.no_p2p || via_wss {
        None
    } else {
        farol_net::p2p::bind().await.ok()
    };
    let candidates = p2p_sock
        .as_ref()
        .map(|s| farol_net::p2p::local_candidates(s, p.server))
        .unwrap_or_default();
    write_envelope(
        &mut send,
        &Envelope::new(Message::Connect {
            target: p.target,
            session,
            permissions: Permissions::FULL,
            ephemeral_key: eph.public_bytes(),
            ml_kem_public_key: eph.ml_kem_public_bytes(),
            candidates,
        }),
    )
    .await?;
    send.finish()?;
    let response = read_envelope(&mut recv).await?;
    response.validate()?;
    let (peer, peer_key, peer_eph, peer_ct, peer_candidates, punch) = match response.message {
        Message::SessionReady {
            session: s,
            peer,
            peer_key,
            peer_ephemeral_key,
            peer_ml_kem_ciphertext,
            peer_candidates,
            punch,
            ..
        } if s == session => (
            peer,
            peer_key,
            peer_ephemeral_key,
            peer_ml_kem_ciphertext,
            peer_candidates,
            punch,
        ),
        Message::ConnectReject { reason, .. } => bail!("{}", reject_text(&reason)),
        Message::Error { message, .. } => bail!("servidor: {message}"),
        other => bail!("resposta inesperada: {other:?}"),
    };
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

    // 6. credenciais ou video
    let mut authed = false;
    if p.password.is_some() || p.totp.is_some() {
        ev.status("enviando credenciais ao host");
        sess.send(&SessionMessage::AccessAuth {
            password: p.password.clone(),
            totp: p.totp.clone(),
        })
        .await?;
    } else {
        sess.send(&quality(&p)).await?;
    }
    let mut streaming = !(p.password.is_some() || p.totp.is_some());
    let mut got_video = false;
    let mut last_quality = Instant::now();
    let mut assembler = VideoChunkAssembler::default();
    let mut tick = tokio::time::interval(Duration::from_secs(1));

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
                        if !streaming {
                            streaming = true;
                            last_quality = Instant::now();
                            sess.send(&quality(&p)).await?;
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
                        } else {
                            ev.send(EngineEvent::PermissionDenied(a));
                        }
                    }
                    SessionMessage::MediaInfo { capture, encoder, codec, fallback, .. } => {
                        ev.send(EngineEvent::MediaInfo { capture, encoder, codec, fallback });
                    }
                    m @ SessionMessage::VideoChunk { .. } => {
                        if let Some(SessionMessage::VideoFrame { width, height, codec, keyframe, data, .. }) = assembler.push(m) {
                            got_video = true;
                            let _ = dec_tx.send((codec, width, height, keyframe, data));
                        }
                    }
                    SessionMessage::VideoFrame { width, height, codec, keyframe, data, .. } => {
                        got_video = true;
                        let _ = dec_tx.send((codec, width, height, keyframe, data));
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
            }
        }
    };

    drop(dec_tx);
    if let Some(d) = &link.direct {
        d.close(0u32.into(), b"fim");
    }
    connection.close(0u32.into(), b"fim");
    let _ = tokio::time::timeout(Duration::from_millis(500), endpoint.wait_idle()).await;
    drop(direct);
    result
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
}
