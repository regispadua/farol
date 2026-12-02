//! Cliente controlador do Farol.

mod identity_store;
mod quic;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::Parser;
use farol_core::framing::{LEN_PREFIX, decode_frame, encode_frame, read_len_prefix};
use farol_core::ids::DeviceId;
use farol_core::protocol::{Envelope, Message, auth_signing_payload, hello_ack_signing_payload};
use tracing_subscriber::EnvFilter;

/// Cliente controlador do Farol.
#[derive(Debug, Parser)]
#[command(version, about = "Cliente controlador do Farol")]
struct Args {
    /// ID do dispositivo que se quer controlar.
    #[arg(short, long)]
    connect: Option<String>,

    /// Mensagem de controle para enviar apos conectar (demo fase 1F).
    #[arg(long)]
    send: Option<String>,

    /// Solicita um quadro de tela ao agente apos conectar (demo fase 2).
    #[arg(long)]
    test_screen: bool,

    /// Envia mensagem de chat ponta a ponta.
    #[arg(long)]
    chat: Option<String>,

    /// Envia texto de clipboard ponta a ponta.
    #[arg(long)]
    clipboard: Option<String>,

    /// Chave publica Ed25519 hex dedicada para NoticeBoard/UpdateAvailable.
    #[arg(long)]
    notice_key: Option<String>,

    /// Envia arquivo em chunks `<MAX_CONTROL_FRAME` com SHA-256.
    #[arg(long)]
    send_file: Option<PathBuf>,

    /// Senha de acesso nao assistido do host (enviada so dentro do tunel E2E).
    /// Prefira a variavel de ambiente para nao expor no historico do shell.
    #[arg(long, env = "FAROL_ACCESS_PASSWORD", hide_env_values = true)]
    password: Option<String>,

    /// Codigo TOTP atual do host (segundo fator).
    #[arg(long, env = "FAROL_ACCESS_TOTP", hide_env_values = true)]
    totp: Option<String>,

    /// Endereco do servidor de sinalizacao.
    #[arg(long, default_value = "127.0.0.1:47800", env = "FAROL_SERVER")]
    server: SocketAddr,

    /// Testa conectividade QUIC enviando um ping.
    #[arg(long)]
    ping: bool,

    /// Registra este dispositivo no servidor (handshake Hello/Authenticate).
    #[arg(long)]
    register: bool,

    /// Diretorio de dados (identidade e chaves TOFU).
    #[arg(long, env = "FAROL_DATA_DIR")]
    data_dir: Option<PathBuf>,

    /// Aceita certificado autoassinado (apenas desenvolvimento).
    #[arg(long)]
    insecure: bool,

    /// Fallback WSS (`host`, `host:porta`; sem porta usa 443) quando QUIC/UDP
    /// estiver bloqueado.
    #[arg(long, env = "FAROL_WSS")]
    wss: Option<String>,

    /// Usa WSS direto, sem tentar QUIC antes.
    #[arg(long)]
    force_wss: bool,

    /// Tempo maximo da tentativa QUIC direta antes do fallback (ms).
    #[arg(long, default_value_t = 3000)]
    quic_timeout_ms: u64,

    /// Diretorio onde um pacote de atualizacao verificado (assinatura,
    /// anti-rollback e SHA-256) e preparado. Nunca e executado.
    #[arg(long)]
    update_dir: Option<PathBuf>,

    /// CA (PEM) fixa para baixar o pacote por HTTPS; sem ela, raizes do SO.
    #[arg(long)]
    update_ca: Option<PathBuf>,

    /// Permite baixar o pacote por http:// (sem TLS; integridade pelo SHA-256 assinado).
    #[arg(long)]
    allow_http_update: bool,

    /// CA (PEM) do certificado WSS do servidor. Com ela o TLS do WSS e
    /// verificado e `--insecure` deixa de ser necessario para o WSS.
    #[arg(long, env = "FAROL_WSS_CA")]
    wss_ca: Option<PathBuf>,

    /// Nome (SAN) esperado no certificado WSS. Padrao: host de `--wss`.
    #[arg(long)]
    wss_name: Option<String>,

    /// Nivel de log (error, warn, info, debug, trace).
    #[arg(long, default_value = "info", env = "FAROL_LOG")]
    log: String,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    init_tracing(&args.log)?;
    rustls::crypto::ring::default_provider()
        .install_default()
        .ok();

    if args.ping {
        return do_ping(&args).await;
    }
    if args.register {
        return do_register(&args).await;
    }

    let Some(raw_target) = args.connect.clone() else {
        println!("farol-client {}", farol_core::VERSION);
        println!();
        println!("Uso:");
        println!("  farol-client --ping --insecure [--server <endereco>]");
        println!("  farol-client --register --insecure [--server <endereco>]");
        println!("  farol-client --connect <ID> --insecure [--server <endereco>]");
        return Ok(());
    };

    let target: DeviceId = raw_target
        .parse()
        .with_context(|| format!("ID invalido: {raw_target}"))?;
    do_connect(&args, target).await
}

fn init_tracing(level: &str) -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .or_else(|_| EnvFilter::try_new(level))
                .context("nivel de log invalido")?,
        )
        .init();
    Ok(())
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Fase 5: verifica assinatura + anti-rollback; se for mais nova e houver
/// `--update-dir`, obtem o pacote, confere SHA-256 e o deixa preparado.
/// Nunca executa o pacote.
fn handle_update(
    manifest: &farol_core::session_proto::UpdateManifest,
    maintainer: &farol_core::crypto::PublicKey,
    update_dir: Option<&Path>,
    fetch_opts: &farol_update::FetchOptions,
) {
    let current = env!("CARGO_PKG_VERSION");
    let newer = match farol_core::ops::verify_update_manifest(manifest, current, maintainer) {
        Ok(newer) => newer,
        Err(err) => {
            println!("update rejeitado: {err}");
            return;
        }
    };
    println!(
        "update assinado verificado; anti-rollback ok; nova={newer}; NAO aplicado automaticamente"
    );
    if !newer {
        return;
    }
    let Some(dir) = update_dir else {
        return;
    };
    // download (https/file, http so com opt-in) e bloqueante: fora do reator
    let result = tokio::task::block_in_place(|| {
        stage_update(manifest, maintainer, current, dir, fetch_opts)
    });
    match result {
        Ok(path) => println!(
            "update preparado (nao executado): versao={} -> {}",
            manifest.version,
            path.display()
        ),
        Err(err) => println!("update rejeitado: {err:#}"),
    }
}

/// Opcoes de download do pacote a partir dos argumentos do cliente.
fn update_fetch_options(args: &Args) -> Result<farol_update::FetchOptions> {
    Ok(farol_update::FetchOptions {
        allow_http: args.allow_http_update,
        ca_roots: match &args.update_ca {
            Some(p) => farol_update::load_ca_pem(p)?,
            None => Vec::new(),
        },
        ..farol_update::FetchOptions::default()
    })
}

fn stage_update(
    manifest: &farol_core::session_proto::UpdateManifest,
    maintainer: &farol_core::crypto::PublicKey,
    current: &str,
    dir: &Path,
    opts: &farol_update::FetchOptions,
) -> Result<PathBuf> {
    farol_update::stage(manifest, maintainer, current, dir, opts)
}

/// QUIC direto; se UDP estiver bloqueado, o mesmo QUIC via WSS (Fase 5).
async fn connect_server(args: &Args, endpoint: &quinn::Endpoint) -> Result<quinn::Connection> {
    let wss = match args.wss.as_deref() {
        Some(text) => Some((
            farol_wss::parse_wss_target(text)?,
            farol_wss::ClientTls::from_options(
                args.wss_ca.as_deref(),
                args.wss_name.as_deref(),
                text,
                args.insecure,
            )?,
        )),
        None => None,
    };
    let (connection, transport) = farol_wss::connect_with_fallback(
        endpoint,
        args.server,
        wss,
        args.force_wss,
        std::time::Duration::from_millis(args.quic_timeout_ms),
    )
    .await?;
    println!("transporte: {transport}");
    Ok(connection)
}

async fn do_ping(args: &Args) -> Result<()> {
    let endpoint = quic::make_endpoint(args.insecure)?;
    let connection = connect_server(args, &endpoint).await?;
    let (mut send, mut recv) = connection.open_bi().await?;
    let envelope = Envelope::new(Message::Ping { nonce: 42 });
    write_envelope(&mut send, &envelope).await?;
    send.finish()?;
    let response = read_envelope(&mut recv).await?;
    match response.message {
        Message::Pong { nonce } => {
            println!("pong {nonce}");
            Ok(())
        }
        other => {
            bail!("resposta inesperada: {other:?}");
        }
    }
}

async fn do_register(args: &Args) -> Result<()> {
    let (_connection, device, server_key) = authenticate(args).await?;
    println!("registrado: {device}");
    println!("servidor: {}", server_key.fingerprint());
    Ok(())
}

async fn authenticate(
    args: &Args,
) -> Result<(quinn::Connection, DeviceId, farol_core::crypto::PublicKey)> {
    let data_dir = args
        .data_dir
        .clone()
        .unwrap_or_else(identity_store::default_data_dir);
    let (identity, created) = identity_store::load_or_create(&data_dir)?;
    let device = identity.public_key().device_id();
    if created {
        println!("Identidade criada: {device}");
    }

    let endpoint = quic::make_endpoint(args.insecure)?;
    let connection = connect_server(args, &endpoint).await?;
    let (mut send, mut recv) = connection.open_bi().await?;

    let mut client_nonce = [0u8; 32];
    getrandom::fill(&mut client_nonce).context("falha ao gerar nonce")?;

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
        bail!("resposta inesperada ao hello: {:?}", ack.message);
    };
    if echo != client_nonce {
        bail!("servidor ecoou nonce errado");
    }
    let hello_payload = hello_ack_signing_payload(
        farol_core::PROTOCOL_VERSION,
        &client_nonce,
        &server_nonce,
        device,
        &identity.public_key(),
    );
    server_key
        .verify(&hello_payload, &signature.to_signature())
        .context("assinatura do servidor invalida")?;

    tofu_check(&data_dir, &args.server, &server_key)?;

    let auth_payload = auth_signing_payload(
        farol_core::PROTOCOL_VERSION,
        &server_nonce,
        &client_nonce,
        device,
        &server_key,
    );
    let auth = Envelope::new(Message::Authenticate {
        device,
        signature: identity.sign_bytes(&auth_payload),
    });
    write_envelope(&mut send, &auth).await?;
    send.finish()?;

    let response = read_envelope(&mut recv).await?;
    response.validate()?;
    match response.message {
        Message::AuthOk { expires_in_secs } => {
            tracing::info!(%device, expires_in_secs, "autenticado");
            Ok((connection, device, server_key))
        }
        Message::Error { code, message } => {
            bail!("servidor recusou ({:?}): {message}", code);
        }
        other => bail!("resposta inesperada: {other:?}"),
    }
}

async fn wait_file_ack(
    connection: &quinn::Connection,
    cipher: &farol_core::crypto::session::SessionCipher,
    session: farol_core::ids::SessionId,
    transfer_id: u64,
    expected_offset: u64,
) -> Result<()> {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            bail!("timeout aguardando FileAck offset={expected_offset}");
        }
        match tokio::time::timeout(remaining, connection.accept_bi()).await {
            Ok(Ok((mut s, mut r))) => {
                let env = read_envelope(&mut r).await?;
                s.finish().ok();
                if let Message::Relay {
                    session: relay_session,
                    seq,
                    payload,
                    ..
                } = env.message
                    && relay_session == session
                    && env.protocol == farol_core::PROTOCOL_VERSION
                    && let pt = cipher.decrypt(seq, &payload)?
                    && let Ok(farol_core::session_proto::SessionMessage::FileAck {
                        transfer_id: ack_id,
                        offset,
                    }) = farol_core::session_proto::SessionMessage::decode(&pt)
                    && ack_id == transfer_id
                    && offset == expected_offset
                {
                    return Ok(());
                }
            }
            Ok(Err(err)) => bail!("conexao encerrada aguardando FileAck: {err}"),
            Err(_) => bail!("timeout aguardando FileAck offset={expected_offset}"),
        }
    }
}

/// Aguarda `AccessResult` do host; falha se recusado ou sem resposta.
async fn wait_access_result(
    connection: &quinn::Connection,
    cipher: &farol_core::crypto::session::SessionCipher,
    session: farol_core::ids::SessionId,
) -> Result<farol_core::protocol::Permissions> {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            bail!("timeout aguardando resultado da autenticacao");
        }
        match tokio::time::timeout(remaining, connection.accept_bi()).await {
            Ok(Ok((mut s, mut r))) => {
                let env = read_envelope(&mut r).await?;
                s.finish().ok();
                if let Message::Relay {
                    session: relay_session,
                    seq,
                    payload,
                    ..
                } = env.message
                    && relay_session == session
                    && let Ok(farol_core::session_proto::SessionMessage::AccessResult {
                        granted,
                        permissions,
                        reason,
                    }) = farol_core::session_proto::SessionMessage::decode(
                        &cipher.decrypt(seq, &payload)?,
                    )
                {
                    if granted {
                        return Ok(permissions);
                    }
                    bail!("acesso negado pelo host: {reason}");
                }
            }
            Ok(Err(err)) => bail!("conexao encerrada aguardando autenticacao: {err}"),
            Err(_) => bail!("timeout aguardando resultado da autenticacao"),
        }
    }
}

async fn send_session_message(
    connection: &quinn::Connection,
    device: DeviceId,
    session: farol_core::ids::SessionId,
    cipher: &farol_core::crypto::session::SessionCipher,
    seq: u64,
    msg: &farol_core::session_proto::SessionMessage,
) -> Result<()> {
    let _ = seq;
    let encoded = msg.encode()?;
    let (relay_seq, payload) = cipher.encrypt_next(&encoded)?;
    let relay = Envelope::new(Message::Relay {
        session,
        from: device,
        seq: relay_seq,
        payload,
    });
    relay.encode()?; // `Envelope::encode(...).len() < MAX_CONTROL_FRAME`
    let (mut rs, mut rr) = connection.open_bi().await?;
    write_envelope(&mut rs, &relay).await?;
    rs.finish()?;
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), rr.read_to_end(256)).await;
    Ok(())
}

async fn do_connect(args: &Args, target: DeviceId) -> Result<()> {
    let (connection, device, _server_key) = authenticate(args).await?;
    let result = run_connect(args, target, &connection, device).await;
    // Encerra o QUIC explicitamente (sucesso ou erro): o servidor libera a
    // sessao na hora, sem esperar o timeout ocioso, e o host fica livre.
    connection.close(0u32.into(), b"fim");
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    result
}

async fn run_connect(
    args: &Args,
    target: DeviceId,
    connection: &quinn::Connection,
    device: DeviceId,
) -> Result<()> {
    let (mut send, mut recv) = connection.open_bi().await?;
    let session = farol_core::ids::new_session_id();
    let eph = farol_core::crypto::session::EphemeralKeyPair::generate()?;
    let p2p_sock = tokio::net::UdpSocket::bind("0.0.0.0:0").await.ok();
    let candidates = p2p_sock
        .as_ref()
        .and_then(|s| s.local_addr().ok())
        .map(|a| vec![a.to_string()])
        .unwrap_or_default();
    let msg = Envelope::new(Message::Connect {
        target,
        session,
        permissions: farol_core::protocol::Permissions::FULL,
        ephemeral_key: eph.public_bytes(),
        ml_kem_public_key: eph.ml_kem_public_bytes(),
        candidates,
    });
    write_envelope(&mut send, &msg).await?;
    send.finish()?;

    let response = read_envelope(&mut recv).await?;
    response.validate()?;
    match response.message {
        Message::SessionReady {
            session: s,
            peer,
            peer_key,
            role,
            peer_ephemeral_key,
            peer_ml_kem_ciphertext,
            peer_candidates,
            ..
        } if s == session => {
            let ml_kem_shared = eph.decapsulate_ml_kem(&peer_ml_kem_ciphertext)?;
            let notice_publisher = match &args.notice_key {
                Some(hex) => farol_core::crypto::PublicKey::from_hex(hex)?,
                None => peer_key,
            };
            let cipher = eph.derive_cipher_hybrid(&peer_ephemeral_key, &ml_kem_shared, &s, true);
            let update_opts = update_fetch_options(args)?;
            let mut direct_addr = None;
            if let Some(ref sock) = p2p_sock
                && !peer_candidates.is_empty()
                && let Ok(probe) = cipher.encrypt(0, b"farol-p2p-probe")
            {
                for cand in &peer_candidates {
                    if let Ok(addr) = cand.parse::<SocketAddr>() {
                        let _ = sock.send_to(&probe, addr).await;
                    }
                }
                let mut buf = [0u8; 512];
                if let Ok(Ok((n, from_addr))) = tokio::time::timeout(
                    std::time::Duration::from_millis(300),
                    sock.recv_from(&mut buf),
                )
                .await
                    && let Ok(pt) = cipher.decrypt(0, &buf[..n])
                    && pt == b"farol-p2p-ack"
                {
                    direct_addr = Some(from_addr);
                }
            }
            println!("sessao pronta: {s}");
            println!("peer: {peer}");
            println!("peer_key: {}", peer_key.fingerprint());
            println!("papel: {role:?}");
            if let Some(addr) = direct_addr {
                println!("caminho: direto ({addr})");
            } else {
                println!("caminho: relay");
            }

            // Fase 4: autentica no host antes de qualquer outra mensagem.
            if args.password.is_some() || args.totp.is_some() {
                send_session_message(
                    connection,
                    device,
                    s,
                    &cipher,
                    1,
                    &farol_core::session_proto::SessionMessage::AccessAuth {
                        password: args.password.clone(),
                        totp: args.totp.clone(),
                    },
                )
                .await?;
                let permissions = wait_access_result(connection, &cipher, s).await?;
                println!("acesso concedido: permissoes={permissions:?}");
            }

            if args.test_screen {
                let mut video_assembler = farol_core::session_proto::VideoChunkAssembler::default();
                let q = farol_core::session_proto::SessionMessage::QualityConfig {
                    max_fps: 30,
                    bitrate_kbps: 2000,
                    codec: farol_core::session_proto::VideoCodec::RawBgra,
                };
                let (relay_seq, ct) = cipher.encrypt_next(&q.encode()?)?;
                let relay = Envelope::new(Message::Relay {
                    session: s,
                    from: device,
                    seq: relay_seq,
                    payload: ct,
                });
                let (mut rs, mut rr) = connection.open_bi().await?;
                write_envelope(&mut rs, &relay).await?;
                rs.finish()?;
                let _ =
                    tokio::time::timeout(std::time::Duration::from_secs(2), rr.read_to_end(256))
                        .await;

                let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
                let mut got_frame = false;
                let mut update_seen = false;
                loop {
                    if got_frame && (update_seen || !args.notice_key.is_some()) {
                        break;
                    }
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        bail!("timeout aguardando quadro de tela");
                    }
                    match tokio::time::timeout(remaining, connection.accept_bi()).await {
                        Ok(Ok((mut s2, mut r2))) => {
                            let env = read_envelope(&mut r2).await?;
                            if let Message::Relay { seq, payload, .. } = env.message {
                                let pt = cipher.decrypt(seq, &payload)?;
                                if let Ok(smsg) =
                                    farol_core::session_proto::SessionMessage::decode(&pt)
                                {
                                    match smsg {
                                        farol_core::session_proto::SessionMessage::VideoFrame {
                                            width,
                                            height,
                                            codec,
                                            data,
                                            ..
                                        } => {
                                            println!(
                                                "\nquadro recebido: {width}x{height} codec={codec:?} bytes={}",
                                                data.len()
                                            );
                                            got_frame = true;
                                            s2.finish().ok();
                                        }
                                        smsg @ farol_core::session_proto::SessionMessage::VideoChunk {
                                            ..
                                        } => {
                                            if let Some(farol_core::session_proto::SessionMessage::VideoFrame {
                                                width,
                                                height,
                                                codec,
                                                data,
                                                ..
                                            }) = video_assembler.push(smsg)
                                            {
                                                println!(
                                                    "\nquadro recebido (VideoChunk remontado): {width}x{height} codec={codec:?} bytes={}",
                                                    data.len()
                                                );
                                                got_frame = true;
                                                s2.finish().ok();
                                            }
                                        }
                                        farol_core::session_proto::SessionMessage::ChatMessage {
                                            sender,
                                            text,
                                            ..
                                        } => println!("chat recebido: {sender}: {text}"),
                                        farol_core::session_proto::SessionMessage::ClipboardUpdate {
                                            text,
                                        } => println!("clipboard recebido: {} bytes", text.len()),
                                        farol_core::session_proto::SessionMessage::FileAck {
                                            transfer_id,
                                            offset,
                                        } => println!("file ack: {transfer_id} offset={offset}"),
                                        farol_core::session_proto::SessionMessage::NoticeBoard {
                                            notices,
                                        } => {
                                            for notice in notices {
                                                match farol_core::ops::verify_notice_at(
                                                    &notice,
                                                    &notice_publisher,
                                                    unix_now(),
                                                ) {
                                                    Ok(()) => println!(
                                                        "aviso assinado ok: {} {}",
                                                        notice.title, notice.body
                                                    ),
                                                    Err(err) => {
                                                        println!("aviso invalido: {err}")
                                                    }
                                                }
                                            }
                                        }
                                        farol_core::session_proto::SessionMessage::UpdateAvailable {
                                            manifest,
                                        } => {
                                            update_seen = true;
                                            handle_update(
                                                &manifest,
                                                &notice_publisher,
                                                args.update_dir.as_deref(),
                                                &update_opts,
                                            );
                                        }
                                        farol_core::session_proto::SessionMessage::AudioChunk {
                                            stream_id,
                                            offset,
                                            data,
                                        } => {
                                            farol_core::ops::verify_audio_stream(
                                                &[(offset, data.clone())],
                                                data.len() as u64,
                                            )?;
                                            println!(
                                                "audio recebido: stream={stream_id} offset={offset} bytes={}",
                                                data.len()
                                            );
                                        }
                                        farol_core::session_proto::SessionMessage::PermissionDenied {
                                            action,
                                        } => println!("permissao negada pelo host: {action:?}"),
                                        _ => {}
                                    }
                                }
                            }
                            s2.finish().ok();
                        }
                        Ok(Err(err)) => bail!("conexao encerrada: {err}"),
                        Err(_) => bail!("timeout aguardando quadro de tela"),
                    }
                }
            }

            if let Some(text) = &args.chat {
                send_session_message(
                    connection,
                    device,
                    s,
                    &cipher,
                    1,
                    &farol_core::session_proto::SessionMessage::ChatMessage {
                        sender: device.to_string(),
                        text: text.clone(),
                        timestamp_ms: std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_millis() as u64)
                            .unwrap_or(0),
                    },
                )
                .await?;
            }

            if let Some(text) = &args.clipboard {
                send_session_message(
                    connection,
                    device,
                    s,
                    &cipher,
                    1,
                    &farol_core::session_proto::SessionMessage::ClipboardUpdate {
                        text: text.clone(),
                    },
                )
                .await?;
            }

            if let Some(path) = &args.send_file {
                let data = std::fs::read(path)
                    .with_context(|| format!("falha ao ler {}", path.display()))?;
                let name = path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("arquivo")
                    .to_string();
                let transfer_id = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(1);
                send_session_message(
                    connection,
                    device,
                    s,
                    &cipher,
                    1,
                    &farol_core::session_proto::SessionMessage::FileOffer {
                        transfer_id,
                        name,
                        size: data.len() as u64,
                        sha256: farol_core::ops::sha256_bytes(&data),
                    },
                )
                .await?;
                wait_file_ack(connection, &cipher, s, transfer_id, 0).await?;
                let total = data
                    .len()
                    .div_ceil(farol_core::session_proto::CHUNK_DATA_MAX)
                    .max(1);
                for index in 0..total {
                    let start = index * farol_core::session_proto::CHUNK_DATA_MAX;
                    let end = (start + farol_core::session_proto::CHUNK_DATA_MAX).min(data.len());
                    send_session_message(
                        connection,
                        device,
                        s,
                        &cipher,
                        2 + index as u64,
                        &farol_core::session_proto::SessionMessage::FileChunk {
                            transfer_id,
                            offset: start as u64,
                            data: data[start..end].to_vec(),
                        },
                    )
                    .await?;
                    wait_file_ack(connection, &cipher, s, transfer_id, end as u64).await?;
                }
                // `FileAck` final + `FileReceiver::finish` no destino valida SHA-256 + `farol-downloads`.
                println!(
                    "arquivo enviado + FileAck verificado: {} bytes em {total} chunks sha256={:02x?}",
                    data.len(),
                    farol_core::ops::sha256_bytes(&data)
                );
            }

            if let Some(text) = &args.send {
                let (relay_seq, ct) = cipher.encrypt_next(text.as_bytes())?;
                let relay = Envelope::new(Message::Relay {
                    session: s,
                    from: device,
                    seq: relay_seq,
                    payload: ct,
                });
                let (mut rs, mut rr) = connection.open_bi().await?;
                write_envelope(&mut rs, &relay).await?;
                rs.finish()?;
                let _ =
                    tokio::time::timeout(std::time::Duration::from_secs(2), rr.read_to_end(256))
                        .await;

                // aguarda eco do agente
                let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
                loop {
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        bail!("timeout aguardando eco do relay");
                    }
                    match tokio::time::timeout(remaining, connection.accept_bi()).await {
                        Ok(Ok((mut s2, mut r2))) => {
                            let env = read_envelope(&mut r2).await?;
                            if let Message::Relay {
                                seq, payload, from, ..
                            } = env.message
                            {
                                let pt = cipher.decrypt(seq, &payload)?;
                                s2.finish().ok();
                                // Ignora SessionMessage assinado (NoticeBoard/UpdateAvailable/etc.);
                                // `--send` aguarda o eco raw do agente.
                                if farol_core::session_proto::SessionMessage::decode(&pt).is_ok() {
                                    continue;
                                }
                                let text = String::from_utf8_lossy(&pt);
                                println!("relay recebido: from={from} payload={text}");
                                break;
                            }
                            s2.finish().ok();
                        }
                        Ok(Err(err)) => bail!("conexao encerrada: {err}"),
                        Err(_) => bail!("timeout aguardando eco do relay"),
                    }
                }
            }
            Ok(())
        }
        Message::ConnectReject { session: s, reason } if s == session => {
            bail!("conexao recusada: {reason:?}");
        }
        Message::Error { code, message } => {
            bail!("erro do servidor ({:?}): {message}", code);
        }
        other => bail!("resposta inesperada: {other:?}"),
    }
}

fn tofu_check(
    data_dir: &Path,
    server: &SocketAddr,
    server_key: &farol_core::crypto::PublicKey,
) -> Result<()> {
    let dir = data_dir.join("known_servers");
    std::fs::create_dir_all(&dir)
        .with_context(|| format!("nao foi possivel criar {}", dir.display()))?;
    let name = server.to_string().replace([':', '[', ']'], "_");
    let path = dir.join(format!("{name}.key"));
    let current = server_key.to_string();
    if path.exists() {
        let saved = std::fs::read_to_string(&path)
            .with_context(|| format!("nao foi possivel ler {}", path.display()))?;
        if saved.trim() != current {
            bail!(
                "chave do servidor mudou! salvo={}, recebido={}. Remova {} se a troca foi intencional.",
                saved.trim(),
                server_key.fingerprint(),
                path.display()
            );
        }
        return Ok(());
    }
    std::fs::write(&path, &current)
        .with_context(|| format!("nao foi possivel gravar {}", path.display()))?;
    println!(
        "TOFU: chave do servidor salva ({}).",
        server_key.fingerprint()
    );
    Ok(())
}

async fn read_envelope(recv: &mut quinn::RecvStream) -> Result<Envelope> {
    let mut prefix = [0u8; LEN_PREFIX];
    recv.read_exact(&mut prefix).await?;
    let len = read_len_prefix(prefix);
    tracing::warn!(len, "read_envelope: prefixo recebido");
    let mut payload = vec![0u8; len];
    recv.read_exact(&mut payload).await?;
    let env = decode_frame(&payload)?;
    tracing::warn!(message = ?env.message, "read_envelope: envelope recebido");
    Ok(env)
}

async fn write_envelope(send: &mut quinn::SendStream, envelope: &Envelope) -> Result<()> {
    let frame = encode_frame(envelope)?;
    send.write_all(&frame).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use farol_core::crypto::{Identity, SignatureBytes};
    use farol_core::session_proto::UpdateManifest;

    fn manifest_for(maint: &Identity, version: &str, data: &[u8], url: String) -> UpdateManifest {
        let mut m = UpdateManifest {
            version: version.into(),
            min_version: "0.0.1".into(),
            sha256: farol_core::ops::sha256_bytes(data),
            url,
            signature: SignatureBytes::from_bytes([0u8; 64]),
        };
        farol_core::ops::sign_update_manifest(maint, &mut m);
        m
    }

    #[test]
    fn prepara_pacote_verificado_e_recusa_adulterado() {
        let dir = std::env::temp_dir().join(format!("farol-stage-unit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pkg = dir.join("pacote.bin");
        std::fs::write(&pkg, b"conteudo-do-pacote").unwrap();
        let maint = Identity::generate();
        let out = dir.join("staged");
        let opts = farol_update::FetchOptions::default();

        let m = manifest_for(
            &maint,
            "9.9.9",
            b"conteudo-do-pacote",
            format!("file://{}", pkg.display()),
        );
        let staged = stage_update(&m, &maint.public_key(), "0.1.0", &out, &opts).unwrap();
        assert_eq!(std::fs::read(&staged).unwrap(), b"conteudo-do-pacote");
        assert!(staged.ends_with("farol-9.9.9.update"));

        // pacote trocado depois da assinatura
        std::fs::write(&pkg, b"conteudo-malicioso").unwrap();
        let err = stage_update(&m, &maint.public_key(), "0.1.0", &out, &opts).unwrap_err();
        assert!(format!("{err:#}").contains("SHA-256"), "{err:#}");

        // http:// sem opt-in: recusado antes de qualquer rede
        let m_http = manifest_for(&maint, "9.9.9", b"x", "http://127.0.0.1:9/p".into());
        assert!(stage_update(&m_http, &maint.public_key(), "0.1.0", &out, &opts).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
