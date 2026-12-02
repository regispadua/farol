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

async fn do_ping(args: &Args) -> Result<()> {
    let endpoint = quic::make_endpoint(args.insecure)?;
    let connection = quic::connect(&endpoint, args.server, "localhost").await?;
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
    let connection = quic::connect(&endpoint, args.server, "localhost").await?;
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

async fn do_connect(args: &Args, target: DeviceId) -> Result<()> {
    let (connection, device, _server_key) = authenticate(args).await?;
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
        permissions: farol_core::protocol::Permissions::VIEW_ONLY,
        ephemeral_key: eph.public_bytes(),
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
            peer_candidates,
            ..
        } if s == session => {
            let cipher = eph.derive_cipher(&peer_ephemeral_key, &s, true);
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

            if args.test_screen {
                let q = farol_core::session_proto::SessionMessage::QualityConfig {
                    max_fps: 30,
                    bitrate_kbps: 2000,
                    codec: farol_core::session_proto::VideoCodec::RawBgra,
                };
                let ct = cipher.encrypt(1, &q.encode()?)?;
                let relay = Envelope::new(Message::Relay {
                    session: s,
                    from: device,
                    seq: 1,
                    payload: ct,
                });
                let (mut rs, mut rr) = connection.open_bi().await?;
                write_envelope(&mut rs, &relay).await?;
                rs.finish()?;
                let _ =
                    tokio::time::timeout(std::time::Duration::from_secs(2), rr.read_to_end(256))
                        .await;

                let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
                loop {
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        bail!("timeout aguardando quadro de tela");
                    }
                    match tokio::time::timeout(remaining, connection.accept_bi()).await {
                        Ok(Ok((mut s2, mut r2))) => {
                            let env = read_envelope(&mut r2).await?;
                            if let Message::Relay { seq, payload, .. } = env.message {
                                let pt = cipher.decrypt(seq, &payload)?;
                                if let Ok(farol_core::session_proto::SessionMessage::VideoFrame {
                                    width,
                                    height,
                                    codec,
                                    data,
                                    ..
                                }) = farol_core::session_proto::SessionMessage::decode(&pt)
                                {
                                    println!(
                                        "quadro recebido: {width}x{height} codec={codec:?} bytes={}",
                                        data.len()
                                    );
                                    s2.finish().ok();
                                    break;
                                }
                            }
                            s2.finish().ok();
                        }
                        Ok(Err(err)) => bail!("conexao encerrada: {err}"),
                        Err(_) => bail!("timeout aguardando quadro de tela"),
                    }
                }
            }

            if let Some(text) = &args.send {
                let ct = cipher.encrypt(1, text.as_bytes())?;
                let relay = Envelope::new(Message::Relay {
                    session: s,
                    from: device,
                    seq: 1,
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
                                let text = String::from_utf8_lossy(&pt);
                                println!("relay recebido: from={from} payload={text}");
                                s2.finish().ok();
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
    let mut payload = vec![0u8; len];
    recv.read_exact(&mut payload).await?;
    Ok(decode_frame(&payload)?)
}

async fn write_envelope(send: &mut quinn::SendStream, envelope: &Envelope) -> Result<()> {
    let frame = encode_frame(envelope)?;
    send.write_all(&frame).await?;
    Ok(())
}
