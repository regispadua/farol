//! Agente residente do Farol.

mod identity_store;
#[cfg(target_os = "linux")]
#[allow(dead_code)]
mod linux_media;
#[allow(dead_code)]
mod media;
mod quic;
#[cfg(target_os = "windows")]
#[allow(dead_code)]
mod windows_media;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::Parser;
use farol_core::framing::{LEN_PREFIX, decode_frame, encode_frame, read_len_prefix};
use farol_core::protocol::{Envelope, Message, auth_signing_payload, hello_ack_signing_payload};
use tracing_subscriber::EnvFilter;

/// Servico residente que hospeda a sessao remota no Farol.
#[derive(Debug, Parser)]
#[command(version, about = "Agente residente do Farol")]
struct Args {
    /// Diretorio de dados (identidade e configuracoes).
    #[arg(long, env = "FAROL_DATA_DIR")]
    data_dir: Option<PathBuf>,

    /// Registra este dispositivo no servidor e aguarda conexoes.
    #[arg(long)]
    register: bool,

    /// Endereco do servidor de sinalizacao.
    #[arg(long, default_value = "127.0.0.1:47800", env = "FAROL_SERVER")]
    server: SocketAddr,

    /// Aceita certificado autoassinado (apenas desenvolvimento).
    #[arg(long)]
    insecure: bool,

    /// Aceita todas as ofertas de conexao (fase 1D, sem prompt).
    #[arg(long)]
    accept_all: bool,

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

    let data_dir = args
        .data_dir
        .clone()
        .unwrap_or_else(identity_store::default_data_dir);
    let (identity, created) = identity_store::load_or_create(&data_dir)?;
    let public_key = identity.public_key();
    let device = public_key.device_id();

    tracing::info!(
        version = farol_core::VERSION,
        created,
        data_dir = %data_dir.display(),
        "identidade carregada"
    );

    println!("Dispositivo : {device}");
    println!("Impressao   : {}", public_key.fingerprint());
    println!("Dados       : {}", data_dir.display());

    if created {
        println!();
        println!("Identidade nova criada. Guarde a impressao digital: ela e o que");
        println!("o outro lado deve conferir antes de confiar neste dispositivo.");
    }

    if args.register {
        let connection = do_register(&args, &data_dir, &identity).await?;
        println!("aguardando ofertas de conexao (Ctrl+C para sair)");
        listen_loop(connection, device, args.accept_all).await?;
        return Ok(());
    }

    tracing::info!("aguardando encerramento (Ctrl+C); captura de tela chega na fase 2");
    tokio::signal::ctrl_c()
        .await
        .context("falha ao aguardar sinal de encerramento")?;
    Ok(())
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

async fn do_register(
    args: &Args,
    data_dir: &Path,
    identity: &farol_core::crypto::Identity,
) -> Result<quinn::Connection> {
    let device = identity.public_key().device_id();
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

    tofu_check(data_dir, &args.server, &server_key)?;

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
            println!("registrado: {device}");
            println!("servidor: {}", server_key.fingerprint());
            println!("expira_em_s: {expires_in_secs}");
            Ok(connection)
        }
        Message::Error { code, message } => {
            bail!("servidor recusou ({:?}): {message}", code);
        }
        other => bail!("resposta inesperada: {other:?}"),
    }
}

async fn listen_loop(
    connection: quinn::Connection,
    device: farol_core::ids::DeviceId,
    accept_all: bool,
) -> Result<()> {
    let sessions: std::sync::Arc<
        tokio::sync::RwLock<
            std::collections::HashMap<
                farol_core::ids::SessionId,
                farol_core::crypto::session::SessionCipher,
            >,
        >,
    > = Default::default();
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                tracing::info!("encerrando agente");
                return Ok(());
            }
            stream = connection.accept_bi() => {
                let (mut send, mut recv) = match stream {
                    Ok(s) => s,
                    Err(quinn::ConnectionError::ApplicationClosed(_)) => return Ok(()),
                    Err(quinn::ConnectionError::ConnectionClosed(_)) => return Ok(()),
                    Err(err) => return Err(err.into()),
                };
                let conn = connection.clone();
                let sessions = sessions.clone();
                tokio::spawn(async move {
                    if let Err(err) = handle_server_stream(&conn, device, &sessions, &mut send, &mut recv, accept_all).await {
                        tracing::debug!(%err, "stream do servidor encerrado");
                    }
                });
            }
        }
    }
}

async fn handle_server_stream(
    conn: &quinn::Connection,
    device: farol_core::ids::DeviceId,
    sessions: &tokio::sync::RwLock<
        std::collections::HashMap<
            farol_core::ids::SessionId,
            farol_core::crypto::session::SessionCipher,
        >,
    >,
    send: &mut quinn::SendStream,
    recv: &mut quinn::RecvStream,
    accept_all: bool,
) -> Result<()> {
    let envelope = read_envelope(recv).await?;
    envelope.validate()?;
    match envelope.message {
        Message::ConnectOffer {
            session,
            from,
            from_key,
            permissions,
            ephemeral_key: peer_eph,
        } => {
            tracing::info!(%session, %from, ?permissions, "oferta de conexao recebida");
            println!(
                "oferta: sessao={session} de={from} chave={}",
                from_key.fingerprint()
            );
            let eph = if accept_all {
                Some(farol_core::crypto::session::EphemeralKeyPair::generate()?)
            } else {
                None
            };
            let p2p_sock = tokio::net::UdpSocket::bind("0.0.0.0:0").await.ok();
            let candidates = p2p_sock
                .as_ref()
                .and_then(|s| s.local_addr().ok())
                .map(|a| vec![a.to_string()])
                .unwrap_or_default();
            let response = if let Some(ref eph) = eph {
                println!("aceitando sessao {session}");
                Envelope::new(Message::ConnectAccept {
                    session,
                    ephemeral_key: eph.public_bytes(),
                    candidates,
                })
            } else {
                println!("recusando sessao {session} (use --accept-all para aceitar)");
                Envelope::new(Message::ConnectReject {
                    session,
                    reason: farol_core::protocol::RejectReason::Denied,
                })
            };
            write_envelope(send, &response).await?;
            if let Some(eph) = eph {
                let ready = read_envelope(recv).await?;
                ready.validate()?;
                if let Message::SessionReady {
                    session,
                    peer,
                    role,
                    peer_ephemeral_key,
                    ..
                } = ready.message
                {
                    let key_to_use = if peer_ephemeral_key != [0u8; 32] {
                        peer_ephemeral_key
                    } else {
                        peer_eph
                    };
                    let cipher = eph.derive_cipher(&key_to_use, &session, false);
                    if let Some(sock) = p2p_sock {
                        let probe_cipher = eph.derive_cipher(&key_to_use, &session, false);
                        tokio::spawn(async move {
                            let mut buf = [0u8; 512];
                            let deadline =
                                tokio::time::Instant::now() + std::time::Duration::from_secs(2);
                            while let Ok(Ok((n, addr))) =
                                tokio::time::timeout_at(deadline, sock.recv_from(&mut buf)).await
                            {
                                if let Ok(pt) = probe_cipher.decrypt(0, &buf[..n])
                                    && pt == b"farol-p2p-probe"
                                    && let Ok(ack) = probe_cipher.encrypt(0, b"farol-p2p-ack")
                                {
                                    let _ = sock.send_to(&ack, addr).await;
                                    break;
                                }
                            }
                        });
                    }
                    sessions.write().await.insert(session, cipher);
                    println!("sessao pronta: {session} peer={peer} papel={role:?}");
                }
            }
        }
        Message::Relay {
            session,
            from,
            seq,
            payload,
        } => {
            let pt = {
                let guard = sessions.read().await;
                let Some(cipher) = guard.get(&session) else {
                    tracing::warn!(%session, "relay para sessao sem cifra");
                    return Ok(());
                };
                cipher.decrypt(seq, &payload)?
            };
            if let Ok(smsg) = farol_core::session_proto::SessionMessage::decode(&pt) {
                match smsg {
                    farol_core::session_proto::SessionMessage::QualityConfig { codec, .. } => {
                        use crate::media::ScreenCapturer;
                        #[cfg(target_os = "windows")]
                        let mut capturer = crate::windows_media::WindowsMedia::new();
                        #[cfg(target_os = "linux")]
                        let mut capturer = crate::linux_media::LinuxMedia::new();
                        #[cfg(not(any(target_os = "windows", target_os = "linux")))]
                        let mut capturer = crate::media::HeadlessMedia::new(1280, 720);

                        let frame = capturer.capture_frame(0, codec);
                        if let Ok(encoded) = frame.encode() {
                            let reply_ct = {
                                let guard = sessions.read().await;
                                let Some(cipher) = guard.get(&session) else {
                                    return Ok(());
                                };
                                cipher.encrypt(seq + 1, &encoded)?
                            };
                            let resp = Envelope::new(Message::Relay {
                                session,
                                from: device,
                                seq: seq + 1,
                                payload: reply_ct,
                            });
                            if let Ok((mut s, mut r)) = conn.open_bi().await {
                                let _ = write_envelope(&mut s, &resp).await;
                                let _ = s.finish();
                                let _ = tokio::time::timeout(
                                    std::time::Duration::from_secs(2),
                                    r.read_to_end(256),
                                )
                                .await;
                            }
                        }
                    }
                    farol_core::session_proto::SessionMessage::InputEvent { event } => {
                        use crate::media::InputInjector;
                        #[cfg(target_os = "windows")]
                        let mut injector = crate::windows_media::WindowsMedia::new();
                        #[cfg(target_os = "linux")]
                        let mut injector = crate::linux_media::LinuxMedia::new();
                        #[cfg(not(any(target_os = "windows", target_os = "linux")))]
                        let mut injector = crate::media::HeadlessMedia::new(1280, 720);

                        injector.inject(&event);
                        tracing::info!(?event, "evento de entrada injetado");
                    }
                    other => {
                        tracing::debug!(?other, "mensagem de sessao recebida");
                    }
                }
                send.finish().ok();
                return Ok(());
            }
            let text = String::from_utf8_lossy(&pt);
            println!("relay recebido: session={session} from={from} seq={seq} payload={text}");
            if !text.starts_with("echo:") {
                let reply_ct = {
                    let guard = sessions.read().await;
                    let Some(cipher) = guard.get(&session) else {
                        return Ok(());
                    };
                    cipher.encrypt(seq + 1, format!("echo:{text}").as_bytes())?
                };
                let echo = Envelope::new(Message::Relay {
                    session,
                    from: device,
                    seq: seq + 1,
                    payload: reply_ct,
                });
                if let Ok((mut s, mut r)) = conn.open_bi().await {
                    let _ = write_envelope(&mut s, &echo).await;
                    let _ = s.finish();
                    let _ =
                        tokio::time::timeout(std::time::Duration::from_secs(2), r.read_to_end(256))
                            .await;
                }
            }
        }
        Message::Ping { nonce } => {
            write_envelope(send, &Envelope::new(Message::Pong { nonce })).await?;
        }
        other => {
            tracing::debug!(?other, "mensagem ignorada");
        }
    }
    send.finish().ok();
    Ok(())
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
