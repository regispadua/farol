//! Servidor de sinalizacao e relay do Farol.

mod identity_store;
mod quic;
mod registry;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context, Result};
use clap::Parser;
use farol_core::crypto::Identity;
use farol_core::framing::{LEN_PREFIX, decode_frame, encode_frame, read_len_prefix};
use farol_core::ids::{DeviceId, SessionId};
use farol_core::protocol::{
    DEFAULT_REGISTRATION_TTL_SECS, Envelope, ErrorCode, Message, Permissions, RejectReason,
    SessionRole, auth_signing_payload, hello_ack_signing_payload,
};
use tokio::sync::RwLock;
use tracing_subscriber::EnvFilter;

use crate::registry::{Registration, Registry};

/// Tempo maximo sem atividade de relay para considerar uma sessao abandonada.
const SESSION_TTL: std::time::Duration = std::time::Duration::from_secs(600);

/// Servidor de sinalizacao e relay do Farol.
#[derive(Debug, Parser)]
#[command(version, about = "Servidor de sinalizacao e relay do Farol")]
struct Args {
    /// Endereco UDP de escuta.
    #[arg(long, default_value = "0.0.0.0:47800", env = "FAROL_BIND")]
    bind: SocketAddr,

    /// Ativa o fallback WSS em 0.0.0.0:443 (TCP) para clientes com UDP bloqueado.
    #[arg(long, env = "FAROL_WSS")]
    wss: bool,

    /// Endereco TCP do fallback WSS (implica `--wss`). Padrao: 0.0.0.0:443.
    #[arg(long, env = "FAROL_WSS_BIND")]
    wss_bind: Option<SocketAddr>,

    /// Certificado TLS (PEM, com cadeia) do WSS. Sem ele, autoassinado (dev).
    #[arg(long, env = "FAROL_WSS_CERT", requires = "wss_key")]
    wss_cert: Option<PathBuf>,

    /// Chave privada (PEM) do certificado WSS.
    #[arg(long, env = "FAROL_WSS_KEY", requires = "wss_cert")]
    wss_key: Option<PathBuf>,

    /// Certificado TLS (PEM, com cadeia) do QUIC. Sem ele, reaproveita
    /// `--wss-cert`; sem nenhum, autoassinado (desenvolvimento: clientes
    /// precisam de `--insecure`).
    #[arg(long, env = "FAROL_QUIC_CERT", requires = "quic_key")]
    quic_cert: Option<PathBuf>,

    /// Chave privada (PEM) do certificado QUIC.
    #[arg(long, env = "FAROL_QUIC_KEY", requires = "quic_cert")]
    quic_key: Option<PathBuf>,

    /// Endereco UDP do ponto de encontro do hole punching P2P.
    /// Padrao: IP de `--bind` com a porta seguinte (ex.: 47801).
    #[arg(long, env = "FAROL_PUNCH_BIND")]
    punch_bind: Option<SocketAddr>,

    /// Desliga o ponto de encontro P2P (pares ainda tentam candidatos locais).
    #[arg(long)]
    no_punch: bool,

    /// Diretorio de dados (identidade do servidor).
    #[arg(long, env = "FAROL_DATA_DIR")]
    data_dir: Option<PathBuf>,

    /// Nivel de log (error, warn, info, debug, trace).
    #[arg(long, default_value = "info", env = "FAROL_LOG")]
    log: String,
}

#[derive(Clone)]
#[allow(dead_code)]
struct Session {
    controller: DeviceId,
    host: DeviceId,
    permissions: Permissions,
    /// Ultima atividade de relay (para o TTL de sessoes).
    last_seen: Instant,
}

struct ServerState {
    identity: Arc<Identity>,
    registry: Registry,
    sessions: RwLock<HashMap<SessionId, Session>>,
    /// Ponto de encontro do hole punching e a porta UDP anunciada.
    rendezvous: Option<(Arc<farol_net::p2p::Rendezvous>, u16)>,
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
        .unwrap_or_else(identity_store::default_data_dir);
    let (identity, created) = identity_store::load_or_create(&data_dir)?;
    let identity = Arc::new(identity);
    let server_key = identity.public_key();

    tracing::info!(
        version = farol_core::VERSION,
        protocol = farol_core::PROTOCOL_VERSION,
        created,
        server_id = %server_key.fingerprint(),
        data_dir = %data_dir.display(),
        "farol-server iniciando"
    );

    let (quic_certs, quic_key) = match (
        &args.quic_cert,
        &args.quic_key,
        &args.wss_cert,
        &args.wss_key,
    ) {
        (Some(cert), Some(key), _, _) | (None, None, Some(cert), Some(key)) => {
            println!("QUIC TLS: certificado {}", cert.display());
            (
                farol_wss::load_pem_certs(cert)?,
                farol_wss::load_pem_key(key)?,
            )
        }
        _ => {
            println!(
                "QUIC TLS: autoassinado (desenvolvimento; use --quic-cert/--quic-key; clientes precisam de --insecure)"
            );
            let (certs, key) = quic::self_signed_cert()?;
            (certs, key.into())
        }
    };
    let server = quic::QuicServer::bind(args.bind, quic_certs, quic_key)?;
    tracing::info!(address = %server.local_addr()?, "escutando QUIC");

    // Fase 7: ponto de encontro UDP do hole punching (porta seguinte a do QUIC).
    let rendezvous = if args.no_punch {
        println!("Encontro P2P: desligado (--no-punch)");
        None
    } else {
        let quic_addr = server.local_addr()?;
        let punch_addr = args.punch_bind.unwrap_or_else(|| {
            SocketAddr::new(quic_addr.ip(), quic_addr.port().wrapping_add(1).max(1))
        });
        match tokio::net::UdpSocket::bind(punch_addr).await {
            Ok(sock) => {
                let port = sock.local_addr()?.port();
                println!("Encontro P2P: {}", sock.local_addr()?);
                let rv = farol_net::p2p::Rendezvous::new();
                tokio::spawn(rv.clone().serve(sock));
                Some((rv, port))
            }
            Err(err) => {
                println!(
                    "Encontro P2P: indisponivel em {punch_addr} ({err}); pares usam so candidatos locais/relay"
                );
                None
            }
        }
    };

    // Fase 5: fallback WSS (TCP/443) que tunela os mesmos datagramas QUIC.
    if args.wss || args.wss_bind.is_some() {
        let wss_bind = args
            .wss_bind
            .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], farol_wss::DEFAULT_WSS_PORT)));
        let mut quic_target = server.local_addr()?;
        if quic_target.ip().is_unspecified() {
            quic_target.set_ip(if quic_target.is_ipv4() {
                std::net::Ipv4Addr::LOCALHOST.into()
            } else {
                std::net::Ipv6Addr::LOCALHOST.into()
            });
        }
        let listener = tokio::net::TcpListener::bind(wss_bind)
            .await
            .with_context(|| {
                format!("nao foi possivel escutar WSS em {wss_bind} (porta 443 no Linux exige CAP_NET_BIND_SERVICE)")
            })?;
        let tls = match (&args.wss_cert, &args.wss_key) {
            (Some(cert), Some(key)) => {
                println!("WSS TLS: certificado {}", cert.display());
                farol_wss::server_tls_config(
                    farol_wss::load_pem_certs(cert)?,
                    farol_wss::load_pem_key(key)?,
                )?
            }
            _ => {
                println!("WSS TLS: autoassinado (desenvolvimento; use --wss-cert/--wss-key)");
                let (certs, key) = quic::self_signed_cert()?;
                farol_wss::server_tls_config(certs, key.into())?
            }
        };
        println!("WSS fallback: {} -> {quic_target}", listener.local_addr()?);
        tracing::info!(address = %listener.local_addr()?, %quic_target, "escutando WSS (fallback)");
        tokio::spawn(async move {
            if let Err(err) = farol_wss::serve(listener, tls, quic_target).await {
                tracing::error!(%err, "WSS encerrado");
            }
        });
    }

    let state = Arc::new(ServerState {
        identity,
        registry: Registry::new(),
        sessions: RwLock::new(HashMap::new()),
        rendezvous,
    });

    // Tarefa de limpeza de TTL a cada 10 segundos
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(10));
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                tracing::info!("sinal de encerramento recebido");
                break;
            }
            _ = interval.tick() => {
                // Fase 5: TTL real. Dispositivos sem Ping/atividade dentro de
                // `DEFAULT_REGISTRATION_TTL_SECS` sao desregistrados (e a
                // conexao ociosa e fechada); sessoes sem relay por `SESSION_TTL`
                // somem, liberando o host para outra conexao.
                let removed = state
                    .registry
                    .prune(std::time::Duration::from_secs(DEFAULT_REGISTRATION_TTL_SECS))
                    .await;
                if !removed.is_empty() {
                    tracing::info!(count = removed.len(), "registros expirados removidos");
                }
                let now = Instant::now();
                let mut sessions = state.sessions.write().await;
                let before = sessions.len();
                sessions.retain(|_, s| now.saturating_duration_since(s.last_seen) <= SESSION_TTL);
                if sessions.len() != before {
                    tracing::info!(
                        removed = before - sessions.len(),
                        "sessoes expiradas removidas"
                    );
                }
            }
            incoming = server.endpoint.accept() => {
                let Some(incoming) = incoming else { break };
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    match incoming.await {
                        Ok(connection) => {
                            if let Err(err) = handle_connection(state, connection).await {
                                tracing::debug!(%err, "conexao encerrada");
                            }
                        }
                        Err(err) => tracing::debug!(%err, "falha ao aceitar conexao"),
                    }
                });
            }
        }
    }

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

async fn handle_connection(state: Arc<ServerState>, connection: quinn::Connection) -> Result<()> {
    let remote = connection.remote_address();
    let stable_id = connection.stable_id();
    tracing::info!(%remote, "conexao aceita");

    let result = async {
        loop {
            let stream = tokio::select! {
                stream = connection.accept_bi() => stream,
                _ = connection.read_datagram() => continue,
            };
            let (mut send, mut recv) = match stream {
                Ok(s) => s,
                Err(quinn::ConnectionError::ApplicationClosed(_)) => return Ok(()),
                Err(quinn::ConnectionError::ConnectionClosed(_)) => return Ok(()),
                Err(err) => return Err(err.into()),
            };
            let state = Arc::clone(&state);
            let connection = connection.clone();
            tokio::spawn(async move {
                if let Err(err) = handle_bi(state, connection, &mut send, &mut recv).await {
                    tracing::debug!(%err, "stream encerrado");
                }
            });
        }
    }
    .await;

    if let Some(device) = state.registry.device_by_connection(stable_id).await {
        state
            .sessions
            .write()
            .await
            .retain(|_, s| s.controller != device && s.host != device);
    }
    state.registry.remove_connection(stable_id).await;
    tracing::info!(%remote, "conexao removida do registro");
    result
}

async fn handle_bi(
    state: Arc<ServerState>,
    connection: quinn::Connection,
    send: &mut quinn::SendStream,
    recv: &mut quinn::RecvStream,
) -> Result<()> {
    let envelope = read_envelope(recv).await?;
    envelope.validate()?;

    // Fase 5: qualquer mensagem autenticada renova o TTL do dispositivo.
    // Ping e o keepalive periodico; Connect/Relay tambem contam.
    if let Some(device) = state
        .registry
        .device_by_connection(connection.stable_id())
        .await
    {
        state.registry.touch(&device).await;
    }

    match envelope.message {
        Message::Hello {
            device,
            public_key,
            nonce,
        } => {
            handle_hello(state, connection, send, recv, device, public_key, nonce).await?;
        }
        Message::Ping { nonce } => {
            let response = Envelope::new(Message::Pong { nonce });
            write_envelope(send, &response).await?;
        }
        Message::Connect {
            target,
            session,
            permissions,
            ephemeral_key,
            ml_kem_public_key,
            candidates,
            signature,
        } => {
            handle_connect(
                state,
                connection,
                send,
                target,
                session,
                permissions,
                ephemeral_key,
                ml_kem_public_key,
                candidates,
                signature,
            )
            .await?;
        }
        Message::Relay {
            session,
            from,
            seq,
            payload,
        } => {
            handle_relay(state, connection, session, from, seq, payload).await?;
        }
        _ => {
            let response = Envelope::new(Message::Error {
                code: ErrorCode::UNAUTHORIZED,
                message: "mensagem nao permitida neste estado".into(),
            });
            write_envelope(send, &response).await?;
        }
    }

    send.finish().ok();
    Ok(())
}

async fn handle_hello(
    state: Arc<ServerState>,
    connection: quinn::Connection,
    send: &mut quinn::SendStream,
    recv: &mut quinn::RecvStream,
    device: DeviceId,
    public_key: farol_core::crypto::PublicKey,
    client_nonce: [u8; 32],
) -> Result<()> {
    let expected = public_key.device_id();
    if expected != device {
        write_error(
            send,
            ErrorCode::BAD_SIGNATURE,
            "device id nao corresponde a chave publica",
        )
        .await?;
        return Ok(());
    }

    let mut server_nonce = [0u8; 32];
    getrandom::fill(&mut server_nonce).context("falha ao gerar nonce do servidor")?;

    let payload = hello_ack_signing_payload(
        farol_core::PROTOCOL_VERSION,
        &client_nonce,
        &server_nonce,
        device,
        &public_key,
    );
    let signature = state.identity.sign_bytes(&payload);
    let ack = Envelope::new(Message::HelloAck {
        server_key: state.identity.public_key(),
        nonce: server_nonce,
        echo: client_nonce,
        signature,
    });
    write_envelope(send, &ack).await?;

    let auth_env = read_envelope(recv).await?;
    auth_env.validate()?;
    let Message::Authenticate {
        device: auth_device,
        signature: auth_sig,
    } = auth_env.message
    else {
        write_error(
            send,
            ErrorCode::MALFORMED,
            "esperado authenticate apos hello_ack",
        )
        .await?;
        return Ok(());
    };

    if auth_device != device {
        write_error(
            send,
            ErrorCode::BAD_SIGNATURE,
            "device do authenticate diverge",
        )
        .await?;
        return Ok(());
    }

    let auth_payload = auth_signing_payload(
        farol_core::PROTOCOL_VERSION,
        &server_nonce,
        &client_nonce,
        device,
        &state.identity.public_key(),
    );
    if public_key
        .verify(&auth_payload, &auth_sig.to_signature())
        .is_err()
    {
        write_error(
            send,
            ErrorCode::BAD_SIGNATURE,
            "assinatura do cliente invalida",
        )
        .await?;
        return Ok(());
    }

    state
        .registry
        .register(
            device,
            Registration {
                public_key,
                connection,
                last_seen: Instant::now(),
            },
        )
        .await;

    tracing::info!(%device, "dispositivo autenticado");
    let ok = Envelope::new(Message::AuthOk {
        expires_in_secs: DEFAULT_REGISTRATION_TTL_SECS,
    });
    write_envelope(send, &ok).await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_connect(
    state: Arc<ServerState>,
    connection: quinn::Connection,
    send: &mut quinn::SendStream,
    target: DeviceId,
    session: SessionId,
    permissions: Permissions,
    controller_ephemeral_key: [u8; 32],
    controller_ml_kem_public_key: Vec<u8>,
    controller_candidates: Vec<String>,
    controller_signature: farol_core::crypto::SignatureBytes,
) -> Result<()> {
    let stable_id = connection.stable_id();
    let Some(controller) = state.registry.device_by_connection(stable_id).await else {
        write_error(send, ErrorCode::UNAUTHORIZED, "nao autenticado").await?;
        return Ok(());
    };

    let Some(host_reg) = state.registry.get(&target).await else {
        write_error(send, ErrorCode::NOT_FOUND, "host nao encontrado ou offline").await?;
        return Ok(());
    };

    if controller == target {
        write_error(
            send,
            ErrorCode::BAD_SIGNATURE,
            "nao pode conectar a si mesmo",
        )
        .await?;
        return Ok(());
    }

    {
        let sessions = state.sessions.read().await;
        if sessions.values().any(|s| s.host == target) {
            write_error(send, ErrorCode::BUSY, "host ocupado").await?;
            return Ok(());
        }
    }

    let controller_reg = state
        .registry
        .get(&controller)
        .await
        .context("registro do controlador sumiu")?;

    let (mut host_send, mut host_recv) = match host_reg.connection.open_bi().await {
        Ok(s) => {
            tracing::warn!(%session, %target, "ConnectOffer: host open_bi ok");
            s
        }
        Err(err) => {
            write_error(
                send,
                ErrorCode::INTERNAL,
                &format!("falha ao abrir stream: {err}"),
            )
            .await?;
            return Ok(());
        }
    };

    let offer = Envelope::new(Message::ConnectOffer {
        session,
        from: controller,
        from_key: controller_reg.public_key,
        permissions,
        ephemeral_key: controller_ephemeral_key,
        peer_ml_kem_public_key: controller_ml_kem_public_key.clone(),
        signature: controller_signature,
    });
    tracing::warn!(%session, "ConnectOffer: enviando para host");
    if let Err(err) = write_envelope(&mut host_send, &offer).await {
        tracing::warn!(%session, %err, "ConnectOffer: write_envelope(host_send) falhou");
        write_error(
            send,
            ErrorCode::INTERNAL,
            &format!("falha ao enviar offer: {err}"),
        )
        .await?;
        return Ok(());
    }

    let response = match tokio::time::timeout(
        std::time::Duration::from_secs(30),
        read_envelope(&mut host_recv),
    )
    .await
    {
        Ok(Ok(env)) => {
            tracing::warn!(%session, "ConnectAccept: read_envelope(host_recv) ok");
            env
        }
        Ok(Err(err)) => {
            tracing::warn!(%session, %err, "ConnectAccept: read_envelope(host_recv) erro");
            write_error(
                send,
                ErrorCode::INTERNAL,
                &format!("erro ao ler resposta: {err}"),
            )
            .await?;
            return Ok(());
        }
        Err(_) => {
            tracing::warn!(%session, "ConnectAccept: timeout read_envelope(host_recv)");
            write_error(send, ErrorCode::NOT_FOUND, "host nao respondeu a tempo").await?;
            return Ok(());
        }
    };

    match response.message {
        Message::ConnectAccept {
            session: s,
            ephemeral_key: host_ephemeral_key,
            ml_kem_ciphertext: host_ml_kem_ciphertext,
            candidates: host_candidates,
            signature: host_signature,
        } if s == session => {
            tracing::warn!(%session, "ConnectAccept recebido");
            // Fase 7: tokens do encontro P2P (um por papel); o endereco publico de
            // cada lado e observado no proprio socket UDP do P2P, nao no QUIC.
            let punch = state
                .rendezvous
                .as_ref()
                .and_then(|(rv, port)| rv.register(session).ok().map(|tokens| (tokens, *port)));
            let offer = |role: usize| {
                punch.map(|(tokens, port)| farol_core::protocol::PunchOffer {
                    port,
                    token: tokens[role],
                })
            };
            state.sessions.write().await.insert(
                session,
                Session {
                    controller,
                    host: target,
                    permissions,
                    last_seen: Instant::now(),
                },
            );
            let ready_to_controller = Envelope::new(Message::SessionReady {
                session,
                peer: target,
                peer_key: host_reg.public_key,
                role: SessionRole::Controller,
                relay: None,
                peer_ephemeral_key: host_ephemeral_key,
                peer_ml_kem_ciphertext: host_ml_kem_ciphertext.clone(),
                peer_candidates: host_candidates,
                punch: offer(farol_net::p2p::CONTROLLER),
                signature: host_signature,
            });
            write_envelope(send, &ready_to_controller).await?;

            let ready_to_host = Envelope::new(Message::SessionReady {
                session,
                peer: controller,
                peer_key: controller_reg.public_key,
                role: SessionRole::Host,
                relay: None,
                peer_ephemeral_key: controller_ephemeral_key,
                peer_ml_kem_ciphertext: host_ml_kem_ciphertext,
                peer_candidates: controller_candidates,
                punch: offer(farol_net::p2p::HOST),
                signature: host_signature,
            });
            write_envelope(&mut host_send, &ready_to_host).await?;
            host_send.finish().ok();
        }
        Message::ConnectReject { session: s, reason } if s == session => {
            let rej = Envelope::new(Message::ConnectReject { session, reason });
            write_envelope(send, &rej).await?;
            host_send.finish().ok();
        }
        Message::Error { code, message } => {
            let rej = Envelope::new(Message::ConnectReject {
                session,
                reason: RejectReason::Denied,
            });
            let _ = write_envelope(send, &rej).await;
            tracing::debug!(?code, %message, "host respondeu erro");
            host_send.finish().ok();
        }
        other => {
            write_error(
                send,
                ErrorCode::MALFORMED,
                &format!("resposta inesperada do host: {other:?}"),
            )
            .await?;
            host_send.finish().ok();
        }
    }

    Ok(())
}

async fn handle_relay(
    state: Arc<ServerState>,
    connection: quinn::Connection,
    session: SessionId,
    from: DeviceId,
    seq: u64,
    payload: Vec<u8>,
) -> Result<()> {
    let stable_id = connection.stable_id();
    let Some(sender) = state.registry.device_by_connection(stable_id).await else {
        anyhow::bail!("remetente nao autenticado");
    };
    if sender != from {
        anyhow::bail!("campo from nao corresponde ao remetente autenticado");
    }

    let sessions = state.sessions.read().await;
    let Some(sess) = sessions.get(&session).cloned() else {
        anyhow::bail!("sessao desconhecida");
    };
    drop(sessions);

    let dest = if sender == sess.controller {
        sess.host
    } else if sender == sess.host {
        sess.controller
    } else {
        anyhow::bail!("remetente nao participa da sessao");
    };

    // atividade de relay renova o TTL da sessao
    if let Some(s) = state.sessions.write().await.get_mut(&session) {
        s.last_seen = Instant::now();
    }

    let Some(dest_reg) = state.registry.get(&dest).await else {
        anyhow::bail!("destino da sessao offline");
    };

    let (mut send, mut recv) = dest_reg.connection.open_bi().await?;
    let env = Envelope::new(Message::Relay {
        session,
        from,
        seq,
        payload,
    });
    write_envelope(&mut send, &env).await?;
    send.finish()?;
    // drain response to avoid reset; peer may ignore
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), recv.read_to_end(1024)).await;
    Ok(())
}

async fn write_error(send: &mut quinn::SendStream, code: ErrorCode, message: &str) -> Result<()> {
    let envelope = Envelope::new(Message::Error {
        code,
        message: message.into(),
    });
    write_envelope(send, &envelope).await
}

async fn read_envelope(recv: &mut quinn::RecvStream) -> Result<Envelope> {
    let mut prefix = [0u8; LEN_PREFIX];
    recv.read_exact(&mut prefix).await?;
    let len = read_len_prefix(prefix);
    if len > farol_core::protocol::MAX_CONTROL_FRAME {
        anyhow::bail!("frame grande demais");
    }
    let mut payload = vec![0u8; len];
    recv.read_exact(&mut payload).await?;
    let envelope = decode_frame(&payload)?;
    Ok(envelope)
}

async fn write_envelope(send: &mut quinn::SendStream, envelope: &Envelope) -> Result<()> {
    let frame = encode_frame(envelope)?;
    send.write_all(&frame).await?;
    Ok(())
}
