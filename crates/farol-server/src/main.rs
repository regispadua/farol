//! Servidor de sinalizacao e relay do Farol.

mod identity_store;
mod quic;
mod registry;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context, Result};
use clap::Parser;
use farol_core::crypto::Identity;
use farol_core::framing::{LEN_PREFIX, decode_frame, encode_frame, read_len_prefix};
use farol_core::ids::DeviceId;
use farol_core::protocol::{
    DEFAULT_REGISTRATION_TTL_SECS, Envelope, ErrorCode, Message, auth_signing_payload,
    hello_ack_signing_payload,
};
use tracing_subscriber::EnvFilter;

use crate::registry::{Registration, Registry};

/// Servidor de sinalizacao e relay do Farol.
#[derive(Debug, Parser)]
#[command(version, about = "Servidor de sinalizacao e relay do Farol")]
struct Args {
    /// Endereco UDP de escuta.
    #[arg(long, default_value = "0.0.0.0:47800", env = "FAROL_BIND")]
    bind: SocketAddr,

    /// Diretorio de dados (identidade do servidor).
    #[arg(long, env = "FAROL_DATA_DIR")]
    data_dir: Option<PathBuf>,

    /// Nivel de log (error, warn, info, debug, trace).
    #[arg(long, default_value = "info", env = "FAROL_LOG")]
    log: String,
}

struct ServerState {
    identity: Arc<Identity>,
    registry: Registry,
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

    let server = quic::QuicServer::bind(args.bind)?;
    tracing::info!(address = %server.local_addr()?, "escutando QUIC");

    let state = Arc::new(ServerState {
        identity,
        registry: Registry::new(),
    });

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                tracing::info!("sinal de encerramento recebido");
                break;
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
        _ => {
            let response = Envelope::new(Message::Error {
                code: ErrorCode::UNAUTHORIZED,
                message: "faca hello/authenticate antes de outras mensagens".into(),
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
