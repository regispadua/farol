//! Servidor de sinalizacao e relay do Farol.

mod quic;

use std::net::SocketAddr;

use anyhow::{Context, Result};
use clap::Parser;
use farol_core::framing::{LEN_PREFIX, decode_frame, encode_frame, read_len_prefix};
use farol_core::protocol::{Envelope, Message};
use tracing_subscriber::EnvFilter;

/// Servidor de sinalizacao e relay do Farol.
#[derive(Debug, Parser)]
#[command(version, about = "Servidor de sinalizacao e relay do Farol")]
struct Args {
    /// Endereco UDP de escuta.
    #[arg(long, default_value = "0.0.0.0:47800", env = "FAROL_BIND")]
    bind: SocketAddr,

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

    tracing::info!(
        version = farol_core::VERSION,
        protocol = farol_core::PROTOCOL_VERSION,
        "farol-server iniciando"
    );

    let server = quic::QuicServer::bind(args.bind)?;
    tracing::info!(address = %server.local_addr()?, "escutando QUIC");

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                tracing::info!("sinal de encerramento recebido");
                break;
            }
            incoming = server.endpoint.accept() => {
                let Some(incoming) = incoming else { break };
                tokio::spawn(async move {
                    match incoming.await {
                        Ok(connection) => {
                            if let Err(err) = handle_connection(connection).await {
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

async fn handle_connection(connection: quinn::Connection) -> Result<()> {
    let remote = connection.remote_address();
    tracing::info!(%remote, "conexao aceita");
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
        tokio::spawn(async move {
            if let Err(err) = handle_bi(&mut send, &mut recv).await {
                tracing::debug!(%err, "stream encerrado");
            }
        });
    }
}

async fn handle_bi(send: &mut quinn::SendStream, recv: &mut quinn::RecvStream) -> Result<()> {
    let envelope = read_envelope(recv).await?;
    envelope.validate()?;
    tracing::debug!(?envelope.message, "mensagem recebida");

    let response = match envelope.message {
        Message::Ping { nonce } => Some(Envelope::new(Message::Pong { nonce })),
        _ => Some(Envelope::new(Message::Error {
            code: farol_core::protocol::ErrorCode::UNAUTHORIZED,
            message: "fase 1B: apenas ping implementado".into(),
        })),
    };

    if let Some(response) = response {
        write_envelope(send, &response).await?;
    }
    send.finish()?;
    Ok(())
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
