//! Servidor de sinalizacao e relay do Farol.
//!
//! Fase 0: sobe o socket UDP, registra a versao e encerra com Ctrl+C.
//! O protocolo QUIC e as tabelas de dispositivos entram na fase 1.

use std::net::SocketAddr;

use anyhow::Context;
use clap::Parser;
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
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .or_else(|_| EnvFilter::try_new(&args.log))
                .context("nivel de log invalido")?,
        )
        .init();

    tracing::info!(
        version = farol_core::VERSION,
        protocol = farol_core::PROTOCOL_VERSION,
        "farol-server iniciando"
    );

    let socket = tokio::net::UdpSocket::bind(args.bind)
        .await
        .with_context(|| format!("nao foi possivel escutar em {}", args.bind))?;

    tracing::info!(
        address = %socket.local_addr()?,
        "escutando (esqueleto da fase 0, sem sinalizacao ainda)"
    );

    let mut buffer = [0u8; 2048];
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                tracing::info!("sinal de encerramento recebido");
                break;
            }
            received = socket.recv_from(&mut buffer) => {
                match received {
                    Ok((size, from)) => {
                        tracing::debug!(bytes = size, %from, "datagrama recebido, ignorado ate a fase 1");
                    }
                    Err(error) => tracing::warn!(%error, "falha ao ler datagrama"),
                }
            }
        }
    }

    Ok(())
}
