//! Cliente controlador do Farol.
//!
//! Fase 0: valida o ID de destino e o endereco do servidor. A conexao QUIC e
//! a janela remota entram na fase 1.

use std::net::SocketAddr;

use anyhow::{Context, bail};
use clap::Parser;
use farol_core::ids::DeviceId;
use tracing_subscriber::EnvFilter;

/// Cliente controlador do Farol.
#[derive(Debug, Parser)]
#[command(version, about = "Cliente controlador do Farol")]
struct Args {
    /// ID do dispositivo que se quer controlar.
    #[arg(short, long)]
    connect: Option<String>,

    /// Endereco do servidor de sinalizacao.
    #[arg(long, default_value = "127.0.0.1:47800", env = "FAROL_SERVER")]
    server: SocketAddr,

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

    let Some(raw_target) = args.connect else {
        println!("farol-client {}", farol_core::VERSION);
        println!();
        println!("Uso: farol-client --connect <ID> [--server <endereco>]");
        println!();
        println!("A janela de controle remoto e a conexao entram na fase 1.");
        return Ok(());
    };

    let target: DeviceId = raw_target
        .parse()
        .with_context(|| format!("ID invalido: {raw_target}"))?;

    tracing::info!(
        %target,
        server = %args.server,
        "destino valido; conexao ainda nao implementada (fase 1)"
    );

    if args.server.port() == 0 {
        bail!("porta do servidor invalida");
    }

    Ok(())
}
