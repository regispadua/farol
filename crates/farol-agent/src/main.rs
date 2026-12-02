//! Agente residente do Farol.
//!
//! Fase 0: cria ou carrega a identidade do dispositivo e mostra ID e
//! impressao digital. Captura de tela e injecao de entrada entram na fase 2.

mod identity_store;

use std::path::PathBuf;

use anyhow::Context;
use clap::Parser;
use tracing_subscriber::EnvFilter;

/// Servico residente que hospeda a sessao remota no Farol.
#[derive(Debug, Parser)]
#[command(version, about = "Agente residente do Farol")]
struct Args {
    /// Diretorio de dados (identidade e configuracoes).
    #[arg(long, env = "FAROL_DATA_DIR")]
    data_dir: Option<PathBuf>,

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

    let data_dir = args
        .data_dir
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
        println!("\nIdentidade nova criada. Guarde a impressao digital: ela e o que");
        println!("o outro lado deve conferir antes de confiar neste dispositivo.");
    }

    tracing::info!("aguardando encerramento (Ctrl+C); captura de tela chega na fase 2");
    tokio::signal::ctrl_c()
        .await
        .context("falha ao aguardar sinal de encerramento")?;

    Ok(())
}
