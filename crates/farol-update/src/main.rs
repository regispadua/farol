//! `farol-update`: obtem, verifica, aplica e reverte atualizacoes assinadas.

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{Args as ClapArgs, Parser, Subcommand};
use farol_core::crypto::PublicKey;
use farol_update::{ApplyRequest, FetchOptions};

#[derive(Debug, Parser)]
#[command(
    version,
    about = "Atualizacao assinada do Farol (obter, aplicar, reverter)"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Debug, ClapArgs)]
struct Net {
    /// CA (PEM) fixa para HTTPS; sem ela usa os certificados do SO.
    #[arg(long)]
    ca: Option<PathBuf>,
    /// Permite http:// (integridade pelo SHA-256 assinado, mas sem sigilo).
    #[arg(long)]
    allow_http: bool,
    /// Tamanho maximo do pacote em bytes.
    #[arg(long, default_value_t = farol_update::DEFAULT_MAX_BYTES)]
    max_bytes: u64,
}

impl Net {
    fn options(&self) -> Result<FetchOptions> {
        Ok(FetchOptions {
            allow_http: self.allow_http,
            ca_roots: match &self.ca {
                Some(p) => farol_update::load_ca_pem(p)?,
                None => Vec::new(),
            },
            max_bytes: self.max_bytes,
            ..FetchOptions::default()
        })
    }
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Obtem manifesto + pacote, verifica tudo e prepara em `--dir`.
    Fetch {
        /// Manifesto: https://, http:// (com --allow-http), file:// ou caminho.
        #[arg(long)]
        manifest: String,
        /// Chave publica (hex) do mantenedor.
        #[arg(long, env = "FAROL_MAINTAINER_KEY")]
        key: String,
        /// Versao instalada.
        #[arg(long)]
        current_version: String,
        /// Diretorio de preparo.
        #[arg(long)]
        dir: PathBuf,
        #[command(flatten)]
        net: Net,
    },
    /// Verifica de novo e troca o binario alvo (com backup e reversao automatica).
    Apply {
        /// Manifesto (mesmas origens de `fetch`).
        #[arg(long)]
        manifest: String,
        /// Pacote ja preparado.
        #[arg(long)]
        package: PathBuf,
        /// Chave publica (hex) do mantenedor.
        #[arg(long, env = "FAROL_MAINTAINER_KEY")]
        key: String,
        /// Versao instalada declarada.
        #[arg(long)]
        current_version: String,
        /// Binario a substituir.
        #[arg(long)]
        target: PathBuf,
        /// Diretorio de estado e backups.
        #[arg(long)]
        state_dir: PathBuf,
        /// Argumento do teste de saude no binario novo (repita; ex.: --health-arg=--version).
        #[arg(long = "health-arg", allow_hyphen_values = true)]
        health_args: Vec<String>,
        /// Tempo maximo do teste de saude (s).
        #[arg(long, default_value_t = 15)]
        health_timeout_secs: u64,
        #[command(flatten)]
        net: Net,
    },
    /// Restaura o binario anterior (acao local do administrador).
    Rollback {
        /// Diretorio de estado.
        #[arg(long)]
        state_dir: PathBuf,
    },
    /// Mostra o estado registrado.
    Status {
        /// Diretorio de estado.
        #[arg(long)]
        state_dir: PathBuf,
    },
}

fn main() -> Result<()> {
    rustls::crypto::ring::default_provider()
        .install_default()
        .ok();
    match Cli::parse().cmd {
        Cmd::Fetch {
            manifest,
            key,
            current_version,
            dir,
            net,
        } => {
            let opts = net.options()?;
            let key = PublicKey::from_hex(&key).context("--key invalida")?;
            let m = farol_update::fetch_manifest(&manifest, &opts)?;
            let path = farol_update::stage(&m, &key, &current_version, &dir, &opts)?;
            println!(
                "preparado (nao executado): versao={} -> {}",
                m.version,
                path.display()
            );
        }
        Cmd::Apply {
            manifest,
            package,
            key,
            current_version,
            target,
            state_dir,
            health_args,
            health_timeout_secs,
            net,
        } => {
            let opts = net.options()?;
            let key = PublicKey::from_hex(&key).context("--key invalida")?;
            let m = farol_update::fetch_manifest(&manifest, &opts)?;
            let state = farol_update::apply(&ApplyRequest {
                manifest: &m,
                package: &package,
                maintainer: &key,
                current_version: &current_version,
                target: &target,
                state_dir: &state_dir,
                health_args: (!health_args.is_empty()).then_some(health_args),
                health_timeout: Duration::from_secs(health_timeout_secs),
            })?;
            println!(
                "aplicado: {} -> {} em {} (backup {})",
                state.previous_version,
                state.new_version,
                state.target.display(),
                state.backup.display()
            );
        }
        Cmd::Rollback { state_dir } => {
            let state = farol_update::rollback(&state_dir)?;
            println!(
                "revertido: {} -> {} em {}",
                state.new_version,
                state.previous_version,
                state.target.display()
            );
        }
        Cmd::Status { state_dir } => match farol_update::read_state(&state_dir)? {
            Some(s) => println!("{}", serde_json::to_string_pretty(&s)?),
            None => println!("nenhuma atualizacao registrada"),
        },
    }
    Ok(())
}
