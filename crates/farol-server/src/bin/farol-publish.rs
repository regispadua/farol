//! Ferramenta do mantenedor (Fase 5): chave Ed25519 dedicada, avisos assinados
//! e manifestos de atualizacao assinados.
//!
//! A chave do mantenedor e separada da identidade de servidores, agentes e
//! clientes. Guarde o arquivo da chave fora das maquinas atendidas; so a chave
//! publica (`public-key`) vai para os clientes (`--notice-key`).

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use farol_core::crypto::{Identity, SignatureBytes};
use farol_core::session_proto::{SignedNotice, UpdateManifest};

#[derive(Debug, Parser)]
#[command(
    version,
    about = "Publicacao assinada do Farol (avisos e atualizacoes)"
)]
struct Args {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Gera uma chave nova do mantenedor (falha se o arquivo existir).
    NewKey {
        /// Arquivo da chave privada (hex).
        #[arg(long)]
        out: PathBuf,
    },
    /// Imprime a chave publica (hex) para `--notice-key` dos clientes.
    PublicKey {
        /// Arquivo da chave privada.
        #[arg(long)]
        key: PathBuf,
    },
    /// Assina um aviso e o acrescenta ao arquivo JSON de avisos.
    SignNotice {
        /// Arquivo da chave privada.
        #[arg(long)]
        key: PathBuf,
        /// ID estavel do aviso.
        #[arg(long)]
        id: String,
        /// Titulo.
        #[arg(long)]
        title: String,
        /// Texto.
        #[arg(long)]
        body: String,
        /// Data de publicacao (Unix, s). Padrao: agora.
        #[arg(long)]
        published_at: Option<u64>,
        /// Arquivo JSON (lista) a criar ou ampliar.
        #[arg(long)]
        out: PathBuf,
    },
    /// Assina o manifesto de um pacote de atualizacao.
    SignUpdate {
        /// Arquivo da chave privada.
        #[arg(long)]
        key: PathBuf,
        /// Versao SemVer do pacote.
        #[arg(long)]
        version: String,
        /// Menor versao aceita para este manifesto.
        #[arg(long)]
        min_version: String,
        /// Pacote (o SHA-256 e calculado daqui).
        #[arg(long)]
        package: PathBuf,
        /// Onde o cliente obtem o pacote (`file://...`; HTTP(S) pendente).
        #[arg(long)]
        url: String,
        /// Arquivo JSON do manifesto.
        #[arg(long)]
        out: PathBuf,
    },
}

fn main() -> Result<()> {
    match Args::parse().cmd {
        Cmd::NewKey { out } => {
            if out.exists() {
                bail!("{} ja existe; nao sobrescrevo chave", out.display());
            }
            let id = Identity::generate();
            let secret = id.to_secret_bytes();
            std::fs::write(&out, farol_core::access::hex_lower(&secret[..]))
                .with_context(|| format!("falha ao gravar {}", out.display()))?;
            restrict(&out)?;
            println!("{}", id.public_key());
        }
        Cmd::PublicKey { key } => println!("{}", load_key(&key)?.public_key()),
        Cmd::SignNotice {
            key,
            id,
            title,
            body,
            published_at,
            out,
        } => {
            let maint = load_key(&key)?;
            let mut list: Vec<SignedNotice> = match std::fs::read_to_string(&out) {
                Ok(text) => serde_json::from_str(&text).context("arquivo de avisos invalido")?,
                Err(_) => Vec::new(),
            };
            let mut notice = SignedNotice {
                id,
                title,
                body,
                published_at: published_at.unwrap_or_else(now_secs),
                signature: SignatureBytes::from_bytes([0u8; 64]),
            };
            farol_core::ops::sign_notice(&maint, &mut notice);
            farol_core::ops::verify_notice(&notice, &maint.public_key())?;
            list.retain(|n| n.id != notice.id);
            list.push(notice);
            std::fs::write(&out, serde_json::to_string_pretty(&list)?)?;
            println!(
                "aviso assinado: {} ({} no arquivo)",
                out.display(),
                list.len()
            );
        }
        Cmd::SignUpdate {
            key,
            version,
            min_version,
            package,
            url,
            out,
        } => {
            let maint = load_key(&key)?;
            let data = std::fs::read(&package)
                .with_context(|| format!("falha ao ler {}", package.display()))?;
            let mut manifest = UpdateManifest {
                version,
                min_version,
                sha256: farol_core::ops::sha256_bytes(&data),
                url,
                signature: SignatureBytes::from_bytes([0u8; 64]),
            };
            farol_core::ops::sign_update_manifest(&maint, &mut manifest);
            // valida formato SemVer/assinatura antes de publicar
            farol_core::ops::verify_update_package(&manifest, &data, "0.0.0", &maint.public_key())?;
            std::fs::write(&out, serde_json::to_string_pretty(&manifest)?)?;
            println!(
                "manifesto assinado: {} versao={}",
                out.display(),
                manifest.version
            );
        }
    }
    Ok(())
}

fn load_key(path: &Path) -> Result<Identity> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("falha ao ler {}", path.display()))?;
    let bytes = data_encoding::HEXLOWER_PERMISSIVE
        .decode(text.trim().as_bytes())
        .context("chave do mantenedor nao e hex")?;
    let seed: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .context("chave do mantenedor deve ter 32 bytes")?;
    Ok(Identity::from_secret_bytes(&seed))
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(unix)]
fn restrict(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(not(unix))]
fn restrict(_path: &Path) -> Result<()> {
    Ok(())
}
