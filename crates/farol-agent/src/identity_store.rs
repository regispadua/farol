//! Guarda a identidade do dispositivo em disco.
//!
//! O arquivo tem 32 bytes: a semente Ed25519. Fase 0 grava com permissao
//! restrita no Unix; no Windows a protecao por DPAPI entra na fase 4.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use farol_core::crypto::{Identity, KEY_LEN};

const SECRET_FILE: &str = "identity.key";

/// Diretorio de dados padrao do agente.
pub fn default_data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            return PathBuf::from(local).join("Farol");
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("farol");
    }
    PathBuf::from(".farol")
}

/// Carrega a identidade do diretorio, criando uma nova se nao existir.
pub fn load_or_create(data_dir: &Path) -> Result<(Identity, bool)> {
    fs::create_dir_all(data_dir)
        .with_context(|| format!("nao foi possivel criar {}", data_dir.display()))?;

    let secret_path = data_dir.join(SECRET_FILE);
    if secret_path.exists() {
        let bytes = fs::read(&secret_path)
            .with_context(|| format!("nao foi possivel ler {}", secret_path.display()))?;
        let array: [u8; KEY_LEN] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("arquivo de identidade com tamanho invalido"))?;
        return Ok((Identity::from_secret_bytes(&array), false));
    }

    let identity = Identity::generate();
    let secret = identity.to_secret_bytes();
    fs::write(&secret_path, secret.as_ref())
        .with_context(|| format!("nao foi possivel gravar {}", secret_path.display()))?;
    restrict_permissions(&secret_path)?;
    Ok((identity, true))
}

#[cfg(unix)]
fn restrict_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut permissions = fs::metadata(path)?.permissions();
    permissions.set_mode(0o600);
    fs::set_permissions(path, permissions)?;
    Ok(())
}

#[cfg(not(unix))]
fn restrict_permissions(_path: &Path) -> Result<()> {
    // TODO(fase 4): proteger com DPAPI no Windows.
    Ok(())
}
