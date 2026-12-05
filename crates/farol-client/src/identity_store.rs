//! Guarda a identidade do cliente em disco.
//!
//! A semente Ed25519 nunca deve ficar legivel por outros usuarios. No Unix o
//! arquivo e gravado com `0600`; no Windows ele e selado com DPAPI no escopo do
//! usuario atual. Arquivos antigos (32 bytes crus) continuam aceitos e sao
//! migrados para o formato selado na primeira leitura.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use farol_core::crypto::{Identity, KEY_LEN};

const SECRET_FILE: &str = "identity.key";

#[cfg(windows)]
const USER_SECRET_LABEL: &str = "farol-identity-v1";

/// Diretorio de dados padrao do cliente.
pub fn default_data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            return PathBuf::from(local).join("FarolClient");
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("farol-client");
    }
    PathBuf::from(".farol-client")
}

/// Carrega a identidade do diretorio, criando uma nova se nao existir.
pub fn load_or_create(data_dir: &Path) -> Result<(Identity, bool)> {
    fs::create_dir_all(data_dir)
        .with_context(|| format!("nao foi possivel criar {}", data_dir.display()))?;

    let secret_path = data_dir.join(SECRET_FILE);
    if secret_path.exists() {
        let bytes = fs::read(&secret_path)
            .with_context(|| format!("nao foi possivel ler {}", secret_path.display()))?;
        let seed = decode_seed(&bytes)?;
        let identity = Identity::from_secret_bytes(&seed);
        // Migra sementes antigas em claro para o formato selado. Falha aqui
        // (disco somente leitura) nao impede o uso da identidade.
        #[cfg(windows)]
        if !bytes.starts_with(farol_vault::SEALED_USER_SECRET_MAGIC)
            && let Err(err) = write_secret(&secret_path, &seed)
        {
            tracing::warn!(%err, "nao foi possivel migrar identity.key para DPAPI");
        }
        return Ok((identity, false));
    }

    let identity = Identity::generate();
    let seed = identity.to_secret_bytes();
    write_secret(&secret_path, &seed)?;
    Ok((identity, true))
}

/// Decodifica a semente, aceitando o formato selado e o legado em claro.
fn decode_seed(bytes: &[u8]) -> Result<[u8; KEY_LEN]> {
    #[cfg(windows)]
    if let Some(blob) = bytes.strip_prefix(farol_vault::SEALED_USER_SECRET_MAGIC) {
        let seed = farol_vault::open_user_secret(USER_SECRET_LABEL, blob)
            .context("identity.key selado nao pode ser aberto (outro usuario/maquina?)")?;
        return seed
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("arquivo de identidade com tamanho invalido"));
    }
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("arquivo de identidade com tamanho invalido"))
}

/// Grava a semente de forma atomica, selando-a com DPAPI no Windows.
fn write_secret(path: &Path, seed: &[u8; KEY_LEN]) -> Result<()> {
    #[cfg(windows)]
    let stored = {
        let mut blob = farol_vault::SEALED_USER_SECRET_MAGIC.to_vec();
        blob.extend_from_slice(
            &farol_vault::seal_user_secret(USER_SECRET_LABEL, seed).context("DPAPI")?,
        );
        blob
    };
    #[cfg(not(windows))]
    let stored = seed.to_vec();

    let tmp = path.with_extension("part");
    fs::write(&tmp, &stored)
        .with_context(|| format!("nao foi possivel gravar {}", tmp.display()))?;
    restrict_permissions(&tmp)?;
    fs::rename(&tmp, path)
        .with_context(|| format!("nao foi possivel instalar {}", path.display()))?;
    Ok(())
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
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identidade_persiste_e_rele_o_mesmo_id() {
        let dir = std::env::temp_dir().join(format!("farol-id-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let (first, created) = load_or_create(&dir).unwrap();
        assert!(created);
        let (second, created) = load_or_create(&dir).unwrap();
        assert!(!created);
        assert_eq!(first.public_key(), second.public_key());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn aceita_e_migra_arquivo_legado_em_claro() {
        let dir = std::env::temp_dir().join(format!("farol-id-legacy-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let legacy = Identity::generate();
        fs::write(dir.join(SECRET_FILE), legacy.to_secret_bytes().as_ref()).unwrap();
        let (loaded, created) = load_or_create(&dir).unwrap();
        assert!(!created);
        assert_eq!(loaded.public_key(), legacy.public_key());
        #[cfg(windows)]
        {
            let stored = fs::read(dir.join(SECRET_FILE)).unwrap();
            assert!(stored.starts_with(farol_vault::SEALED_USER_SECRET_MAGIC));
            assert!(
                !stored
                    .windows(legacy.to_secret_bytes().len())
                    .any(|w| { w == legacy.to_secret_bytes().as_ref() })
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
