#![deny(unsafe_code)]
#![warn(missing_docs)]
//! Cofre de credenciais do agente Farol.
//!
//! Guarda segredos pequenos (hash Argon2id da senha de acesso nao assistido,
//! segredo TOTP) no cofre nativo do sistema operacional:
//!
//! | Backend | Onde | Protecao |
//! |---|---|---|
//! | `dpapi` | Windows | `CryptProtectData` no escopo do usuario do agente, com entropia por nome |
//! | `secret-service` | Linux | GNOME Keyring/KWallet via D-Bus (colecao padrao) |
//! | `file` | qualquer | arquivo `0600` **sem cifra**; so por escolha explicita (CI/headless) |
//! | memoria | testes | [`MemoryStore`] |
//!
//! `auto` escolhe o nativo do SO e **nunca** cai sozinho para `file`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::{Context, Result, bail};
use zeroize::Zeroizing;

#[cfg(windows)]
mod dpapi;
#[cfg(target_os = "linux")]
mod secret_service_store;

/// Nome da entrada com o hash PHC Argon2id da senha.
pub const PASSWORD_HASH: &str = "password-hash";
/// Nome da entrada com o segredo TOTP base32.
pub const TOTP_SECRET: &str = "totp-secret";

/// Prefixo de arquivo de segredo de usuario selado com DPAPI.
///
/// Fora do Windows o mesmo arquivo e gravado como semente crua com `0600`; o
/// prefixo permite distinguir os dois formatos ao ler.
pub const SEALED_USER_SECRET_MAGIC: &[u8; 8] = b"FAROLDP1";

/// Sela `plain` para o usuario atual (DPAPI no Windows).
///
/// Fora do Windows nao ha DPAPI: o chamador deve manter o formato protegido
/// por permissao de arquivo e nao chamar esta funcao.
pub fn seal_user_secret(label: &str, plain: &[u8]) -> Result<Vec<u8>> {
    #[cfg(windows)]
    {
        dpapi::seal(label, plain)
    }
    #[cfg(not(windows))]
    {
        let _ = (label, plain);
        bail!("DPAPI so existe no Windows")
    }
}

/// Abre `sealed` selado por [`seal_user_secret`] para o usuario atual.
pub fn open_user_secret(label: &str, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    #[cfg(windows)]
    {
        dpapi::unseal(label, sealed)
    }
    #[cfg(not(windows))]
    {
        let _ = (label, sealed);
        bail!("DPAPI so existe no Windows")
    }
}

/// Armazenamento de segredos.
pub trait SecretStore: Send + Sync {
    /// Nome do backend (para logs e `--vault-status`).
    fn backend(&self) -> &'static str;
    /// Grava ou substitui um segredo.
    fn put(&self, name: &str, secret: &[u8]) -> Result<()>;
    /// Le um segredo, se existir.
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>>;
    /// Remove um segredo. `true` se existia.
    fn delete(&self, name: &str) -> Result<bool>;
}

/// Backend pedido na linha de comando.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    /// DPAPI no Windows, Secret Service no Linux.
    Auto,
    /// DPAPI (Windows).
    Dpapi,
    /// Secret Service (Linux).
    SecretService,
    /// Arquivo sem cifra (apenas CI/headless, escolha explicita).
    File,
}

impl std::str::FromStr for Backend {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        Ok(match s {
            "auto" => Self::Auto,
            "dpapi" => Self::Dpapi,
            "secret-service" => Self::SecretService,
            "file" => Self::File,
            other => bail!("cofre desconhecido: {other} (auto|dpapi|secret-service|file)"),
        })
    }
}

/// Recusa nomes que poderiam escapar do diretorio ou colidir.
pub fn validate_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        bail!("nome de segredo invalido: {name:?}");
    }
    Ok(())
}

/// Identificador estavel da instancia (diretorio de dados), para nao misturar
/// segredos de agentes diferentes na mesma conta.
pub fn instance_id(data_dir: &Path) -> String {
    let canon = std::fs::canonicalize(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
    let digest = farol_core::ops::sha256_bytes(canon.to_string_lossy().as_bytes());
    farol_core::access::hex_lower(&digest[..8])
}

/// Abre o cofre escolhido para `data_dir`.
pub fn open(backend: Backend, data_dir: &Path) -> Result<Box<dyn SecretStore>> {
    let dir = data_dir.join("vault");
    match backend {
        Backend::Auto => {
            #[cfg(windows)]
            return open(Backend::Dpapi, data_dir);
            #[cfg(target_os = "linux")]
            return open(Backend::SecretService, data_dir);
            #[cfg(not(any(windows, target_os = "linux")))]
            bail!("sem cofre nativo neste SO; use --vault file conscientemente");
        }
        Backend::Dpapi => {
            #[cfg(windows)]
            return Ok(Box::new(dpapi::DpapiStore::new(dir)?));
            #[cfg(not(windows))]
            bail!("DPAPI so existe no Windows");
        }
        Backend::SecretService => {
            #[cfg(target_os = "linux")]
            return Ok(Box::new(secret_service_store::SecretServiceStore::new(
                instance_id(data_dir),
            )?));
            #[cfg(not(target_os = "linux"))]
            bail!("Secret Service so e suportado no Linux");
        }
        Backend::File => Ok(Box::new(FileStore::new(dir)?)),
    }
}

/// Grava `data` em `path` de forma atomica (arquivo temporario + rename),
/// com permissao `0600` no Unix.
pub(crate) fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension("part");
    std::fs::write(&tmp, data).with_context(|| format!("falha ao gravar {}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(&tmp, path).with_context(|| format!("falha ao gravar {}", path.display()))?;
    Ok(())
}

pub(crate) fn create_private_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("falha ao criar {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Arquivo sem cifra (`0600`). Use apenas em CI/headless sem cofre do SO.
pub struct FileStore {
    dir: PathBuf,
}

impl FileStore {
    /// Abre (e cria) o diretorio.
    pub fn new(dir: PathBuf) -> Result<Self> {
        create_private_dir(&dir)?;
        Ok(Self { dir })
    }

    fn path(&self, name: &str) -> Result<PathBuf> {
        validate_name(name)?;
        Ok(self.dir.join(format!("{name}.secret")))
    }
}

impl SecretStore for FileStore {
    fn backend(&self) -> &'static str {
        "file (sem cifra)"
    }
    fn put(&self, name: &str, secret: &[u8]) -> Result<()> {
        write_private(&self.path(name)?, secret)
    }
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        read_optional(&self.path(name)?).map(|o| o.map(Zeroizing::new))
    }
    fn delete(&self, name: &str) -> Result<bool> {
        remove_optional(&self.path(name)?)
    }
}

pub(crate) fn read_optional(path: &Path) -> Result<Option<Vec<u8>>> {
    match std::fs::read(path) {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("falha ao ler {}", path.display())),
    }
}

pub(crate) fn remove_optional(path: &Path) -> Result<bool> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| format!("falha ao remover {}", path.display())),
    }
}

/// Cofre em memoria (testes).
#[derive(Default)]
pub struct MemoryStore {
    items: Mutex<HashMap<String, Zeroizing<Vec<u8>>>>,
}

impl SecretStore for MemoryStore {
    fn backend(&self) -> &'static str {
        "memoria"
    }
    fn put(&self, name: &str, secret: &[u8]) -> Result<()> {
        validate_name(name)?;
        self.items
            .lock()
            .map_err(|_| anyhow::anyhow!("mutex envenenado"))?
            .insert(name.into(), Zeroizing::new(secret.to_vec()));
        Ok(())
    }
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        validate_name(name)?;
        Ok(self
            .items
            .lock()
            .map_err(|_| anyhow::anyhow!("mutex envenenado"))?
            .get(name)
            .cloned())
    }
    fn delete(&self, name: &str) -> Result<bool> {
        validate_name(name)?;
        Ok(self
            .items
            .lock()
            .map_err(|_| anyhow::anyhow!("mutex envenenado"))?
            .remove(name)
            .is_some())
    }
}

/// Le um segredo textual (UTF-8, sem espacos nas pontas).
pub fn get_text(store: &dyn SecretStore, name: &str) -> Result<Option<Zeroizing<String>>> {
    match store.get(name)? {
        Some(bytes) => {
            let text = std::str::from_utf8(&bytes)
                .with_context(|| format!("segredo {name} nao e UTF-8"))?
                .trim()
                .to_string();
            Ok(Some(Zeroizing::new(text)))
        }
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("farol-vault-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn roundtrip(store: &dyn SecretStore) {
        assert!(store.get(PASSWORD_HASH).unwrap().is_none());
        store
            .put(PASSWORD_HASH, b"$argon2id$v=19$m=19456,t=2,p=1$abc$def")
            .unwrap();
        assert_eq!(
            get_text(store, PASSWORD_HASH).unwrap().unwrap().as_str(),
            "$argon2id$v=19$m=19456,t=2,p=1$abc$def"
        );
        store.put(PASSWORD_HASH, b"substituido").unwrap();
        assert_eq!(
            &**store.get(PASSWORD_HASH).unwrap().unwrap(),
            b"substituido"
        );
        assert!(store.delete(PASSWORD_HASH).unwrap());
        assert!(!store.delete(PASSWORD_HASH).unwrap());
        assert!(store.get(PASSWORD_HASH).unwrap().is_none());
        assert!(store.put("../fuga", b"x").is_err());
        assert!(store.put("Maiuscula", b"x").is_err());
    }

    #[test]
    fn memoria_ida_e_volta() {
        roundtrip(&MemoryStore::default());
    }

    #[test]
    fn arquivo_ida_e_volta() {
        let d = tmp("file");
        let store = open(Backend::File, &d).unwrap();
        roundtrip(store.as_ref());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn backend_parse_e_instancia_estavel() {
        assert_eq!("auto".parse::<Backend>().unwrap(), Backend::Auto);
        assert_eq!("file".parse::<Backend>().unwrap(), Backend::File);
        assert!("plaintext".parse::<Backend>().is_err());
        let d = tmp("inst");
        assert_eq!(instance_id(&d), instance_id(&d));
        assert_ne!(instance_id(&d), instance_id(&d.join("outro")));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(windows)]
    #[test]
    fn dpapi_ida_e_volta_cifra_e_detecta_troca() {
        let d = tmp("dpapi");
        let store = open(Backend::Dpapi, &d).unwrap();
        assert_eq!(store.backend(), "dpapi");
        roundtrip(store.as_ref());

        // o arquivo no disco nao contem o segredo em claro
        store
            .put(TOTP_SECRET, b"JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP")
            .unwrap();
        let blob = std::fs::read(d.join("vault").join("totp-secret.dpapi")).unwrap();
        assert!(
            !blob.windows(8).any(|w| w == b"JBSWY3DP"),
            "segredo apareceu em claro no blob DPAPI"
        );
        // blob movido para outro nome falha (entropia amarrada ao nome)
        std::fs::copy(
            d.join("vault").join("totp-secret.dpapi"),
            d.join("vault").join("password-hash.dpapi"),
        )
        .unwrap();
        assert!(store.get(PASSWORD_HASH).is_err());
        // blob adulterado falha
        let mut bad = blob.clone();
        let mid = bad.len() / 2;
        bad[mid] ^= 0xff;
        std::fs::write(d.join("vault").join("totp-secret.dpapi"), &bad).unwrap();
        assert!(store.get(TOTP_SECRET).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(not(windows))]
    #[test]
    fn dpapi_fora_do_windows_recusa() {
        assert!(open(Backend::Dpapi, Path::new(".")).is_err());
    }
}
