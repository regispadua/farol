//! Backend DPAPI (Windows): `CryptProtectData`/`CryptUnprotectData` no
//! escopo do usuario que executa o agente. O blob fica em
//! `<data-dir>/vault/<nome>.dpapi`; a entropia adicional inclui o nome, entao
//! trocar arquivos de lugar nao funciona.
#![allow(unsafe_code)]

use std::path::PathBuf;

use anyhow::{Result, bail};
use windows_sys::Win32::Foundation::{GetLastError, LocalFree};
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
use zeroize::Zeroizing;

use crate::{
    SecretStore, create_private_dir, read_optional, remove_optional, validate_name, write_private,
};

pub struct DpapiStore {
    dir: PathBuf,
}

impl DpapiStore {
    pub fn new(dir: PathBuf) -> Result<Self> {
        create_private_dir(&dir)?;
        Ok(Self { dir })
    }

    fn path(&self, name: &str) -> Result<PathBuf> {
        validate_name(name)?;
        Ok(self.dir.join(format!("{name}.dpapi")))
    }
}

fn entropy(name: &str) -> Vec<u8> {
    let mut e = b"farol-vault-v1\0".to_vec();
    e.extend_from_slice(name.as_bytes());
    e
}

fn blob(data: &[u8]) -> CRYPT_INTEGER_BLOB {
    CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    }
}

/// Copia a saida alocada pelo DPAPI e a libera com `LocalFree`.
///
/// # Safety
/// `out` deve ter sido preenchido por uma chamada DPAPI bem-sucedida.
unsafe fn take(out: CRYPT_INTEGER_BLOB) -> Vec<u8> {
    let bytes = unsafe { std::slice::from_raw_parts(out.pbData, out.cbData as usize) }.to_vec();
    unsafe { LocalFree(out.pbData as _) };
    bytes
}

fn protect(plain: &[u8], name: &str) -> Result<Vec<u8>> {
    let ent = entropy(name);
    let input = blob(plain);
    let ent_blob = blob(&ent);
    let mut out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    // SAFETY: ponteiros validos durante a chamada; saida liberada em `take`.
    let ok = unsafe {
        CryptProtectData(
            &input,
            std::ptr::null(),
            &ent_blob,
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        )
    };
    if ok == 0 {
        bail!("CryptProtectData falhou (erro {})", unsafe {
            GetLastError()
        });
    }
    Ok(unsafe { take(out) })
}

fn unprotect(sealed: &[u8], name: &str) -> Result<Zeroizing<Vec<u8>>> {
    let ent = entropy(name);
    let input = blob(sealed);
    let ent_blob = blob(&ent);
    let mut out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    // SAFETY: idem `protect`.
    let ok = unsafe {
        CryptUnprotectData(
            &input,
            std::ptr::null_mut(),
            &ent_blob,
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        )
    };
    if ok == 0 {
        bail!(
            "CryptUnprotectData falhou (erro {}): blob adulterado, de outro usuario ou de outro nome",
            unsafe { GetLastError() }
        );
    }
    // zera a copia em claro devolvida pelo SO antes de liberar
    let mut plain = unsafe { take(out) };
    let result = Zeroizing::new(plain.clone());
    zeroize::Zeroize::zeroize(&mut plain);
    Ok(result)
}

/// Sela bytes para o usuario atual do Windows (DPAPI).
pub fn seal(label: &str, plain: &[u8]) -> Result<Vec<u8>> {
    protect(plain, label)
}

/// Abre bytes selados pelo usuario atual do Windows (DPAPI).
pub fn unseal(label: &str, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    unprotect(sealed, label)
}

impl SecretStore for DpapiStore {
    fn backend(&self) -> &'static str {
        "dpapi"
    }
    fn put(&self, name: &str, secret: &[u8]) -> Result<()> {
        let path = self.path(name)?;
        write_private(&path, &protect(secret, name)?)
    }
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        match read_optional(&self.path(name)?)? {
            Some(sealed) => Ok(Some(unprotect(&sealed, name)?)),
            None => Ok(None),
        }
    }
    fn delete(&self, name: &str) -> Result<bool> {
        remove_optional(&self.path(name)?)
    }
}
