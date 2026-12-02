//! Backend Secret Service (Linux): GNOME Keyring, KWallet e afins via D-Bus.
//! Itens na colecao padrao com atributos `application=farol`,
//! `instance=<id do data-dir>` e `name=<nome>`; transporte cifrado (DH).

use std::collections::HashMap;

use anyhow::{Context, Result};
use secret_service::EncryptionType;
use secret_service::blocking::SecretService;
use zeroize::Zeroizing;

use crate::{SecretStore, validate_name};

pub struct SecretServiceStore {
    instance: String,
}

impl SecretServiceStore {
    pub fn new(instance: String) -> Result<Self> {
        // falha cedo e com mensagem clara se nao houver sessao D-Bus/keyring
        SecretService::connect(EncryptionType::Dh)
            .context("Secret Service indisponivel (sem D-Bus/keyring?); em CI use --vault file")?;
        Ok(Self { instance })
    }

    fn attrs<'a>(&'a self, name: &'a str) -> HashMap<&'a str, &'a str> {
        HashMap::from([
            ("application", "farol"),
            ("instance", self.instance.as_str()),
            ("name", name),
        ])
    }
}

impl SecretStore for SecretServiceStore {
    fn backend(&self) -> &'static str {
        "secret-service"
    }

    fn put(&self, name: &str, secret: &[u8]) -> Result<()> {
        validate_name(name)?;
        let ss = SecretService::connect(EncryptionType::Dh)?;
        let collection = ss.get_default_collection()?;
        if collection.is_locked()? {
            collection.unlock()?;
        }
        collection.create_item(
            &format!("Farol agente {} ({name})", self.instance),
            self.attrs(name),
            secret,
            true,
            "application/octet-stream",
        )?;
        Ok(())
    }

    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        validate_name(name)?;
        let ss = SecretService::connect(EncryptionType::Dh)?;
        let found = ss.search_items(self.attrs(name))?;
        let item = match (
            found.unlocked.into_iter().next(),
            found.locked.into_iter().next(),
        ) {
            (Some(item), _) => item,
            (None, Some(item)) => {
                item.unlock()?;
                item
            }
            (None, None) => return Ok(None),
        };
        Ok(Some(Zeroizing::new(item.get_secret()?)))
    }

    fn delete(&self, name: &str) -> Result<bool> {
        validate_name(name)?;
        let ss = SecretService::connect(EncryptionType::Dh)?;
        let found = ss.search_items(self.attrs(name))?;
        let mut any = false;
        for item in found.unlocked.into_iter().chain(found.locked) {
            item.delete()?;
            any = true;
        }
        Ok(any)
    }
}
