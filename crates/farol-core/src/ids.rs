//! Identificadores publicos de dispositivo e de sessao.

use std::fmt;
use std::str::FromStr;

use data_encoding::BASE32_NOPAD;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::{Error, Result};

/// Tamanho em bytes de um identificador de dispositivo (128 bits).
pub const DEVICE_ID_LEN: usize = 16;

/// Identificador estavel de um dispositivo.
///
/// Nao e segredo: e o endereco publico que o servidor de sinalizacao usa para
/// localizar o par. A autenticidade vem da chave publica, nunca do ID.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeviceId([u8; DEVICE_ID_LEN]);

impl DeviceId {
    /// Cria um ID a partir de bytes.
    pub const fn from_bytes(bytes: [u8; DEVICE_ID_LEN]) -> Self {
        Self(bytes)
    }

    /// Bytes crus do identificador.
    pub const fn as_bytes(&self) -> &[u8; DEVICE_ID_LEN] {
        &self.0
    }

    /// Sorteia um identificador novo com o gerador do sistema.
    pub fn random() -> Self {
        let mut bytes = [0u8; DEVICE_ID_LEN];
        if getrandom::fill(&mut bytes).is_err() {
            // O gerador do sistema falhar significa que nao ha como gerar
            // segredo com seguranca; abortar e melhor que repetir um ID.
            std::process::abort();
        }
        Self(bytes)
    }
}

impl fmt::Display for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let encoded = BASE32_NOPAD.encode(&self.0);
        for (index, chunk) in encoded.as_bytes().chunks(4).enumerate() {
            if index > 0 {
                f.write_str("-")?;
            }
            // BASE32 e sempre ASCII.
            f.write_str(std::str::from_utf8(chunk).unwrap_or_default())?;
        }
        Ok(())
    }
}

impl fmt::Debug for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DeviceId({self})")
    }
}

impl FromStr for DeviceId {
    type Err = Error;

    fn from_str(input: &str) -> Result<Self> {
        let cleaned: String = input
            .chars()
            .filter(|c| *c != '-' && !c.is_whitespace())
            .flat_map(char::to_uppercase)
            .collect();
        let decoded = BASE32_NOPAD
            .decode(cleaned.as_bytes())
            .map_err(|err| Error::InvalidId(err.to_string()))?;
        let bytes: [u8; DEVICE_ID_LEN] = decoded
            .try_into()
            .map_err(|_| Error::InvalidId("tamanho incorreto".into()))?;
        Ok(Self(bytes))
    }
}

impl Serialize for DeviceId {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for DeviceId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

/// Identificador efemero de uma sessao.
pub type SessionId = uuid::Uuid;

/// Sorteia um identificador de sessao novo.
pub fn new_session_id() -> SessionId {
    uuid::Uuid::new_v4()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_ida_e_volta_pelo_texto() {
        let id = DeviceId::random();
        let parsed: DeviceId = id.to_string().parse().expect("id valido");
        assert_eq!(id, parsed);
    }

    #[test]
    fn id_aceita_texto_sem_separadores() {
        let id = DeviceId::random();
        let compact: String = id.to_string().chars().filter(|c| *c != '-').collect();
        assert_eq!(id, compact.parse::<DeviceId>().expect("id valido"));
    }

    #[test]
    fn id_recusa_texto_curto() {
        assert!(DeviceId::from_str("ABCD").is_err());
    }
}
