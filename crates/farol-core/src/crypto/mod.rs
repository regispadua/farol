//! Identidade criptografica do dispositivo.
//!
//! Cada dispositivo tem um par de chaves Ed25519 de longa duracao. A chave
//! publica e o que prova "sou eu" durante o handshake; o ID e apenas um
//! atalho de enderecamento e nao deve ser tratado como autenticacao.
//!
//! O segredo fica em memoria e e zerado ao ser descartado.

use std::fmt;

use data_encoding::HEXLOWER;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::ids::DeviceId;

pub mod session;

/// Assinatura Ed25519, reexportada para uso pelos componentes.
pub use ed25519_dalek::Signature;

/// Assinatura Ed25519 serializada como hexadecimal em JSON.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SignatureBytes(pub [u8; SIGNATURE_LEN]);

impl Default for SignatureBytes {
    fn default() -> Self {
        Self([0u8; SIGNATURE_LEN])
    }
}

impl SignatureBytes {
    /// Cria a partir de bytes crus.
    pub const fn from_bytes(bytes: [u8; SIGNATURE_LEN]) -> Self {
        Self(bytes)
    }

    /// Bytes crus.
    pub const fn as_bytes(&self) -> &[u8; SIGNATURE_LEN] {
        &self.0
    }

    /// Converte para a assinatura da `ed25519-dalek`.
    pub fn to_signature(&self) -> Signature {
        Signature::from_bytes(&self.0)
    }
}

impl From<Signature> for SignatureBytes {
    fn from(value: Signature) -> Self {
        Self(value.to_bytes())
    }
}

impl TryFrom<&[u8]> for SignatureBytes {
    type Error = Error;

    fn try_from(value: &[u8]) -> Result<Self> {
        let bytes: [u8; SIGNATURE_LEN] = value.try_into().map_err(|_| Error::BadSignature)?;
        Ok(Self(bytes))
    }
}

impl Serialize for SignatureBytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&HEXLOWER.encode(&self.0))
    }
}

impl<'de> Deserialize<'de> for SignatureBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        let bytes = HEXLOWER
            .decode(text.as_bytes())
            .map_err(serde::de::Error::custom)?;
        let array: [u8; SIGNATURE_LEN] = bytes
            .try_into()
            .map_err(|_| serde::de::Error::custom("tamanho de assinatura invalido"))?;
        Ok(Self(array))
    }
}

impl fmt::Debug for SignatureBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hex = HEXLOWER.encode(&self.0);
        write!(f, "SignatureBytes({}..)", &hex[..16])
    }
}

/// Tamanho de uma chave publica ou privada em bytes.
pub const KEY_LEN: usize = 32;
/// Tamanho de uma assinatura em bytes.
pub const SIGNATURE_LEN: usize = 64;

/// Par de chaves de um dispositivo.
pub struct Identity {
    signing: SigningKey,
}

impl Identity {
    /// Gera uma identidade nova com o gerador do sistema.
    ///
    /// A semente vem de `getrandom`, que no Windows usa `BCryptGenRandom` e no
    /// Linux `getrandom(2)`. Se o sistema nao conseguir fornecer entropia,
    /// abortar e a unica opcao segura.
    pub fn generate() -> Self {
        let mut seed = [0u8; KEY_LEN];
        if getrandom::fill(&mut seed).is_err() {
            std::process::abort();
        }
        let identity = Self {
            signing: SigningKey::from_bytes(&seed),
        };
        seed.fill(0);
        identity
    }

    /// Reconstroi a identidade a partir do segredo salvo em disco.
    pub fn from_secret_bytes(bytes: &[u8; KEY_LEN]) -> Self {
        Self {
            signing: SigningKey::from_bytes(bytes),
        }
    }

    /// Segredo serializado. O chamador deve grava-lo com permissao restrita.
    pub fn to_secret_bytes(&self) -> Zeroizing<[u8; KEY_LEN]> {
        Zeroizing::new(self.signing.to_bytes())
    }

    /// Chave publica correspondente, para publicar no servidor.
    pub fn public_key(&self) -> PublicKey {
        PublicKey(self.signing.verifying_key())
    }

    /// Assina uma mensagem.
    pub fn sign(&self, message: &[u8]) -> Signature {
        self.signing.sign(message)
    }

    /// Assina e devolve no formato serializavel do protocolo.
    pub fn sign_bytes(&self, message: &[u8]) -> SignatureBytes {
        self.sign(message).into()
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("public_key", &self.public_key().fingerprint())
            .finish_non_exhaustive()
    }
}

/// Chave publica de um dispositivo.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PublicKey(VerifyingKey);

impl PublicKey {
    /// Bytes crus da chave.
    pub fn to_bytes(&self) -> [u8; KEY_LEN] {
        self.0.to_bytes()
    }

    /// Le uma chave publica de bytes.
    pub fn from_bytes(bytes: &[u8; KEY_LEN]) -> Result<Self> {
        VerifyingKey::from_bytes(bytes)
            .map(Self)
            .map_err(|_| Error::InvalidKey)
    }

    /// Le uma chave publica hexadecimal minuscula.
    pub fn from_hex(text: &str) -> Result<Self> {
        let bytes = HEXLOWER
            .decode(text.as_bytes())
            .map_err(|_| Error::InvalidKey)?;
        let array: [u8; KEY_LEN] = bytes.try_into().map_err(|_| Error::InvalidKey)?;
        Self::from_bytes(&array)
    }

    /// Verifica uma assinatura sobre a mensagem.
    ///
    /// Usa verificacao estrita, que rejeita chaves e assinaturas malleaveis.
    pub fn verify(&self, message: &[u8], signature: &Signature) -> Result<()> {
        self.0
            .verify_strict(message, signature)
            .map_err(|_| Error::BadSignature)
    }

    /// Derivou o ID publico do dispositivo a partir da chave.
    ///
    /// Sao os primeiros 16 bytes do SHA-256 da chave publica. Como o ID vem
    /// da chave, um servidor malicioso nao consegue ligar outro dispositivo
    /// ao mesmo ID sem trocar a chave, que o par confere no handshake.
    pub fn device_id(&self) -> DeviceId {
        let digest = Sha256::digest(self.0.to_bytes());
        let mut bytes = [0u8; crate::ids::DEVICE_ID_LEN];
        bytes.copy_from_slice(&digest[..crate::ids::DEVICE_ID_LEN]);
        DeviceId::from_bytes(bytes)
    }

    /// Impressao digital curta, para o usuario comparar entre as duas telas.
    ///
    /// Sao os primeiros 8 bytes do SHA-256 da chave, em hexadecimal, em
    /// grupos de quatro: `A1B2-C3D4-E5F6-7890`.
    pub fn fingerprint(&self) -> String {
        let digest = Sha256::digest(self.0.to_bytes());
        let hex = HEXLOWER.encode(&digest[..8]).to_uppercase();
        hex.as_bytes()
            .chunks(4)
            .map(|chunk| std::str::from_utf8(chunk).unwrap_or_default())
            .collect::<Vec<_>>()
            .join("-")
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&HEXLOWER.encode(&self.0.to_bytes()))
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({})", self.fingerprint())
    }
}

impl Serialize for PublicKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&HEXLOWER.encode(&self.0.to_bytes()))
    }
}

impl<'de> Deserialize<'de> for PublicKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        let bytes = HEXLOWER
            .decode(text.as_bytes())
            .map_err(serde::de::Error::custom)?;
        let array: [u8; KEY_LEN] = bytes
            .try_into()
            .map_err(|_| serde::de::Error::custom("tamanho de chave invalido"))?;
        Self::from_bytes(&array).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assina_e_verifica() {
        let identity = Identity::generate();
        let public = identity.public_key();
        let message = b"handshake do farol";
        let signature = identity.sign(message);
        assert!(public.verify(message, &signature).is_ok());
    }

    #[test]
    fn recusa_mensagem_alterada() {
        let identity = Identity::generate();
        let signature = identity.sign(b"original");
        assert!(
            identity
                .public_key()
                .verify(b"alterada", &signature)
                .is_err()
        );
    }

    #[test]
    fn segredo_reconstroi_a_mesma_chave() {
        let identity = Identity::generate();
        let secret = identity.to_secret_bytes();
        let restored = Identity::from_secret_bytes(&secret);
        assert_eq!(identity.public_key(), restored.public_key());
    }

    #[test]
    fn chave_publica_ida_e_volta_pelo_json() {
        let public = Identity::generate().public_key();
        let json = serde_json::to_string(&public).expect("serializa");
        let parsed: PublicKey = serde_json::from_str(&json).expect("desserializa");
        assert_eq!(public, parsed);
    }

    #[test]
    fn impressao_digital_tem_formato_fixo() {
        let fingerprint = Identity::generate().public_key().fingerprint();
        assert_eq!(fingerprint.len(), 19);
        assert_eq!(fingerprint.matches('-').count(), 3);
    }
}
