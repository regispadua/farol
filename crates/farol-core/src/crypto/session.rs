//! Segredo efemero de sessao (X25519 + ChaCha20-Poly1305).
//!
//! Chaves de longa duracao (Ed25519) autenticam os pares, mas nunca cifram
//! dados de sessao. Cada sessao negocia um par efemero X25519 e deriva uma
//! chave simetrica vinculada ao `SessionId`, com nonces separados por direcao.

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::ids::SessionId;

/// Tamanho da chave publica efemera X25519 em bytes.
pub const EPHEMERAL_PUBLIC_LEN: usize = 32;

/// Par de chaves efemero X25519 para uma sessao.
pub struct EphemeralKeyPair {
    secret: StaticSecret,
    public: X25519Public,
}

impl EphemeralKeyPair {
    /// Gera um novo par efemero usando entropia do sistema operacional.
    pub fn generate() -> Result<Self> {
        let mut raw = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *raw).map_err(|_| Error::InvalidKey)?;
        let secret = StaticSecret::from(*raw);
        let public = X25519Public::from(&secret);
        Ok(Self { secret, public })
    }

    /// Bytes crus da chave publica efemera para envio na sinalizacao.
    pub fn public_bytes(&self) -> [u8; EPHEMERAL_PUBLIC_LEN] {
        self.public.to_bytes()
    }

    /// Deriva a cifra de sessao a partir da chave publica efemera do par remoto.
    pub fn derive_cipher(
        &self,
        peer_public: &[u8; EPHEMERAL_PUBLIC_LEN],
        session: &SessionId,
        is_controller: bool,
    ) -> SessionCipher {
        let peer = X25519Public::from(*peer_public);
        let shared = self.secret.diffie_hellman(&peer);

        let mut hasher = Sha256::new();
        hasher.update(b"farol-session-v1");
        hasher.update(shared.as_bytes());
        hasher.update(session.as_bytes());
        let digest = hasher.finalize();
        let mut raw_key = Zeroizing::new([0u8; 32]);
        raw_key.copy_from_slice(&digest);

        let cipher = ChaCha20Poly1305::new(Key::from_slice(&*raw_key));
        let (tx_dir, rx_dir) = if is_controller { (1, 2) } else { (2, 1) };
        SessionCipher {
            cipher,
            tx_dir,
            rx_dir,
        }
    }
}

/// Cifra autenticada ponta a ponta para frames de uma sessao.
pub struct SessionCipher {
    cipher: ChaCha20Poly1305,
    tx_dir: u8,
    rx_dir: u8,
}

impl SessionCipher {
    fn make_nonce(dir: u8, seq: u64) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[0] = dir;
        nonce[1..9].copy_from_slice(&seq.to_be_bytes());
        nonce
    }

    /// Cifra `plaintext` com o contador `seq` de envio.
    pub fn encrypt(&self, seq: u64, plaintext: &[u8]) -> Result<Vec<u8>> {
        let nonce_bytes = Self::make_nonce(self.tx_dir, seq);
        self.cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), plaintext)
            .map_err(|_| Error::InvalidKey)
    }

    /// Decifra `ciphertext` recebido com o contador `seq`.
    pub fn decrypt(&self, seq: u64, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let nonce_bytes = Self::make_nonce(self.rx_dir, seq);
        self.cipher
            .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext)
            .map_err(|_| Error::InvalidKey)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cifra_e_decifra_entre_controlador_e_host() {
        let session = SessionId::new_v4();
        let ctrl = EphemeralKeyPair::generate().unwrap();
        let host = EphemeralKeyPair::generate().unwrap();

        let ctrl_cipher = ctrl.derive_cipher(&host.public_bytes(), &session, true);
        let host_cipher = host.derive_cipher(&ctrl.public_bytes(), &session, false);

        let ct = ctrl_cipher.encrypt(1, b"ola farol").unwrap();
        assert_ne!(ct, b"ola farol");
        let pt = host_cipher.decrypt(1, &ct).unwrap();
        assert_eq!(pt, b"ola farol");

        // Direcao inversa tambem funciona.
        let reply_ct = host_cipher.encrypt(1, b"echo:ola farol").unwrap();
        let reply_pt = ctrl_cipher.decrypt(1, &reply_ct).unwrap();
        assert_eq!(reply_pt, b"echo:ola farol");
    }

    #[test]
    fn recusa_seq_errado_ou_dado_adulterado() {
        let session = SessionId::new_v4();
        let ctrl = EphemeralKeyPair::generate().unwrap();
        let host = EphemeralKeyPair::generate().unwrap();

        let ctrl_cipher = ctrl.derive_cipher(&host.public_bytes(), &session, true);
        let host_cipher = host.derive_cipher(&ctrl.public_bytes(), &session, false);

        let mut ct = ctrl_cipher.encrypt(7, b"segredo").unwrap();
        assert!(host_cipher.decrypt(8, &ct).is_err());

        ct[0] ^= 0xff;
        assert!(host_cipher.decrypt(7, &ct).is_err());
    }
}
