//! Segredo efemero de sessao hibrido (X25519 + ML-KEM-768 + ChaCha20-Poly1305).
//!
//! Chaves de longa duracao (Ed25519) autenticam os pares, mas nunca cifram
//! dados de sessao. Cada sessao negocia um par efemero X25519 e, no handshake
//! hibrido, um par ML-KEM-768 (FIPS 203, pure-Rust `ml-kem`, MIT/Apache-2.0).
//! A chave simetrica e vinculada ao `SessionId`, com nonces por direcao.

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ml_kem::kem::{Decapsulate, Encapsulate, Kem, KeyExport};
use ml_kem::{Ciphertext, EncapsulationKey, MlKem768};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::ids::SessionId;

/// Tamanho da chave publica efemera X25519 em bytes.
pub const EPHEMERAL_PUBLIC_LEN: usize = 32;
/// ML-KEM-768 shared secret em bytes.
pub const ML_KEM_768_SHARED_LEN: usize = 32;
/// Tamanho da chave publica ML-KEM-768 (`EncapsulationKey`) em bytes.
pub const ML_KEM_768_PUBLIC_KEY_LEN: usize = 1184;
/// Tamanho do ciphertext ML-KEM-768 em bytes.
pub const ML_KEM_768_CIPHERTEXT_LEN: usize = 1088;

/// Par efemero hibrido X25519 + ML-KEM-768 para uma sessao.
pub struct EphemeralKeyPair {
    secret: StaticSecret,
    public: X25519Public,
    kem_secret: ml_kem::DecapsulationKey<MlKem768>,
    kem_public: Vec<u8>,
}

impl EphemeralKeyPair {
    /// Gera um novo par efemero usando entropia do sistema operacional.
    pub fn generate() -> Result<Self> {
        let mut raw = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *raw).map_err(|_| Error::InvalidKey)?;
        let secret = StaticSecret::from(*raw);
        let public = X25519Public::from(&secret);
        let (kem_secret, kem_public) = MlKem768::generate_keypair();
        let kem_public = kem_public.to_bytes().to_vec();
        Ok(Self {
            secret,
            public,
            kem_secret,
            kem_public,
        })
    }

    /// Bytes crus da chave publica efemera X25519 para envio na sinalizacao.
    pub fn public_bytes(&self) -> [u8; EPHEMERAL_PUBLIC_LEN] {
        self.public.to_bytes()
    }

    /// Chave publica ML-KEM-768 (`EncapsulationKey`, 1184 bytes).
    pub fn ml_kem_public_bytes(&self) -> Vec<u8> {
        self.kem_public.clone()
    }

    /// Encapsula um segredo ML-KEM-768 para o par remoto.
    /// Retorna `(ciphertext, shared_secret)`.
    pub fn encapsulate_ml_kem(
        &self,
        peer_ml_kem_public: &[u8],
    ) -> Result<(Vec<u8>, [u8; ML_KEM_768_SHARED_LEN])> {
        let key = <ml_kem::kem::Key<EncapsulationKey<MlKem768>> as TryFrom<&[u8]>>::try_from(
            peer_ml_kem_public,
        )
        .map_err(|_| Error::InvalidKey)?;
        let ek = EncapsulationKey::<MlKem768>::new(&key).map_err(|_| Error::InvalidKey)?;
        let (ct, shared) = ek.encapsulate();
        let mut out = [0u8; ML_KEM_768_SHARED_LEN];
        out.copy_from_slice(shared.as_slice());
        Ok((ct.to_vec(), out))
    }

    /// Decapsula um ciphertext ML-KEM-768 recebido.
    pub fn decapsulate_ml_kem(&self, ciphertext: &[u8]) -> Result<[u8; ML_KEM_768_SHARED_LEN]> {
        let ct = <Ciphertext<MlKem768> as TryFrom<&[u8]>>::try_from(ciphertext)
            .map_err(|_| Error::InvalidKey)?;
        let shared = self.kem_secret.decapsulate(&ct);
        let mut out = [0u8; ML_KEM_768_SHARED_LEN];
        out.copy_from_slice(shared.as_slice());
        Ok(out)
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

        SessionCipher::from_raw_key(&raw_key, is_controller)
    }

    /// Deriva a cifra hibrida: `X25519 || ML-KEM-768 || SessionId`.
    ///
    /// `ml_kem_shared` vem de `encapsulate_ml_kem` no host ou
    /// `decapsulate_ml_kem` no controlador. `farol-session-v2-hybrid` separa
    /// dominio do `farol-session-v1` X25519-only. Nonces permanecem por direcao.
    pub fn derive_cipher_hybrid(
        &self,
        peer_public: &[u8; EPHEMERAL_PUBLIC_LEN],
        ml_kem_shared: &[u8; ML_KEM_768_SHARED_LEN],
        session: &SessionId,
        is_controller: bool,
    ) -> SessionCipher {
        let peer = X25519Public::from(*peer_public);
        let shared = self.secret.diffie_hellman(&peer);

        let mut hasher = Sha256::new();
        hasher.update(b"farol-session-v2-hybrid");
        hasher.update(shared.as_bytes());
        hasher.update(ml_kem_shared);
        hasher.update(session.as_bytes());
        let digest = hasher.finalize();
        let mut raw_key = Zeroizing::new([0u8; 32]);
        raw_key.copy_from_slice(&digest);

        SessionCipher::from_raw_key(&raw_key, is_controller)
    }
}

/// Largura da janela antirreplay, em sequencias.
pub const REPLAY_WINDOW: u64 = 1024;
const REPLAY_WORDS: usize = (REPLAY_WINDOW as usize) / 64;

/// Janela deslizante de sequencias ja aceitas em uma direcao.
///
/// `max` e a maior sequencia aceita; o bit `max - seq` registra as anteriores
/// ainda dentro da janela. Duplicatas e sequencias abaixo de `max - WINDOW`
/// sao recusadas. Estado avancado apenas depois de autenticar o frame.
struct ReplayWindow {
    max: u64,
    bits: [u64; REPLAY_WORDS],
}

impl ReplayWindow {
    fn new() -> Self {
        Self {
            max: 0,
            bits: [0; REPLAY_WORDS],
        }
    }

    fn would_reject(&self, seq: u64) -> bool {
        if seq == 0 {
            return true;
        }
        if self.max == 0 || seq > self.max {
            return false;
        }
        let diff = self.max - seq;
        if diff >= REPLAY_WINDOW {
            return true;
        }
        let (word, bit) = ((diff / 64) as usize, diff % 64);
        self.bits[word] & (1u64 << bit) != 0
    }

    fn shift_left(&mut self, shift: u64) {
        if shift >= REPLAY_WINDOW {
            self.bits = [0; REPLAY_WORDS];
            return;
        }
        let words = (shift / 64) as usize;
        let bits = (shift % 64) as u32;
        let old = self.bits;
        for (i, slot) in self.bits.iter_mut().enumerate() {
            let low = if i >= words { old[i - words] } else { 0 };
            let high = if bits > 0 && i > words {
                old[i - words - 1]
            } else {
                0
            };
            *slot = if bits == 0 {
                low
            } else {
                (low << bits) | (high >> (64 - bits))
            };
        }
    }

    fn mark(&mut self, seq: u64) {
        if self.max == 0 {
            self.max = seq;
            self.bits[0] |= 1;
        } else if seq > self.max {
            let shift = seq - self.max;
            self.shift_left(shift);
            self.max = seq;
            self.bits[0] |= 1;
        } else {
            let diff = (self.max - seq) as usize;
            let (word, bit) = (diff / 64, diff % 64);
            self.bits[word] |= 1u64 << bit;
        }
    }
}

/// Cifra autenticada ponta a ponta para frames de uma sessao.
pub struct SessionCipher {
    cipher: ChaCha20Poly1305,
    tx_dir: u8,
    rx_dir: u8,
    tx_seq: std::sync::atomic::AtomicU64,
    rx_window: std::sync::Mutex<ReplayWindow>,
    p2p: P2pKey,
}

/// Chave dedicada ao estabelecimento do caminho direto (hole punching):
/// derivada da chave de sessao com separacao de dominio, nonce aleatorio de
/// 96 bits por pacote e direcao no AAD (um lado nao aceita o proprio pacote
/// refletido). Nunca compartilha nonces com a cifra de frames.
#[derive(Clone)]
pub struct P2pKey {
    aead: ChaCha20Poly1305,
    tx_dir: u8,
    rx_dir: u8,
}

/// Bytes extras de um pacote selado com [`P2pKey`] (nonce + tag).
pub const P2P_SEAL_OVERHEAD: usize = 12 + 16;

impl P2pKey {
    fn aad(dir: u8) -> [u8; 10] {
        let mut aad = *b"farol-p2p\0";
        aad[9] = dir;
        aad
    }

    /// Sela `plaintext` para o par remoto: `nonce(12) || ciphertext+tag`.
    pub fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        use chacha20poly1305::aead::Payload;
        let mut nonce = [0u8; 12];
        getrandom::fill(&mut nonce).map_err(|_| Error::InvalidKey)?;
        let ct = self
            .aead
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: &Self::aad(self.tx_dir),
                },
            )
            .map_err(|_| Error::InvalidKey)?;
        let mut out = Vec::with_capacity(12 + ct.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Abre um pacote selado pelo par remoto.
    pub fn open(&self, sealed: &[u8]) -> Result<Vec<u8>> {
        use chacha20poly1305::aead::Payload;
        if sealed.len() < P2P_SEAL_OVERHEAD {
            return Err(Error::InvalidKey);
        }
        let (nonce, ct) = sealed.split_at(12);
        self.aead
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: ct,
                    aad: &Self::aad(self.rx_dir),
                },
            )
            .map_err(|_| Error::InvalidKey)
    }
}

impl SessionCipher {
    fn from_raw_key(raw_key: &[u8; 32], is_controller: bool) -> Self {
        let (tx_dir, rx_dir) = if is_controller { (1, 2) } else { (2, 1) };
        let mut hasher = Sha256::new();
        hasher.update(b"farol-p2p-key-v1");
        hasher.update(raw_key);
        let p2p_raw = Zeroizing::new(<[u8; 32]>::from(hasher.finalize()));
        SessionCipher {
            cipher: ChaCha20Poly1305::new(Key::from_slice(raw_key)),
            tx_dir,
            rx_dir,
            tx_seq: std::sync::atomic::AtomicU64::new(1),
            rx_window: std::sync::Mutex::new(ReplayWindow::new()),
            p2p: P2pKey {
                aead: ChaCha20Poly1305::new(Key::from_slice(&*p2p_raw)),
                tx_dir,
                rx_dir,
            },
        }
    }

    /// Chave do caminho direto (hole punching) desta sessao.
    pub fn p2p_key(&self) -> P2pKey {
        self.p2p.clone()
    }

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

    /// Cifra com contador atomico unico por direcao; retorna `(seq, ciphertext)`.
    /// `seq=0` manual permanece reservado para probes P2P separados.
    pub fn encrypt_next(&self, plaintext: &[u8]) -> Result<(u64, Vec<u8>)> {
        let seq = self
            .tx_seq
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let ct = self.encrypt(seq, plaintext)?;
        Ok((seq, ct))
    }

    /// Decifra `ciphertext` recebido com o contador `seq`.
    ///
    /// A janela antirreplay e por direcao (este objeto e de uma sessao e um
    /// lado). Duplicatas e frames antigos fora da janela sao recusados. O
    /// estado so avanca depois de a autenticacao AEAD ter sucesso: um frame
    /// adulterado nunca marca a sequencia como vista. O `Mutex` cobre
    /// checagem + decifra + marcacao para que frames concorrentes fora de
    /// ordem dentro da janela sejam aceitos uma unica vez.
    pub fn decrypt(&self, seq: u64, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let mut window = self
            .rx_window
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if window.would_reject(seq) {
            return Err(Error::Replay);
        }
        let nonce_bytes = Self::make_nonce(self.rx_dir, seq);
        let plaintext = self
            .cipher
            .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext)
            .map_err(|_| Error::InvalidKey)?;
        window.mark(seq);
        Ok(plaintext)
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
    fn handshake_hibrido_x25519_ml_kem_768() {
        let session = SessionId::new_v4();
        let ctrl = EphemeralKeyPair::generate().unwrap();
        let host = EphemeralKeyPair::generate().unwrap();

        assert_eq!(ctrl.ml_kem_public_bytes().len(), ML_KEM_768_PUBLIC_KEY_LEN);

        // Host encapsula um segredo ML-KEM-768 para a chave pública do controlador.
        let (ml_kem_ciphertext, host_ml_kem_shared) = host
            .encapsulate_ml_kem(&ctrl.ml_kem_public_bytes())
            .unwrap();
        assert_eq!(ml_kem_ciphertext.len(), ML_KEM_768_CIPHERTEXT_LEN);
        let ctrl_ml_kem_shared = ctrl.decapsulate_ml_kem(&ml_kem_ciphertext).unwrap();
        assert_eq!(host_ml_kem_shared, ctrl_ml_kem_shared);

        let ctrl_cipher =
            ctrl.derive_cipher_hybrid(&host.public_bytes(), &ctrl_ml_kem_shared, &session, true);
        let host_cipher =
            host.derive_cipher_hybrid(&ctrl.public_bytes(), &host_ml_kem_shared, &session, false);

        let ct = ctrl_cipher.encrypt(1, b"hibrido").unwrap();
        assert_eq!(host_cipher.decrypt(1, &ct).unwrap(), b"hibrido");
        let reply = host_cipher.encrypt(1, b"ok").unwrap();
        assert_eq!(ctrl_cipher.decrypt(1, &reply).unwrap(), b"ok");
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

    #[test]
    fn antirreplay_recusa_duplicata_e_fora_da_janela() {
        let session = SessionId::new_v4();
        let ctrl = EphemeralKeyPair::generate().unwrap();
        let host = EphemeralKeyPair::generate().unwrap();
        let ctrl_cipher = ctrl.derive_cipher(&host.public_bytes(), &session, true);
        let host_cipher = host.derive_cipher(&ctrl.public_bytes(), &session, false);

        // Frame valido repetido: a segunda vez e recusada.
        let ct = ctrl_cipher.encrypt(5, b"banco").unwrap();
        assert_eq!(host_cipher.decrypt(5, &ct).unwrap(), b"banco");
        assert!(matches!(host_cipher.decrypt(5, &ct), Err(Error::Replay)));

        // Frame adulterado nao consome a sequencia: o legitimo ainda entra.
        let mut bad = ctrl_cipher.encrypt(6, b"ok").unwrap();
        *bad.last_mut().unwrap() ^= 1;
        assert!(host_cipher.decrypt(6, &bad).is_err());
        let good = ctrl_cipher.encrypt(6, b"ok").unwrap();
        assert_eq!(host_cipher.decrypt(6, &good).unwrap(), b"ok");

        // Fora de ordem dentro da janela: aceito (streams concorrentes).
        for seq in [9u64, 7, 8, 12, 10, 11] {
            let ct = ctrl_cipher
                .encrypt(seq, format!("s{seq}").as_bytes())
                .unwrap();
            assert_eq!(
                host_cipher.decrypt(seq, &ct).unwrap(),
                format!("s{seq}").as_bytes()
            );
        }

        // Sequencia muito antiga, ja fora da janela: recusada.
        let old = ctrl_cipher.encrypt(13, b"antigo").unwrap();
        assert_eq!(host_cipher.decrypt(13, &old).unwrap(), b"antigo");
        let ancient = ctrl_cipher.encrypt(14, b"muito antigo").unwrap();
        assert_eq!(host_cipher.decrypt(14, &ancient).unwrap(), b"muito antigo");
        // Avanca a janela com uma sequencia alta e tenta uma bem abaixo.
        let far = ctrl_cipher
            .encrypt(14 + REPLAY_WINDOW + 10, b"longe")
            .unwrap();
        assert_eq!(
            host_cipher.decrypt(14 + REPLAY_WINDOW + 10, &far).unwrap(),
            b"longe"
        );
        let too_old = ctrl_cipher.encrypt(15, b"velho").unwrap();
        assert!(matches!(
            host_cipher.decrypt(15, &too_old),
            Err(Error::Replay)
        ));
        // seq 0 continua reservado.
        let zero = ctrl_cipher.encrypt(0, b"zero").unwrap();
        assert!(matches!(host_cipher.decrypt(0, &zero), Err(Error::Replay)));
    }

    #[test]
    fn antirreplay_concorrente_aceita_fora_de_ordem_uma_vez() {
        use std::sync::Arc;
        let session = SessionId::new_v4();
        let ctrl = EphemeralKeyPair::generate().unwrap();
        let host = EphemeralKeyPair::generate().unwrap();
        let ctrl_cipher = Arc::new(ctrl.derive_cipher(&host.public_bytes(), &session, true));
        let host_cipher = Arc::new(host.derive_cipher(&ctrl.public_bytes(), &session, false));

        // Frames pares chegam em paralelo, fora de ordem.
        let frames: Vec<(u64, Vec<u8>)> = (1..=64)
            .map(|seq| {
                (
                    seq,
                    ctrl_cipher
                        .encrypt(seq, format!("f{seq}").as_bytes())
                        .unwrap(),
                )
            })
            .collect();
        let mut handles = Vec::new();
        for (seq, ct) in frames.iter().cloned().rev() {
            let host_cipher = host_cipher.clone();
            handles.push(std::thread::spawn(move || {
                let pt = host_cipher.decrypt(seq, &ct).expect("frame unico aceito");
                assert_eq!(pt, format!("f{seq}").as_bytes());
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        // Uma segunda entrega de cada frame e recusada.
        for (seq, ct) in &frames {
            assert!(matches!(host_cipher.decrypt(*seq, ct), Err(Error::Replay)));
        }
    }

    #[test]
    fn chave_p2p_sela_por_direcao_e_nonce_aleatorio() {
        let session = SessionId::new_v4();
        let ctrl = EphemeralKeyPair::generate().unwrap();
        let host = EphemeralKeyPair::generate().unwrap();
        let (kem_ct, host_shared) = host
            .encapsulate_ml_kem(&ctrl.ml_kem_public_bytes())
            .unwrap();
        let ctrl_shared = ctrl.decapsulate_ml_kem(&kem_ct).unwrap();
        let c = ctrl
            .derive_cipher_hybrid(&host.public_bytes(), &ctrl_shared, &session, true)
            .p2p_key();
        let h = host
            .derive_cipher_hybrid(&ctrl.public_bytes(), &host_shared, &session, false)
            .p2p_key();

        let a = c.seal(b"probe").unwrap();
        let b = c.seal(b"probe").unwrap();
        assert_ne!(a, b, "nonce aleatorio: pacotes iguais nao repetem");
        assert_eq!(h.open(&a).unwrap(), b"probe");
        // reflexo: o proprio remetente nao aceita o pacote de volta
        assert!(c.open(&a).is_err());
        // adulteracao e pacote curto
        let mut bad = a.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(h.open(&bad).is_err());
        assert!(h.open(&a[..10]).is_err());
        // outra sessao nao abre
        let other = EphemeralKeyPair::generate()
            .unwrap()
            .derive_cipher(&host.public_bytes(), &SessionId::new_v4(), false)
            .p2p_key();
        assert!(other.open(&a).is_err());
    }
}
