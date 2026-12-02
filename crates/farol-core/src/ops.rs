//! Operacoes de integridade: verificacao de avisos assinados, manifesto de
//! atualizacao remota (com protecao contra rollback) e hash de arquivos.

use sha2::{Digest, Sha256};

use crate::crypto::PublicKey;
use crate::error::{Error, Result};
use crate::session_proto::{SignedNotice, UpdateManifest};

/// Calcula o hash SHA-256 de um bloco de bytes.
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Payload canonico assinado em um `SignedNotice`.
pub fn notice_signing_payload(notice: &SignedNotice) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(b"farol-notice-v1\0");
    buf.extend_from_slice(notice.id.as_bytes());
    buf.push(0);
    buf.extend_from_slice(notice.title.as_bytes());
    buf.push(0);
    buf.extend_from_slice(notice.body.as_bytes());
    buf.push(0);
    buf.extend_from_slice(&notice.published_at.to_be_bytes());
    buf
}

/// Verifica a assinatura Ed25519 de um aviso do quadro de avisos.
pub fn verify_notice(notice: &SignedNotice, publisher: &PublicKey) -> Result<()> {
    let payload = notice_signing_payload(notice);
    let sig = notice.signature.to_signature();
    publisher.verify(&payload, &sig)
}

/// Verifica `verify_update_manifest` + SHA-256 do pacote baixado.
/// Nunca executa nada; `data` e o pacote a validar antes de qualquer aplicacao.
pub fn verify_update_package(
    manifest: &UpdateManifest,
    data: &[u8],
    current_version: &str,
    maintainer: &PublicKey,
) -> Result<bool> {
    let newer = verify_update_manifest(manifest, current_version, maintainer)?;
    if sha256_bytes(data) != manifest.sha256 {
        return Err(Error::InvalidKey);
    }
    Ok(newer)
}

/// Payload canonico assinado em um `UpdateManifest`.
pub fn update_signing_payload(manifest: &UpdateManifest) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(b"farol-update-v1\0");
    buf.extend_from_slice(manifest.version.as_bytes());
    buf.push(0);
    buf.extend_from_slice(manifest.min_version.as_bytes());
    buf.push(0);
    buf.extend_from_slice(&manifest.sha256);
    buf.extend_from_slice(manifest.url.as_bytes());
    buf
}

fn parse_semver_triple(v: &str) -> Option<(u64, u64, u64)> {
    let v = v.strip_prefix('v').unwrap_or(v);
    let mut parts = v.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?.split('-').next()?.parse().ok()?;
    Some((major, minor, patch))
}

/// Verifica a assinatura do manifesto e garante protecao contra rollback.
/// Retorna `Ok(true)` se houver atualizacao valida e mais nova que `current_version`.
pub fn verify_update_manifest(
    manifest: &UpdateManifest,
    current_version: &str,
    maintainer: &PublicKey,
) -> Result<bool> {
    let payload = update_signing_payload(manifest);
    let sig = manifest.signature.to_signature();
    maintainer.verify(&payload, &sig)?;

    let cur = parse_semver_triple(current_version).ok_or(Error::InvalidKey)?;
    let target = parse_semver_triple(&manifest.version).ok_or(Error::InvalidKey)?;
    let min_v = parse_semver_triple(&manifest.min_version).ok_or(Error::InvalidKey)?;

    if target < min_v || target < cur {
        return Err(Error::InvalidKey);
    }
    Ok(target > cur)
}

/// Verifica stream de audio: chunks contiguos, dentro de `CHUNK_DATA_MAX` e
/// com tamanho total conferido (Fase 3).
pub fn verify_audio_stream(chunks: &[(u64, Vec<u8>)], total_len: u64) -> Result<()> {
    let mut expected_offset = 0u64;
    for (offset, data) in chunks {
        if *offset != expected_offset {
            return Err(Error::InvalidKey);
        }
        if data.is_empty() || data.len() > crate::session_proto::CHUNK_DATA_MAX {
            return Err(Error::InvalidKey);
        }
        expected_offset += data.len() as u64;
    }
    if expected_offset != total_len {
        return Err(Error::InvalidKey);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{Identity, SignatureBytes};

    #[test]
    fn verifica_aviso_assinado() {
        let id = Identity::generate();
        let mut notice = SignedNotice {
            id: "n-1".into(),
            title: "Manutencao".into(),
            body: "Servidor reinicia as 03h".into(),
            published_at: 1_700_000_000,
            signature: SignatureBytes::from_bytes([0u8; 64]),
        };
        let sig = id.sign(&notice_signing_payload(&notice));
        notice.signature = SignatureBytes::from_bytes(sig.to_bytes());

        assert!(verify_notice(&notice, &id.public_key()).is_ok());

        notice.body.push('!');
        assert!(verify_notice(&notice, &id.public_key()).is_err());
    }

    #[test]
    fn verifica_manifesto_e_bloqueia_rollback() {
        let id = Identity::generate();
        let mut manifest = UpdateManifest {
            version: "0.2.0".into(),
            min_version: "0.1.0".into(),
            sha256: sha256_bytes(b"binario"),
            url: "https://example.com/farol-0.2.0".into(),
            signature: SignatureBytes::from_bytes([0u8; 64]),
        };
        let sig = id.sign(&update_signing_payload(&manifest));
        manifest.signature = SignatureBytes::from_bytes(sig.to_bytes());

        assert!(verify_update_manifest(&manifest, "0.1.0", &id.public_key()).unwrap());
        assert!(!verify_update_manifest(&manifest, "0.2.0", &id.public_key()).unwrap());
        // Rollback para versao menor que current_version deve falhar.
        assert!(verify_update_manifest(&manifest, "0.3.0", &id.public_key()).is_err());
    }

    #[test]
    fn verifica_stream_de_audio() {
        assert!(verify_audio_stream(&[(0, vec![0u8; 1024])], 1024).is_ok());
        assert!(verify_audio_stream(&[(4, vec![0u8; 4])], 4).is_err());
        assert!(verify_audio_stream(&[(0, vec![0u8; 4])], 8).is_err());
    }
}
