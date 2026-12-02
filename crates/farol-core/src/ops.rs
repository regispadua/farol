//! Operacoes de integridade: verificacao de avisos assinados, manifesto de
//! atualizacao remota (com protecao contra rollback) e hash de arquivos.

use sha2::{Digest, Sha256};

use crate::crypto::{Identity, PublicKey};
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

/// Tolerancia de relogio para `published_at` no futuro (segundos).
pub const NOTICE_MAX_FUTURE_SKEW_SECS: u64 = 300;

/// Verifica assinatura e recusa aviso datado no futuro alem da tolerancia
/// (`now` em segundos Unix). Use no lado que exibe o aviso.
pub fn verify_notice_at(notice: &SignedNotice, publisher: &PublicKey, now: u64) -> Result<()> {
    verify_notice(notice, publisher)?;
    if notice.published_at > now.saturating_add(NOTICE_MAX_FUTURE_SKEW_SECS) {
        return Err(Error::NoticeRejected(format!(
            "published_at {} esta no futuro",
            notice.published_at
        )));
    }
    Ok(())
}

/// Assina um aviso com a chave dedicada do mantenedor.
pub fn sign_notice(maintainer: &Identity, notice: &mut SignedNotice) {
    notice.signature = maintainer.sign_bytes(&notice_signing_payload(notice));
}

/// Assina um manifesto de atualizacao com a chave dedicada do mantenedor.
pub fn sign_update_manifest(maintainer: &Identity, manifest: &mut UpdateManifest) {
    manifest.signature = maintainer.sign_bytes(&update_signing_payload(manifest));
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
        return Err(Error::UpdateRejected(
            "SHA-256 do pacote nao confere com o manifesto".into(),
        ));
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

    let parse = |v: &str| {
        parse_semver_triple(v).ok_or_else(|| Error::UpdateRejected(format!("versao invalida: {v}")))
    };
    let cur = parse(current_version)?;
    let target = parse(&manifest.version)?;
    let min_v = parse(&manifest.min_version)?;

    if target < min_v {
        return Err(Error::UpdateRejected(format!(
            "versao {} abaixo do minimo {}",
            manifest.version, manifest.min_version
        )));
    }
    if target < cur {
        return Err(Error::UpdateRejected(format!(
            "rollback bloqueado: {} < atual {current_version}",
            manifest.version
        )));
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
    fn fase5_aviso_assinado_pelo_mantenedor_e_data() {
        let maint = Identity::generate();
        let outro = Identity::generate();
        let now = 1_700_000_000;
        let mut notice = SignedNotice {
            id: "n-5".into(),
            title: "Janela".into(),
            body: "Atualizacao 0.2.0".into(),
            published_at: now,
            signature: SignatureBytes::from_bytes([0u8; 64]),
        };
        sign_notice(&maint, &mut notice);
        verify_notice_at(&notice, &maint.public_key(), now).unwrap();
        // chave errada (ex.: identidade do host em vez da do mantenedor)
        assert!(verify_notice_at(&notice, &outro.public_key(), now).is_err());
        // datado no futuro alem da tolerancia
        let mut futuro = notice.clone();
        futuro.published_at = now + NOTICE_MAX_FUTURE_SKEW_SECS + 1;
        sign_notice(&maint, &mut futuro);
        assert!(matches!(
            verify_notice_at(&futuro, &maint.public_key(), now),
            Err(Error::NoticeRejected(_))
        ));
        // dentro da tolerancia
        futuro.published_at = now + 60;
        sign_notice(&maint, &mut futuro);
        verify_notice_at(&futuro, &maint.public_key(), now).unwrap();
    }

    #[test]
    fn fase5_pacote_hash_minimo_e_rollback() {
        let maint = Identity::generate();
        let pacote = b"farol-0.2.0-pacote".to_vec();
        let mut manifest = UpdateManifest {
            version: "0.2.0".into(),
            min_version: "0.1.0".into(),
            sha256: sha256_bytes(&pacote),
            url: "file:///tmp/farol-0.2.0".into(),
            signature: SignatureBytes::from_bytes([0u8; 64]),
        };
        sign_update_manifest(&maint, &mut manifest);
        let pk = maint.public_key();
        assert!(verify_update_package(&manifest, &pacote, "0.1.0", &pk).unwrap());
        // pacote adulterado
        let mut ruim = pacote.clone();
        ruim[0] ^= 1;
        let err = verify_update_package(&manifest, &ruim, "0.1.0", &pk).unwrap_err();
        assert!(err.to_string().contains("SHA-256"), "{err}");
        // rollback
        let err = verify_update_manifest(&manifest, "0.3.1", &pk).unwrap_err();
        assert!(err.to_string().contains("rollback"), "{err}");
        // manifesto alterado depois de assinado (troca de URL)
        let mut trocado = manifest.clone();
        trocado.url = "https://malicioso.example/farol".into();
        assert!(verify_update_manifest(&trocado, "0.1.0", &pk).is_err());
        // versao abaixo do minimo declarado
        let mut abaixo = manifest.clone();
        abaixo.min_version = "0.3.0".into();
        sign_update_manifest(&maint, &mut abaixo);
        assert!(verify_update_manifest(&abaixo, "0.1.0", &pk).is_err());
        // versao invalida
        let mut invalida = manifest.clone();
        invalida.version = "dois".into();
        sign_update_manifest(&maint, &mut invalida);
        assert!(verify_update_manifest(&invalida, "0.1.0", &pk).is_err());
        // pre-release e prefixo v aceitos pelo parser
        let mut pre = manifest.clone();
        pre.version = "v0.2.1-rc1".into();
        sign_update_manifest(&maint, &mut pre);
        assert!(verify_update_manifest(&pre, "0.2.0", &pk).unwrap());
    }

    #[test]
    fn verifica_stream_de_audio() {
        assert!(verify_audio_stream(&[(0, vec![0u8; 1024])], 1024).is_ok());
        assert!(verify_audio_stream(&[(4, vec![0u8; 4])], 4).is_err());
        assert!(verify_audio_stream(&[(0, vec![0u8; 4])], 8).is_err());
    }
}
