//! Politica de acesso e trilha de auditoria do agente (Fase 4).

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use farol_core::access::{AccessPolicy, Action, AuditChain, AuditEvent, SessionAccess};
use farol_core::ids::SessionId;
use farol_core::session_proto::SessionMessage;

/// Estado de acesso compartilhado entre os streams do agente.
pub struct AccessCtx {
    /// Politica configurada no host.
    pub policy: AccessPolicy,
    /// Estado de autenticacao/permissoes por sessao.
    pub sessions: tokio::sync::RwLock<HashMap<SessionId, SessionAccess>>,
    audit: std::sync::Mutex<AuditLog>,
}

struct AuditLog {
    path: PathBuf,
    chain: AuditChain,
}

impl AccessCtx {
    /// Carrega a politica e retoma a cadeia de auditoria em `audit_path`.
    ///
    /// Recusa iniciar se a trilha existente estiver adulterada.
    pub fn new(policy: AccessPolicy, audit_path: &Path) -> Result<Self> {
        if let Some(dir) = audit_path.parent()
            && !dir.as_os_str().is_empty()
        {
            std::fs::create_dir_all(dir)
                .with_context(|| format!("nao foi possivel criar {}", dir.display()))?;
        }
        let chain = match std::fs::read_to_string(audit_path) {
            Ok(text) => {
                let records = farol_core::access::parse_audit_log(&text).with_context(|| {
                    format!(
                        "trilha de auditoria {} invalida ou adulterada",
                        audit_path.display()
                    )
                })?;
                AuditChain::resume(&records)?
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => AuditChain::default(),
            Err(err) => {
                return Err(err).with_context(|| format!("falha ao ler {}", audit_path.display()));
            }
        };
        Ok(Self {
            policy,
            sessions: Default::default(),
            audit: std::sync::Mutex::new(AuditLog {
                path: audit_path.to_path_buf(),
                chain,
            }),
        })
    }

    /// Registra um evento encadeado na trilha (JSON Lines, append-only).
    pub fn audit(&self, event: AuditEvent) {
        let Ok(mut log) = self.audit.lock() else {
            tracing::error!("auditoria: mutex envenenado");
            return;
        };
        let record = match log.chain.append(now_secs(), event) {
            Ok(r) => r,
            Err(err) => {
                tracing::error!(%err, "auditoria: falha ao montar registro");
                return;
            }
        };
        let line = match serde_json::to_string(&record) {
            Ok(l) => l,
            Err(err) => {
                tracing::error!(%err, "auditoria: falha ao serializar");
                return;
            }
        };
        let result = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log.path)
            .and_then(|mut f| writeln!(f, "{line}"));
        if let Err(err) = result {
            tracing::error!(%err, path = %log.path.display(), "auditoria: falha ao gravar");
        }
    }
}

/// Horario Unix em segundos.
pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Permissao exigida por cada mensagem vinda do controlador.
pub fn action_for(msg: &SessionMessage) -> Option<Action> {
    match msg {
        SessionMessage::QualityConfig { .. } | SessionMessage::MonitorList { .. } => {
            Some(Action::View)
        }
        SessionMessage::InputEvent { .. } => Some(Action::Input),
        SessionMessage::ChatMessage { .. } => Some(Action::Chat),
        SessionMessage::ClipboardUpdate { .. } => Some(Action::Clipboard),
        SessionMessage::FileOffer { .. } | SessionMessage::FileChunk { .. } => Some(Action::Files),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use farol_core::protocol::Permissions;

    #[test]
    fn auditoria_persiste_e_retoma_cadeia() {
        let dir = std::env::temp_dir().join(format!("farol-audit-unit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("audit.jsonl");
        let ctx = AccessCtx::new(AccessPolicy::default(), &path).unwrap();
        ctx.audit(AuditEvent::AuthSucceeded {
            session: "s".into(),
            peer: "p".into(),
        });
        drop(ctx);
        let ctx = AccessCtx::new(AccessPolicy::default(), &path).unwrap();
        ctx.audit(AuditEvent::PermissionDenied {
            session: "s".into(),
            peer: "p".into(),
            action: "files".into(),
        });
        let text = std::fs::read_to_string(&path).unwrap();
        let records = farol_core::access::parse_audit_log(&text).unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[1].seq, 2);

        // adulteracao impede retomar
        std::fs::write(&path, text.replace("files", "chat")).unwrap();
        assert!(AccessCtx::new(AccessPolicy::default(), &path).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mapeia_mensagens_para_permissoes() {
        let chat = SessionMessage::ChatMessage {
            sender: "a".into(),
            text: "b".into(),
            timestamp_ms: 0,
        };
        assert_eq!(action_for(&chat), Some(Action::Chat));
        let clip = SessionMessage::ClipboardUpdate { text: "x".into() };
        assert_eq!(action_for(&clip), Some(Action::Clipboard));
        let ack = SessionMessage::FileAck {
            transfer_id: 1,
            offset: 0,
        };
        assert_eq!(action_for(&ack), None);
        assert!(!Permissions::VIEW_ONLY.allows(Action::Clipboard));
    }
}
