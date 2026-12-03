//! Politica de acesso e trilha de auditoria do agente (Fase 4).

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use farol_core::access::{
    AccessPolicy, Action, AuditChain, AuditEvent, DeviceLockouts, LockoutPolicy, SessionAccess,
};
use farol_core::ids::{DeviceId, SessionId};
use farol_core::session_proto::SessionMessage;

/// Estado de acesso compartilhado entre os streams do agente.
pub struct AccessCtx {
    /// Politica configurada no host.
    pub policy: AccessPolicy,
    /// Estado de autenticacao/permissoes por sessao.
    pub sessions: tokio::sync::RwLock<HashMap<SessionId, SessionAccess>>,
    audit: std::sync::Mutex<AuditLog>,
    /// Bloqueio temporario por dispositivo (entre sessoes e reinicios).
    pub lockout_policy: LockoutPolicy,
    lockouts: std::sync::Mutex<Lockouts>,
}

struct Lockouts {
    /// `None` = so em memoria (testes).
    path: Option<PathBuf>,
    state: DeviceLockouts,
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
            lockout_policy: LockoutPolicy::default(),
            lockouts: std::sync::Mutex::new(Lockouts {
                path: None,
                state: DeviceLockouts::default(),
            }),
        })
    }

    /// Ativa o bloqueio por dispositivo persistido em `path` (JSON).
    /// Recusa iniciar se o arquivo existir e estiver corrompido.
    pub fn with_lockouts(mut self, policy: LockoutPolicy, path: &Path) -> Result<Self> {
        let state = match std::fs::read_to_string(path) {
            Ok(text) => serde_json::from_str(&text)
                .with_context(|| format!("{} invalido ou adulterado", path.display()))?,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => DeviceLockouts::default(),
            Err(err) => {
                return Err(err).with_context(|| format!("falha ao ler {}", path.display()));
            }
        };
        self.lockout_policy = policy;
        self.lockouts = std::sync::Mutex::new(Lockouts {
            path: Some(path.to_path_buf()),
            state,
        });
        Ok(self)
    }

    /// `Some(ate)` se o dispositivo esta bloqueado agora.
    pub fn device_locked(&self, device: &DeviceId) -> Option<u64> {
        let guard = self.lockouts.lock().ok()?;
        guard.state.locked_until(device, now_secs())
    }

    /// Registra falha de autenticacao do dispositivo; persiste e audita o
    /// bloqueio quando ele e disparado. Devolve `Some(ate)` nesse caso.
    pub fn record_auth_failure(&self, device: &DeviceId) -> Option<u64> {
        let now = now_secs();
        let (until, lockouts) = {
            let Ok(mut guard) = self.lockouts.lock() else {
                tracing::error!("bloqueios: mutex envenenado");
                return None;
            };
            let policy = self.lockout_policy;
            guard.state.prune(&policy, now);
            let until = guard.state.record_failure(&policy, device, now);
            let lockouts = guard
                .state
                .devices
                .get(&device.to_string())
                .map(|r| r.lockouts)
                .unwrap_or(0);
            persist_lockouts(&guard);
            (until, lockouts)
        };
        if let Some(until) = until {
            self.audit(AuditEvent::DeviceLocked {
                peer: device.to_string(),
                until,
                lockouts,
            });
        }
        until
    }

    /// Sucesso de autenticacao: zera o historico do dispositivo.
    pub fn record_auth_success(&self, device: &DeviceId) {
        if let Ok(mut guard) = self.lockouts.lock() {
            guard.state.record_success(device);
            persist_lockouts(&guard);
        }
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

fn persist_lockouts(l: &Lockouts) {
    let Some(path) = &l.path else {
        return;
    };
    let result = serde_json::to_vec_pretty(&l.state)
        .map_err(std::io::Error::other)
        .and_then(|bytes| {
            let tmp = path.with_extension("part");
            std::fs::write(&tmp, bytes)?;
            std::fs::rename(&tmp, path)
        });
    if let Err(err) = result {
        tracing::error!(%err, path = %path.display(), "bloqueios: falha ao gravar");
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
        SessionMessage::FileOffer { .. }
        | SessionMessage::FileChunk { .. }
        | SessionMessage::FileListRequest
        | SessionMessage::FileRequest { .. } => Some(Action::Files),
        SessionMessage::PrivacyMode { .. } => Some(Action::Privacy),
        SessionMessage::RecordingNotice { .. } => Some(Action::Record),
        SessionMessage::WakeOnLan { .. } => Some(Action::Wake),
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
    fn bloqueio_persiste_entre_reinicios() {
        let dir = std::env::temp_dir().join(format!("farol-lock-unit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let lock_path = dir.join("lockouts.json");
        let policy = LockoutPolicy {
            threshold: 2,
            base_secs: 600,
            max_secs: 600,
            decay_secs: 3600,
        };
        let dev = farol_core::crypto::Identity::generate()
            .public_key()
            .device_id();
        let ctx = AccessCtx::new(AccessPolicy::default(), &dir.join("audit.jsonl"))
            .unwrap()
            .with_lockouts(policy, &lock_path)
            .unwrap();
        assert!(ctx.record_auth_failure(&dev).is_none());
        assert!(ctx.record_auth_failure(&dev).is_some());
        assert!(ctx.device_locked(&dev).is_some());
        drop(ctx);

        // "reinicio": novo contexto le o mesmo arquivo
        let ctx = AccessCtx::new(AccessPolicy::default(), &dir.join("audit.jsonl"))
            .unwrap()
            .with_lockouts(policy, &lock_path)
            .unwrap();
        assert!(
            ctx.device_locked(&dev).is_some(),
            "bloqueio sobrevive ao reinicio"
        );
        let audit = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
        assert!(audit.contains("device_locked"), "{audit}");

        // arquivo corrompido: recusa iniciar
        std::fs::write(&lock_path, b"{nao e json").unwrap();
        assert!(
            AccessCtx::new(AccessPolicy::default(), &dir.join("audit.jsonl"))
                .unwrap()
                .with_lockouts(policy, &lock_path)
                .is_err()
        );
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
        assert_eq!(
            action_for(&SessionMessage::FileListRequest),
            Some(Action::Files)
        );
        assert_eq!(
            action_for(&SessionMessage::FileRequest { name: "a".into() }),
            Some(Action::Files)
        );
        assert_eq!(
            action_for(&SessionMessage::MonitorList { monitors: vec![] }),
            Some(Action::View)
        );
        assert!(!Permissions::VIEW_ONLY.allows(Action::Clipboard));
    }
}
