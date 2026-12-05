use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use farol_core::crypto::PublicKey;
use farol_core::ids::DeviceId;
use tokio::sync::RwLock;

#[derive(Clone)]
pub struct Registration {
    pub public_key: PublicKey,
    pub connection: quinn::Connection,
    pub last_seen: Instant,
}

#[derive(Clone, Default)]
pub struct Registry {
    inner: Arc<RwLock<HashMap<DeviceId, Registration>>>,
    by_conn: Arc<RwLock<HashMap<usize, DeviceId>>>,
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn register(&self, device: DeviceId, reg: Registration) {
        let stable_id = reg.connection.stable_id();
        let mut inner = self.inner.write().await;
        let mut by_conn = self.by_conn.write().await;
        if let Some(old) = inner.insert(device, reg) {
            by_conn.remove(&old.connection.stable_id());
            if old.connection.stable_id() != stable_id {
                old.connection.close(0u32.into(), b"replaced");
            }
        }
        by_conn.insert(stable_id, device);
    }

    #[allow(dead_code)]
    pub async fn touch(&self, device: &DeviceId) {
        let mut inner = self.inner.write().await;
        if let Some(reg) = inner.get_mut(device) {
            reg.last_seen = Instant::now();
        }
    }

    /// Remove registros sem atividade por `ttl` (ou com conexao ja fechada).
    ///
    /// Devolve os IDs removidos. Conexoes ainda abertas mas ociosas demais sao
    /// fechadas: o par precisa enviar `Ping` (ver `farol_net::keepalive`) para
    /// continuar registrado, o que libera espaco de sessoes antigas no servidor.
    pub async fn prune(&self, ttl: Duration) -> Vec<DeviceId> {
        let now = Instant::now();
        let mut inner = self.inner.write().await;
        let mut by_conn = self.by_conn.write().await;
        let stale: Vec<DeviceId> = inner
            .iter()
            .filter(|(_, r)| {
                r.connection.close_reason().is_some()
                    || now.saturating_duration_since(r.last_seen) > ttl
            })
            .map(|(d, _)| *d)
            .collect();
        for device in &stale {
            if let Some(reg) = inner.remove(device) {
                by_conn.remove(&reg.connection.stable_id());
                if reg.connection.close_reason().is_none() {
                    reg.connection.close(0u32.into(), b"ttl");
                }
            }
        }
        stale
    }

    #[allow(dead_code)]
    pub async fn get(&self, device: &DeviceId) -> Option<Registration> {
        let inner = self.inner.read().await;
        inner.get(device).cloned()
    }

    pub async fn remove_connection(&self, stable_id: usize) {
        let mut inner = self.inner.write().await;
        let mut by_conn = self.by_conn.write().await;
        if let Some(device) = by_conn.remove(&stable_id)
            && inner
                .get(&device)
                .is_some_and(|r| r.connection.stable_id() == stable_id)
        {
            inner.remove(&device);
        }
    }

    pub async fn device_by_connection(&self, stable_id: usize) -> Option<DeviceId> {
        let by_conn = self.by_conn.read().await;
        by_conn.get(&stable_id).copied()
    }
}
