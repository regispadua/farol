use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use farol_core::crypto::PublicKey;
use farol_core::ids::DeviceId;
use tokio::sync::RwLock;

#[derive(Clone)]
#[allow(dead_code)]
pub struct Registration {
    pub public_key: PublicKey,
    pub connection: quinn::Connection,
    #[allow(dead_code)]
    pub last_seen: Instant,
}

#[derive(Clone, Default)]
pub struct Registry {
    inner: Arc<RwLock<HashMap<DeviceId, Registration>>>,
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn register(&self, device: DeviceId, reg: Registration) {
        let mut inner = self.inner.write().await;
        if let Some(old) = inner.insert(device, reg) {
            if old.connection.stable_id() != inner.get(&device).unwrap().connection.stable_id() {
                old.connection.close(0u32.into(), b"replaced");
            }
        }
    }

    #[allow(dead_code)]
    pub async fn touch(&self, device: &DeviceId) {
        let mut inner = self.inner.write().await;
        if let Some(reg) = inner.get_mut(device) {
            reg.last_seen = Instant::now();
        }
    }

    #[allow(dead_code)]
    pub async fn get(&self, device: &DeviceId) -> Option<Registration> {
        let inner = self.inner.read().await;
        inner.get(device).cloned()
    }

    pub async fn remove_connection(&self, stable_id: usize) {
        let mut inner = self.inner.write().await;
        inner.retain(|_, reg| reg.connection.stable_id() != stable_id);
    }
}
