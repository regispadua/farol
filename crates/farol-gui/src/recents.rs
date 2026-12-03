//! Conexoes recentes e favoritas (`gui-recents.json` no diretorio de dados
//! do cliente). Nunca guarda senha nem codigo TOTP.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

/// Maximo de recentes nao favoritos mantidos.
pub const MAX_RECENTS: usize = 20;

/// Uma conexao lembrada (sem segredos).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recent {
    /// Apelido opcional.
    #[serde(default)]
    pub label: String,
    /// ID do host.
    pub target: String,
    /// Servidor `ip:porta`.
    pub server: String,
    /// Opcoes de TLS/transporte usadas (caminhos e nomes, nunca segredos).
    #[serde(default)]
    pub quic_ca: String,
    /// Nome esperado no certificado QUIC.
    #[serde(default)]
    pub quic_name: String,
    /// Endereco WSS de fallback.
    #[serde(default)]
    pub wss: String,
    /// Favorito (nao sai da lista).
    #[serde(default)]
    pub favorite: bool,
    /// Ultimo uso (Unix, s).
    #[serde(default)]
    pub last_used: u64,
}

impl Recent {
    fn same(&self, other: &Recent) -> bool {
        self.target == other.target && self.server == other.server
    }
}

/// Lista persistida.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct Recents {
    /// Entradas, favoritos primeiro e depois as mais recentes.
    pub entries: Vec<Recent>,
}

impl Recents {
    /// Caminho do arquivo.
    pub fn path(data_dir: &Path) -> PathBuf {
        data_dir.join("gui-recents.json")
    }

    /// Le a lista (vazia se nao existe; arquivo corrompido vira erro).
    pub fn load(data_dir: &Path) -> Result<Self> {
        match std::fs::read_to_string(Self::path(data_dir)) {
            Ok(t) => serde_json::from_str(&t).context("gui-recents.json invalido"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e).context("falha ao ler gui-recents.json"),
        }
    }

    /// Grava a lista.
    pub fn save(&self, data_dir: &Path) -> Result<()> {
        std::fs::create_dir_all(data_dir)?;
        std::fs::write(Self::path(data_dir), serde_json::to_vec_pretty(self)?)
            .context("falha ao gravar gui-recents.json")
    }

    fn sort(&mut self) {
        self.entries.sort_by(|a, b| {
            b.favorite
                .cmp(&a.favorite)
                .then(b.last_used.cmp(&a.last_used))
        });
    }

    /// Registra uso (mantem favorito e apelido; limita os nao favoritos).
    pub fn touch(&mut self, mut entry: Recent, now: u64) {
        if let Some(old) = self.entries.iter().find(|e| e.same(&entry)) {
            entry.favorite |= old.favorite;
            if entry.label.is_empty() {
                entry.label = old.label.clone();
            }
        }
        entry.last_used = now;
        self.entries.retain(|e| !e.same(&entry));
        self.entries.push(entry);
        self.sort();
        let mut plain = 0;
        self.entries.retain(|e| {
            if e.favorite {
                return true;
            }
            plain += 1;
            plain <= MAX_RECENTS
        });
    }

    /// Liga/desliga favorito.
    pub fn toggle_favorite(&mut self, index: usize) {
        if let Some(e) = self.entries.get_mut(index) {
            e.favorite = !e.favorite;
        }
        self.sort();
    }

    /// Remove uma entrada.
    pub fn remove(&mut self, index: usize) {
        if index < self.entries.len() {
            self.entries.remove(index);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(target: &str) -> Recent {
        Recent {
            label: String::new(),
            target: target.into(),
            server: "10.0.0.1:47800".into(),
            quic_ca: String::new(),
            quic_name: String::new(),
            wss: String::new(),
            favorite: false,
            last_used: 0,
        }
    }

    #[test]
    fn recentes_ordenam_limitam_e_preservam_favoritos() {
        let mut l = Recents::default();
        l.touch(r("A"), 1);
        l.touch(r("B"), 2);
        assert_eq!(l.entries[0].target, "B");
        l.toggle_favorite(1); // A favorito
        assert_eq!(l.entries[0].target, "A");
        l.touch(r("A"), 3); // reuso nao perde o favorito
        assert!(l.entries[0].favorite);
        for i in 0..30 {
            l.touch(r(&format!("X{i}")), 10 + i);
        }
        assert_eq!(l.entries.len(), MAX_RECENTS + 1);
        assert!(l.entries.iter().any(|e| e.target == "A" && e.favorite));
        assert!(!l.entries.iter().any(|e| e.target == "B"));
        l.remove(0);
        assert!(!l.entries.iter().any(|e| e.target == "A"));
    }

    #[test]
    fn recentes_persistem_sem_segredos() {
        let dir = std::env::temp_dir().join(format!("farol-gui-recents-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(Recents::load(&dir).unwrap().entries.is_empty());
        let mut l = Recents::default();
        l.touch(r("K7QX"), 5);
        l.save(&dir).unwrap();
        let text = std::fs::read_to_string(Recents::path(&dir)).unwrap();
        assert!(!text.contains("password") && !text.contains("totp"));
        assert_eq!(Recents::load(&dir).unwrap().entries, l.entries);
        std::fs::write(Recents::path(&dir), "{lixo").unwrap();
        assert!(Recents::load(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
