//! Injecao de entrada no Linux. A captura (wlr-screencopy/X11) fica em `farol-capture`.

#![cfg(target_os = "linux")]

use farol_core::session_proto::InputKind;

use crate::media::InputInjector;

/// Injecao de entrada no Linux (pendente: uinput/libei; hoje ignora eventos).
pub struct LinuxMedia;

impl LinuxMedia {
    /// Cria o backend Linux.
    pub fn new() -> Self {
        Self
    }
}

impl InputInjector for LinuxMedia {
    fn inject(&mut self, _event: &InputKind) {}
}
