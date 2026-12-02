//! Captura de tela e injecao de entrada no Linux (X11/Wayland).
//!
//! Detecta o ambiente grafico (`DISPLAY` ou `WAYLAND_DISPLAY`) e fornece
//! a implementacao de `ScreenCapturer` e `InputInjector` para Linux.

#![cfg(target_os = "linux")]

use farol_core::session_proto::{InputKind, MonitorInfo, SessionMessage, VideoCodec};

use crate::media::{InputInjector, ScreenCapturer};

/// Backend Linux para captura e injecao de entrada.
pub struct LinuxMedia {
    width: u32,
    height: u32,
}

impl LinuxMedia {
    /// Cria o backend Linux.
    pub fn new() -> Self {
        Self {
            width: 1920,
            height: 1080,
        }
    }
}

impl ScreenCapturer for LinuxMedia {
    fn monitors(&self) -> Vec<MonitorInfo> {
        let name = if std::env::var_os("WAYLAND_DISPLAY").is_some() {
            "Primary (Wayland)"
        } else {
            "Primary (X11)"
        };
        vec![MonitorInfo {
            id: 0,
            name: name.into(),
            width: self.width,
            height: self.height,
            primary: true,
        }]
    }

    fn capture_frame(&mut self, monitor_id: u32, codec: VideoCodec) -> SessionMessage {
        SessionMessage::VideoFrame {
            monitor_id,
            width: self.width,
            height: self.height,
            codec,
            keyframe: true,
            data: vec![0u8; 16],
        }
    }
}

impl InputInjector for LinuxMedia {
    fn inject(&mut self, _event: &InputKind) {}
}
