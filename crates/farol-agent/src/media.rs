//! Injecao de entrada do agente.
//!
//! A captura de tela fica no crate `farol-capture` (DXGI/GDI no Windows,
//! wlr-screencopy/X11 no Linux, fonte sintetica) e o codec em `farol-codec`;
//! veja `video.rs`. `HeadlessMedia` so conta eventos (testes, CI, `--headless`).

use farol_core::session_proto::InputKind;

/// Injetor de eventos de mouse e teclado no sistema operacional.
pub trait InputInjector: Send + Sync {
    /// Aplica um evento de entrada recebido do controlador.
    fn inject(&mut self, event: &InputKind);
}

/// Tamanho da tela usado pelo injetor nativo (`None` = sem escala).
pub fn screen_size() -> Option<(i32, i32)> {
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            GetSystemMetrics, SM_CXSCREEN, SM_CYSCREEN,
        };
        // SAFETY: sem ponteiros.
        let (w, h) = unsafe { (GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)) };
        if w > 0 && h > 0 {
            return Some((w, h));
        }
    }
    None
}

/// Backend sem efeito no sistema, para testes, CI e `--headless`.
#[derive(Default)]
pub struct HeadlessMedia {
    pub injected_events: usize,
}

impl HeadlessMedia {
    /// Cria o backend headless.
    pub fn new() -> Self {
        Self::default()
    }
}

impl InputInjector for HeadlessMedia {
    fn inject(&mut self, _event: &InputKind) {
        self.injected_events += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use farol_core::session_proto::MouseButton;
    use std::time::Duration;

    #[test]
    fn captura_e_injecao_headless_funcionam() {
        // captura headless = fonte sintetica explicita do farol-capture
        let mut cap = farol_capture::open(&farol_capture::CaptureOptions {
            backend: farol_capture::Backend::Synthetic,
            synthetic_size: (1920, 1080),
            ..Default::default()
        })
        .unwrap()
        .capturer;
        let frame = cap.capture(Duration::ZERO).unwrap().unwrap();
        assert_eq!((frame.width, frame.height), (1920, 1080));
        assert!(frame.is_valid());

        let mut media = HeadlessMedia::new();
        media.inject(&InputKind::MouseButton {
            button: MouseButton::Left,
            pressed: true,
        });
        assert_eq!(media.injected_events, 1);
    }
}
