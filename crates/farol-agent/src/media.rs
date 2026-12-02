//! Abstracao de captura de tela, codecs e injecao de entrada do agente.
//!
//! Fornece uma interface uniforme para multiplos monitores, permitindo
//! backends nativos (DXGI/GDI no Windows, XShm/PipeWire no Linux) e um
//! backend `HeadlessMedia` para testes automatizados e ambientes sem tela.

use farol_core::session_proto::{InputKind, MonitorInfo, SessionMessage, VideoCodec};

/// Fonte de captura de tela por monitor.
pub trait ScreenCapturer: Send + Sync {
    /// Lista os monitores disponiveis.
    fn monitors(&self) -> Vec<MonitorInfo>;

    /// Captura um quadro do monitor indicado.
    fn capture_frame(&mut self, monitor_id: u32, codec: VideoCodec) -> SessionMessage;
}

/// Injetor de eventos de mouse e teclado no sistema operacional.
pub trait InputInjector: Send + Sync {
    /// Aplica um evento de entrada recebido do controlador.
    fn inject(&mut self, event: &InputKind);
}

/// Backend sem tela para testes, CI e sessoes de diagnostico.
pub struct HeadlessMedia {
    width: u32,
    height: u32,
    pub injected_events: usize,
}

impl HeadlessMedia {
    /// Cria um backend headless com resolucao padrao 1280x720.
    pub fn new(width: u32, height: u32) -> Self {
        Self {
            width,
            height,
            injected_events: 0,
        }
    }
}

impl ScreenCapturer for HeadlessMedia {
    fn monitors(&self) -> Vec<MonitorInfo> {
        vec![MonitorInfo {
            id: 0,
            name: "Primary".into(),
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

impl InputInjector for HeadlessMedia {
    fn inject(&mut self, _event: &InputKind) {
        self.injected_events += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use farol_core::session_proto::MouseButton;

    #[test]
    fn captura_e_injecao_headless_funcionam() {
        let mut media = HeadlessMedia::new(1920, 1080);
        let mons = media.monitors();
        assert_eq!(mons.len(), 1);
        assert!(mons[0].primary);

        let frame = media.capture_frame(0, VideoCodec::Vp9);
        assert!(matches!(
            frame,
            SessionMessage::VideoFrame {
                width: 1920,
                height: 1080,
                codec: VideoCodec::Vp9,
                ..
            }
        ));

        media.inject(&InputKind::MouseButton {
            button: MouseButton::Left,
            pressed: true,
        });
        assert_eq!(media.injected_events, 1);
    }
}
