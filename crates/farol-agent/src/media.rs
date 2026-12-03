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

/// Pixel do quadro recebido pelo controlador -> coordenada na area de
/// trabalho virtual do host (a que o injetor usa).
///
/// Monitor principal: escala para o tamanho da tela como antes. Outro
/// monitor: escala para o retangulo dele (no Windows, o retangulo no mesmo
/// contexto de DPI do agente; senao a geometria fisica informada pela captura).
pub fn map_to_desktop(
    x: i32,
    y: i32,
    frame: (u32, u32),
    monitor: Option<&farol_capture::MonitorDesc>,
) -> (i32, i32) {
    match monitor {
        Some(m) if !m.primary => {
            let (rx, ry, rw, rh) =
                logical_rect(&m.name).unwrap_or((m.x, m.y, m.width as i32, m.height as i32));
            let (sx, sy) = crate::video::frame_to_screen(x, y, frame, (rw, rh));
            (rx + sx, ry + sy)
        }
        _ => match screen_size() {
            Some(screen) => crate::video::frame_to_screen(x, y, frame, screen),
            None => (x, y),
        },
    }
}

/// Coordenada da area de trabalho virtual -> 0..=65535 (`MOUSEEVENTF_VIRTUALDESK`).
pub fn normalize_virtual(x: i32, y: i32, virt: (i32, i32, i32, i32)) -> (i32, i32) {
    let (vx, vy, vw, vh) = virt;
    let n = |p: i32, o: i32, len: i32| {
        let len = i64::from(len.max(1));
        let rel = (i64::from(p) - i64::from(o)).clamp(0, len - 1);
        (rel * 65535 / (len - 1).max(1)) as i32
    };
    (n(x, vx, vw), n(y, vy, vh))
}

/// Retangulo (x, y, largura, altura) do monitor `device` (`\.\DISPLAYn`)
/// no contexto de DPI deste processo.
#[cfg(target_os = "windows")]
pub fn logical_rect(device: &str) -> Option<(i32, i32, i32, i32)> {
    use windows_sys::Win32::Foundation::{BOOL, LPARAM, RECT};
    use windows_sys::Win32::Graphics::Gdi::{
        EnumDisplayMonitors, GetMonitorInfoW, HDC, HMONITOR, MONITORINFO, MONITORINFOEXW,
    };

    unsafe extern "system" fn collect(m: HMONITOR, _: HDC, _: *mut RECT, data: LPARAM) -> BOOL {
        // SAFETY: `data` aponta para o Vec abaixo, vivo durante a enumeracao.
        let out = unsafe { &mut *(data as *mut Vec<(String, RECT)>) };
        // SAFETY: estrutura zerada com cbSize correto.
        let mut info: MONITORINFOEXW = unsafe { std::mem::zeroed() };
        info.monitorInfo.cbSize = std::mem::size_of::<MONITORINFOEXW>() as u32;
        if unsafe { GetMonitorInfoW(m, &mut info as *mut MONITORINFOEXW as *mut MONITORINFO) } != 0
        {
            let n = info.szDevice.iter().position(|&c| c == 0).unwrap_or(32);
            out.push((
                String::from_utf16_lossy(&info.szDevice[..n]),
                info.monitorInfo.rcMonitor,
            ));
        }
        1
    }

    let mut found: Vec<(String, RECT)> = Vec::new();
    // SAFETY: callback acima; ponteiro de dados valido durante a chamada.
    unsafe {
        EnumDisplayMonitors(
            std::ptr::null_mut(),
            std::ptr::null(),
            Some(collect),
            &mut found as *mut Vec<(String, RECT)> as LPARAM,
        );
    }
    found
        .into_iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(device))
        .map(|(_, r)| (r.left, r.top, r.right - r.left, r.bottom - r.top))
}

/// Sem enumeracao nativa: usa a geometria da captura.
#[cfg(not(target_os = "windows"))]
pub fn logical_rect(_device: &str) -> Option<(i32, i32, i32, i32)> {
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
    fn quadro_para_area_de_trabalho_e_normalizacao() {
        // segundo monitor (sintetico, sem nome real): geometria da captura
        let m = farol_capture::synthetic_monitors((1280, 720)).remove(1);
        assert_eq!(
            map_to_desktop(512, 384, (1024, 768), Some(&m)),
            (1280 + 512, 384)
        );
        // quadro reduzido pela metade no segundo monitor
        assert_eq!(
            map_to_desktop(256, 192, (512, 384), Some(&m)),
            (1280 + 512, 384)
        );
        // area virtual 0..2304 x 0..768: extremos
        let virt = (0, 0, 2304, 768);
        assert_eq!(normalize_virtual(0, 0, virt), (0, 0));
        assert_eq!(normalize_virtual(2303, 767, virt), (65535, 65535));
        assert_eq!(normalize_virtual(-50, 9999, virt), (0, 65535));
        // monitor a esquerda do principal (x negativo)
        assert_eq!(normalize_virtual(-1920, 0, (-1920, 0, 3840, 1080)).0, 0);
        assert!(logical_rect("nao-existe").is_none());
    }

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
