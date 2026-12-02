//! Captura de tela (GDI/BitBlt) e injecao de entrada (`SendInput`) nativas no Windows.

#![cfg(target_os = "windows")]

use std::mem::size_of;
use std::ptr::null_mut;

use farol_core::session_proto::{InputKind, MonitorInfo, MouseButton, SessionMessage, VideoCodec};
use windows_sys::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, BitBlt, CreateCompatibleBitmap, CreateCompatibleDC,
    DIB_RGB_COLORS, DeleteDC, DeleteObject, GetDC, GetDIBits, ReleaseDC, SRCCOPY, SelectObject,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT, KEYEVENTF_KEYUP, MOUSEEVENTF_ABSOLUTE,
    MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP,
    MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_WHEEL, MOUSEINPUT,
    SendInput,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_CXSCREEN, SM_CYSCREEN};

use crate::media::{InputInjector, ScreenCapturer};
use farol_core::codec::fit_bgra_to_max_frame;

/// Backend nativo Windows usando GDI e `SendInput`.
pub struct WindowsMedia;

impl WindowsMedia {
    /// Cria o backend nativo Windows.
    pub fn new() -> Self {
        Self
    }
}

impl ScreenCapturer for WindowsMedia {
    fn monitors(&self) -> Vec<MonitorInfo> {
        let w = unsafe { GetSystemMetrics(SM_CXSCREEN) }.max(1) as u32;
        let h = unsafe { GetSystemMetrics(SM_CYSCREEN) }.max(1) as u32;
        vec![MonitorInfo {
            id: 0,
            name: "Primary (Windows)".into(),
            width: w,
            height: h,
            primary: true,
        }]
    }

    fn capture_frame(&mut self, monitor_id: u32, codec: VideoCodec) -> SessionMessage {
        let w_raw = unsafe { GetSystemMetrics(SM_CXSCREEN) }.max(1);
        let h_raw = unsafe { GetSystemMetrics(SM_CYSCREEN) }.max(1);
        let w = w_raw as u32;
        let h = h_raw as u32;
        let row_stride = (w as usize) * 4;
        let total_est = row_stride * h as usize;
        let mut buf = vec![0u8; total_est];

        unsafe {
            let hdc_screen = GetDC(null_mut());
            let hdc_mem = CreateCompatibleDC(hdc_screen);
            let hbm = CreateCompatibleBitmap(hdc_screen, w_raw, h_raw);
            let old = SelectObject(hdc_mem, hbm);

            let _ = BitBlt(hdc_mem, 0, 0, w_raw, h_raw, hdc_screen, 0, 0, SRCCOPY);

            let mut bmi = BITMAPINFO {
                bmiHeader: BITMAPINFOHEADER {
                    biSize: size_of::<BITMAPINFOHEADER>() as u32,
                    biWidth: w_raw as i32,
                    biHeight: -(h_raw as i32), // top-down
                    biPlanes: 1,
                    biBitCount: 32,
                    biCompression: BI_RGB,
                    biSizeImage: 0,
                    biXPelsPerMeter: 0,
                    biYPelsPerMeter: 0,
                    biClrUsed: 0,
                    biClrImportant: 0,
                },
                bmiColors: [std::mem::zeroed(); 1],
            };

            GetDIBits(
                hdc_mem,
                hbm,
                0,
                h_raw as u32,
                buf.as_mut_ptr().cast(),
                &mut bmi,
                DIB_RGB_COLORS,
            );

            SelectObject(hdc_mem, old);
            DeleteObject(hbm);
            DeleteDC(hdc_mem);
            ReleaseDC(null_mut(), hdc_screen);
        }

        // Sem codec nativo, reduz BGRA crua para caber no limite conservador.
        // Isto e `RawBgra` menor, NAO VP9/H.264. `MAX_CONTROL_FRAME` 64KiB
        // considera `SessionMessage::encode`, `Relay`, `SessionCipher`, `Envelope`.
        let max_frame_bytes = farol_core::protocol::MAX_CONTROL_FRAME / 64;
        let (dw, dh, data) = fit_bgra_to_max_frame(w, h, &buf, max_frame_bytes);

        SessionMessage::VideoFrame {
            monitor_id,
            width: dw,
            height: dh,
            codec,
            keyframe: true,
            data,
        }
    }
}

impl InputInjector for WindowsMedia {
    fn inject(&mut self, event: &InputKind) {
        let input = match *event {
            InputKind::MouseMove { x, y, .. } => {
                let w = unsafe { GetSystemMetrics(SM_CXSCREEN) }.max(1);
                let h = unsafe { GetSystemMetrics(SM_CYSCREEN) }.max(1);
                let dx = (x * 65535) / w;
                let dy = (y * 65535) / h;
                INPUT {
                    r#type: INPUT_MOUSE,
                    Anonymous: INPUT_0 {
                        mi: MOUSEINPUT {
                            dx,
                            dy,
                            mouseData: 0,
                            dwFlags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE,
                            time: 0,
                            dwExtraInfo: 0,
                        },
                    },
                }
            }
            InputKind::MouseButton { button, pressed } => {
                let flag = match (button, pressed) {
                    (MouseButton::Left, true) => MOUSEEVENTF_LEFTDOWN,
                    (MouseButton::Left, false) => MOUSEEVENTF_LEFTUP,
                    (MouseButton::Right, true) => MOUSEEVENTF_RIGHTDOWN,
                    (MouseButton::Right, false) => MOUSEEVENTF_RIGHTUP,
                    (MouseButton::Middle, true) => MOUSEEVENTF_MIDDLEDOWN,
                    (MouseButton::Middle, false) => MOUSEEVENTF_MIDDLEUP,
                };
                INPUT {
                    r#type: INPUT_MOUSE,
                    Anonymous: INPUT_0 {
                        mi: MOUSEINPUT {
                            dx: 0,
                            dy: 0,
                            mouseData: 0,
                            dwFlags: flag,
                            time: 0,
                            dwExtraInfo: 0,
                        },
                    },
                }
            }
            InputKind::MouseWheel { delta_y, .. } => INPUT {
                r#type: INPUT_MOUSE,
                Anonymous: INPUT_0 {
                    mi: MOUSEINPUT {
                        dx: 0,
                        dy: 0,
                        mouseData: delta_y as u32,
                        dwFlags: MOUSEEVENTF_WHEEL,
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            },
            InputKind::Key { code, pressed } => INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT {
                        wVk: code as u16,
                        wScan: 0,
                        dwFlags: if pressed { 0 } else { KEYEVENTF_KEYUP },
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            },
        };

        unsafe {
            SendInput(1, &input, size_of::<INPUT>() as i32);
        }
    }
}
