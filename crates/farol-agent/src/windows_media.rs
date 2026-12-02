//! Injecao de entrada (`SendInput`) nativa no Windows. A captura fica em `farol-capture`.

#![cfg(target_os = "windows")]

use std::mem::size_of;

use farol_core::session_proto::{InputKind, MouseButton};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT, KEYEVENTF_KEYUP, MOUSEEVENTF_ABSOLUTE,
    MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP,
    MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_WHEEL, MOUSEINPUT,
    SendInput,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_CXSCREEN, SM_CYSCREEN};

use crate::media::InputInjector;

/// Injecao nativa Windows via `SendInput`.
pub struct WindowsMedia;

impl WindowsMedia {
    /// Cria o backend nativo Windows.
    pub fn new() -> Self {
        Self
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
