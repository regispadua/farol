//! Mapeamento de coordenadas e de eventos de teclado/mouse da janela para o
//! protocolo (`InputKind`). Puro, sem janela: testado em unidade.
//!
//! Convencoes do protocolo usadas aqui:
//! - `MouseMove { x, y }` em pixels do **quadro recebido** (o agente converte
//!   para a tela do host, inclusive quando o quadro foi reduzido);
//! - `Key { code }` = codigo de tecla virtual do Windows (VK), escolhido pela
//!   posicao fisica da tecla (layout do host decide o caractere);
//! - roda: 120 por "dente" (`WHEEL_DELTA`).

use std::collections::BTreeSet;

use egui::{Event, Key, Modifiers, MouseWheelUnit, PointerButton};
use farol_core::session_proto::{InputKind, MouseButton};

/// Retangulo em pontos da janela.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Rect {
    /// Canto esquerdo.
    pub x: f32,
    /// Topo.
    pub y: f32,
    /// Largura.
    pub w: f32,
    /// Altura.
    pub h: f32,
}

impl Rect {
    /// Novo retangulo.
    pub fn new(x: f32, y: f32, w: f32, h: f32) -> Self {
        Self { x, y, w, h }
    }
}

/// Area onde o quadro e desenhado dentro de `avail`, mantendo a proporcao
/// (faixas pretas nas sobras) e sem ampliar alem de `max_scale`.
pub fn fit(avail: Rect, frame_w: u32, frame_h: u32, max_scale: f32) -> Rect {
    if frame_w == 0 || frame_h == 0 || avail.w <= 0.0 || avail.h <= 0.0 {
        return Rect::new(avail.x, avail.y, 0.0, 0.0);
    }
    let scale = (avail.w / frame_w as f32)
        .min(avail.h / frame_h as f32)
        .min(max_scale);
    let w = frame_w as f32 * scale;
    let h = frame_h as f32 * scale;
    Rect::new(
        avail.x + (avail.w - w) / 2.0,
        avail.y + (avail.h - h) / 2.0,
        w,
        h,
    )
}

/// Ponto da janela -> pixel do quadro; `None` fora da imagem.
pub fn to_frame(pos: (f32, f32), shown: Rect, frame_w: u32, frame_h: u32) -> Option<(i32, i32)> {
    if shown.w <= 0.0 || shown.h <= 0.0 || frame_w == 0 || frame_h == 0 {
        return None;
    }
    let rx = (pos.0 - shown.x) / shown.w;
    let ry = (pos.1 - shown.y) / shown.h;
    if !(0.0..1.0).contains(&rx) || !(0.0..1.0).contains(&ry) {
        return None;
    }
    let x = ((rx * frame_w as f32) as i32).clamp(0, frame_w as i32 - 1);
    let y = ((ry * frame_h as f32) as i32).clamp(0, frame_h as i32 - 1);
    Some((x, y))
}

/// Tecla do egui -> VK do Windows.
pub fn vk_for_key(key: Key) -> Option<u32> {
    use Key::*;
    let vk = match key {
        A => 0x41,
        B => 0x42,
        C => 0x43,
        D => 0x44,
        E => 0x45,
        F => 0x46,
        G => 0x47,
        H => 0x48,
        I => 0x49,
        J => 0x4A,
        K => 0x4B,
        L => 0x4C,
        M => 0x4D,
        N => 0x4E,
        O => 0x4F,
        P => 0x50,
        Q => 0x51,
        R => 0x52,
        S => 0x53,
        T => 0x54,
        U => 0x55,
        V => 0x56,
        W => 0x57,
        X => 0x58,
        Y => 0x59,
        Z => 0x5A,
        Num0 => 0x30,
        Num1 => 0x31,
        Num2 => 0x32,
        Num3 => 0x33,
        Num4 => 0x34,
        Num5 => 0x35,
        Num6 => 0x36,
        Num7 => 0x37,
        Num8 => 0x38,
        Num9 => 0x39,
        F1 => 0x70,
        F2 => 0x71,
        F3 => 0x72,
        F4 => 0x73,
        F5 => 0x74,
        F6 => 0x75,
        F7 => 0x76,
        F8 => 0x77,
        F9 => 0x78,
        F10 => 0x79,
        F11 => 0x7A,
        F12 => 0x7B,
        ArrowLeft => 0x25,
        ArrowUp => 0x26,
        ArrowRight => 0x27,
        ArrowDown => 0x28,
        Backspace => 0x08,
        Tab => 0x09,
        Enter => 0x0D,
        Escape => 0x1B,
        Space => 0x20,
        PageUp => 0x21,
        PageDown => 0x22,
        End => 0x23,
        Home => 0x24,
        Insert => 0x2D,
        Delete => 0x2E,
        Semicolon => 0xBA,
        Equals | Plus => 0xBB,
        Comma => 0xBC,
        Minus => 0xBD,
        Period => 0xBE,
        Slash => 0xBF,
        Backtick => 0xC0,
        OpenBracket => 0xDB,
        Backslash => 0xDC,
        CloseBracket => 0xDD,
        Quote => 0xDE,
        _ => return None,
    };
    Some(vk)
}

const VK_SHIFT: u32 = 0x10;
const VK_CONTROL: u32 = 0x11;
const VK_MENU: u32 = 0x12;
const WHEEL_DELTA: f32 = 120.0;
/// Pontos de rolagem "suave" (touchpad) que equivalem a um dente.
const POINTS_PER_NOTCH: f32 = 50.0;

/// Traduz os eventos de um quadro da GUI em eventos do protocolo, lembrando
/// o que esta pressionado para soltar tudo ao sair.
#[derive(Debug, Default)]
pub struct InputTranslator {
    mods: Modifiers,
    keys_down: BTreeSet<u32>,
    buttons_down: BTreeSet<u8>,
    wheel_acc: f32,
    last_pos: Option<(i32, i32)>,
}

fn button_code(b: MouseButton) -> u8 {
    match b {
        MouseButton::Left => 0,
        MouseButton::Right => 1,
        MouseButton::Middle => 2,
    }
}

fn button_from_code(c: u8) -> MouseButton {
    match c {
        0 => MouseButton::Left,
        1 => MouseButton::Right,
        _ => MouseButton::Middle,
    }
}

impl InputTranslator {
    /// Novo tradutor.
    pub fn new() -> Self {
        Self::default()
    }

    fn mods_diff(&mut self, now: Modifiers, out: &mut Vec<InputKind>) {
        for (was, is, vk) in [
            (self.mods.shift, now.shift, VK_SHIFT),
            (self.mods.ctrl, now.ctrl, VK_CONTROL),
            (self.mods.alt, now.alt, VK_MENU),
        ] {
            if was != is {
                self.key(vk, is, out);
            }
        }
        self.mods = now;
    }

    fn key(&mut self, code: u32, pressed: bool, out: &mut Vec<InputKind>) {
        if pressed {
            self.keys_down.insert(code);
        } else if !self.keys_down.remove(&code) {
            // soltura sem pressao vista: o egui-winit transforma Ctrl+C/X/V em
            // eventos de area de transferencia e engole a pressao; reenvia.
            out.push(InputKind::Key {
                code,
                pressed: true,
            });
        }
        out.push(InputKind::Key { code, pressed });
    }

    fn move_to(&mut self, p: (i32, i32), out: &mut Vec<InputKind>) {
        if self.last_pos != Some(p) {
            self.last_pos = Some(p);
            out.push(InputKind::MouseMove {
                x: p.0,
                y: p.1,
                monitor_id: 0,
            });
        }
    }

    /// Traduz os eventos de um quadro. `mods_now` = modificadores no fim do
    /// quadro; `active` = ponteiro/foco na area da sessao (fora dela so
    /// soltamos o que ja estava pressionado).
    pub fn translate(
        &mut self,
        events: &[Event],
        mods_now: Modifiers,
        shown: Rect,
        frame: (u32, u32),
        active: bool,
    ) -> Vec<InputKind> {
        let mut out = Vec::new();
        for ev in events {
            match ev {
                Event::PointerMoved(p) if active => {
                    if let Some(fp) = to_frame((p.x, p.y), shown, frame.0, frame.1) {
                        self.move_to(fp, &mut out);
                    }
                }
                Event::PointerButton {
                    pos,
                    button,
                    pressed,
                    modifiers,
                } => {
                    let b = match button {
                        PointerButton::Primary => MouseButton::Left,
                        PointerButton::Secondary => MouseButton::Right,
                        PointerButton::Middle => MouseButton::Middle,
                        _ => continue,
                    };
                    let code = button_code(b);
                    if *pressed {
                        if !active {
                            continue;
                        }
                        let Some(fp) = to_frame((pos.x, pos.y), shown, frame.0, frame.1) else {
                            continue;
                        };
                        self.mods_diff(*modifiers, &mut out);
                        self.move_to(fp, &mut out);
                        self.buttons_down.insert(code);
                        out.push(InputKind::MouseButton {
                            button: b,
                            pressed: true,
                        });
                    } else if self.buttons_down.remove(&code) {
                        // soltura sempre vai (mesmo fora), se a pressao foi enviada
                        if let Some(fp) = to_frame((pos.x, pos.y), shown, frame.0, frame.1) {
                            self.move_to(fp, &mut out);
                        }
                        out.push(InputKind::MouseButton {
                            button: b,
                            pressed: false,
                        });
                    }
                }
                Event::MouseWheel {
                    unit,
                    delta,
                    modifiers,
                } if active => {
                    self.mods_diff(*modifiers, &mut out);
                    let notches = match unit {
                        MouseWheelUnit::Line => delta.y,
                        MouseWheelUnit::Page => delta.y * 3.0,
                        MouseWheelUnit::Point => delta.y / POINTS_PER_NOTCH,
                    };
                    self.wheel_acc += notches * WHEEL_DELTA;
                    let whole = self.wheel_acc.trunc();
                    if whole.abs() >= 1.0 {
                        self.wheel_acc -= whole;
                        out.push(InputKind::MouseWheel {
                            delta_x: 0,
                            delta_y: whole as i32,
                        });
                    }
                }
                Event::Key {
                    key,
                    physical_key,
                    pressed,
                    modifiers,
                    ..
                } => {
                    if !active && *pressed {
                        continue;
                    }
                    let Some(vk) = vk_for_key(physical_key.unwrap_or(*key)) else {
                        continue;
                    };
                    if !*pressed && !active && !self.keys_down.contains(&vk) {
                        continue;
                    }
                    if active {
                        self.mods_diff(*modifiers, &mut out);
                    }
                    self.key(vk, *pressed, &mut out);
                }
                _ => {}
            }
        }
        let target = if active {
            mods_now
        } else {
            // sem foco: so solta
            Modifiers {
                shift: self.mods.shift && mods_now.shift,
                ctrl: self.mods.ctrl && mods_now.ctrl,
                alt: self.mods.alt && mods_now.alt,
                ..Modifiers::NONE
            }
        };
        self.mods_diff(target, &mut out);
        out
    }

    /// Solta tudo o que foi enviado como pressionado (perda de foco, fim).
    pub fn release_all(&mut self) -> Vec<InputKind> {
        let mut out = Vec::new();
        for code in std::mem::take(&mut self.buttons_down) {
            out.push(InputKind::MouseButton {
                button: button_from_code(code),
                pressed: false,
            });
        }
        for code in std::mem::take(&mut self.keys_down).into_iter().rev() {
            out.push(InputKind::Key {
                code,
                pressed: false,
            });
        }
        self.mods = Modifiers::NONE;
        out
    }
}

/// Junta movimentos consecutivos (fica o ultimo): a fila de envio nao cresce
/// quando a rede e mais lenta que o mouse. Ordem dos demais eventos mantida.
pub fn coalesce(events: Vec<InputKind>) -> Vec<InputKind> {
    let mut out: Vec<InputKind> = Vec::with_capacity(events.len());
    for e in events {
        if let (InputKind::MouseMove { .. }, Some(InputKind::MouseMove { .. })) = (&e, out.last()) {
            out.pop();
        }
        out.push(e);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui::{Pos2, vec2};

    fn key(k: Key, pressed: bool, m: Modifiers) -> Event {
        Event::Key {
            key: k,
            physical_key: Some(k),
            pressed,
            repeat: false,
            modifiers: m,
        }
    }

    #[test]
    fn encaixe_mantem_proporcao_e_centraliza() {
        // 1920x1080 numa area 1000x1000: largura cheia, faixas em cima/baixo
        let r = fit(Rect::new(0.0, 0.0, 1000.0, 1000.0), 1920, 1080, 4.0);
        assert!((r.w - 1000.0).abs() < 0.01);
        assert!((r.h - 562.5).abs() < 0.01);
        assert!((r.y - 218.75).abs() < 0.01);
        // nao amplia alem do limite
        let r = fit(Rect::new(10.0, 20.0, 800.0, 600.0), 320, 240, 1.0);
        assert_eq!((r.w, r.h, r.x, r.y), (320.0, 240.0, 250.0, 200.0));
        assert_eq!(fit(Rect::new(0.0, 0.0, 10.0, 10.0), 0, 0, 1.0).w, 0.0);
    }

    #[test]
    fn coordenadas_da_janela_para_o_quadro() {
        let shown = Rect::new(100.0, 50.0, 960.0, 540.0); // quadro 1920x1080 a 50%
        assert_eq!(to_frame((100.0, 50.0), shown, 1920, 1080), Some((0, 0)));
        assert_eq!(
            to_frame((580.0, 320.0), shown, 1920, 1080),
            Some((960, 540))
        );
        assert_eq!(
            to_frame((1059.99, 589.99), shown, 1920, 1080),
            Some((1919, 1079))
        );
        assert_eq!(to_frame((99.0, 60.0), shown, 1920, 1080), None);
        assert_eq!(to_frame((1060.0, 60.0), shown, 1920, 1080), None);
        // quadro reduzido (bruto): coordenadas no espaco do quadro recebido
        let shown = Rect::new(0.0, 0.0, 800.0, 450.0);
        assert_eq!(to_frame((400.0, 225.0), shown, 320, 180), Some((160, 90)));
    }

    #[test]
    fn clique_vira_movimento_e_botao_e_solta_fora() {
        let shown = Rect::new(0.0, 0.0, 100.0, 100.0);
        let mut t = InputTranslator::new();
        let down = Event::PointerButton {
            pos: Pos2::new(50.0, 25.0),
            button: PointerButton::Primary,
            pressed: true,
            modifiers: Modifiers::NONE,
        };
        let out = t.translate(&[down], Modifiers::NONE, shown, (200, 200), true);
        assert_eq!(
            out,
            vec![
                InputKind::MouseMove {
                    x: 100,
                    y: 50,
                    monitor_id: 0
                },
                InputKind::MouseButton {
                    button: MouseButton::Left,
                    pressed: true
                }
            ]
        );
        // soltou fora da area: a soltura ainda vai
        let up = Event::PointerButton {
            pos: Pos2::new(500.0, 500.0),
            button: PointerButton::Primary,
            pressed: false,
            modifiers: Modifiers::NONE,
        };
        let out = t.translate(&[up], Modifiers::NONE, shown, (200, 200), false);
        assert_eq!(
            out,
            vec![InputKind::MouseButton {
                button: MouseButton::Left,
                pressed: false
            }]
        );
        // clique fora da imagem nao vai
        let outside = Event::PointerButton {
            pos: Pos2::new(150.0, 10.0),
            button: PointerButton::Primary,
            pressed: true,
            modifiers: Modifiers::NONE,
        };
        assert!(
            t.translate(&[outside], Modifiers::NONE, shown, (200, 200), true)
                .is_empty()
        );
    }

    #[test]
    fn teclas_modificadores_e_atalho_engolido() {
        let shown = Rect::new(0.0, 0.0, 10.0, 10.0);
        let mut t = InputTranslator::new();
        // Shift+A
        let out = t.translate(
            &[
                key(Key::A, true, Modifiers::SHIFT),
                key(Key::A, false, Modifiers::SHIFT),
            ],
            Modifiers::NONE,
            shown,
            (10, 10),
            true,
        );
        assert_eq!(
            out,
            vec![
                InputKind::Key {
                    code: 0x10,
                    pressed: true
                },
                InputKind::Key {
                    code: 0x41,
                    pressed: true
                },
                InputKind::Key {
                    code: 0x41,
                    pressed: false
                },
                InputKind::Key {
                    code: 0x10,
                    pressed: false
                },
            ]
        );
        // Ctrl+V: egui-winit nao entrega a pressao do V, so a soltura
        let out = t.translate(
            &[key(Key::V, false, Modifiers::CTRL)],
            Modifiers::CTRL,
            shown,
            (10, 10),
            true,
        );
        assert_eq!(
            out,
            vec![
                InputKind::Key {
                    code: 0x11,
                    pressed: true
                },
                InputKind::Key {
                    code: 0x56,
                    pressed: true
                },
                InputKind::Key {
                    code: 0x56,
                    pressed: false
                },
            ]
        );
        // perda de foco: solta o Ctrl que ficou
        assert_eq!(
            t.release_all(),
            vec![InputKind::Key {
                code: 0x11,
                pressed: false
            }]
        );
        // tecla sem mapeamento e ignorada; sem foco nada e pressionado
        assert!(
            t.translate(
                &[key(Key::A, true, Modifiers::NONE)],
                Modifiers::NONE,
                shown,
                (10, 10),
                false
            )
            .is_empty()
        );
        assert_eq!(vk_for_key(Key::F12), Some(0x7B));
        assert_eq!(vk_for_key(Key::Copy), None);
    }

    #[test]
    fn roda_em_dentes_de_120_com_acumulo() {
        let shown = Rect::new(0.0, 0.0, 10.0, 10.0);
        let mut t = InputTranslator::new();
        let line = Event::MouseWheel {
            unit: MouseWheelUnit::Line,
            delta: vec2(0.0, -1.0),
            modifiers: Modifiers::NONE,
        };
        assert_eq!(
            t.translate(&[line], Modifiers::NONE, shown, (10, 10), true),
            vec![InputKind::MouseWheel {
                delta_x: 0,
                delta_y: -120
            }]
        );
        let tiny = Event::MouseWheel {
            unit: MouseWheelUnit::Point,
            delta: vec2(0.0, 0.2),
            modifiers: Modifiers::NONE,
        };
        assert!(
            t.translate(
                std::slice::from_ref(&tiny),
                Modifiers::NONE,
                shown,
                (10, 10),
                true
            )
            .is_empty()
        );
        let mut total = 0;
        for _ in 0..300 {
            for e in t.translate(
                std::slice::from_ref(&tiny),
                Modifiers::NONE,
                shown,
                (10, 10),
                true,
            ) {
                if let InputKind::MouseWheel { delta_y, .. } = e {
                    total += delta_y;
                }
            }
        }
        // 301 * 0.2 pontos = 60.2 pontos ~ 1.2 dente ~ 144
        assert!((140..=145).contains(&total), "{total}");
    }

    #[test]
    fn movimentos_consecutivos_sao_agrupados() {
        let mv = |x| InputKind::MouseMove {
            x,
            y: 0,
            monitor_id: 0,
        };
        let click = InputKind::MouseButton {
            button: MouseButton::Left,
            pressed: true,
        };
        assert_eq!(
            coalesce(vec![mv(1), mv(2), mv(3), click.clone(), mv(4), mv(5)]),
            vec![mv(3), click, mv(5)]
        );
    }
}
