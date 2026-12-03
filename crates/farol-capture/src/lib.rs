//! Captura de tela do Farol.
//!
//! | Plataforma | Ordem em `Backend::Auto` |
//! |---|---|
//! | Windows | DXGI Desktop Duplication -> GDI (BitBlt) -> sintetica |
//! | Linux | wlr-screencopy (Wayland) -> X11 `GetImage` -> sintetica |
//!
//! Todo backend entrega BGRA compacto (`width * height * 4`, alfa 255).
//! A fonte sintetica e um fallback explicito: o nome do backend sempre informa
//! o que de fato esta sendo capturado, para nunca confundir imagem de teste
//! com tela real.

#![deny(unsafe_op_in_unsafe_fn)]

use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use anyhow::{Result, bail};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod win;

/// Quadro capturado em BGRA compacto.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    /// Largura em pixels.
    pub width: u32,
    /// Altura em pixels.
    pub height: u32,
    /// `width * height * 4` bytes BGRA.
    pub bgra: Vec<u8>,
}

impl Frame {
    /// Confere o tamanho do buffer.
    pub fn is_valid(&self) -> bool {
        self.width > 0
            && self.height > 0
            && self.bgra.len() == self.width as usize * self.height as usize * 4
    }
}

/// Fonte de quadros.
pub trait Capturer: Send {
    /// Backend em uso (`dxgi`, `gdi`, `wlr-screencopy`, `x11`, `sintetica`).
    fn backend(&self) -> Backend;
    /// Descricao legivel (saida, resolucao).
    fn describe(&self) -> String;
    /// Proximo quadro. `Ok(None)` = tela sem mudanca dentro de `timeout`.
    fn capture(&mut self, timeout: Duration) -> Result<Option<Frame>>;
}

/// Backend de captura.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Backend {
    /// Melhor disponivel, com fallback.
    Auto,
    /// Windows: DXGI Desktop Duplication.
    Dxgi,
    /// Windows: GDI BitBlt.
    Gdi,
    /// Linux/Wayland: protocolo `wlr-screencopy-unstable-v1`.
    WlrScreencopy,
    /// Linux/X11: `GetImage` da janela raiz.
    X11,
    /// Imagem sintetica animada (sem tela real).
    Synthetic,
}

impl Backend {
    /// Nome curto.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Dxgi => "dxgi",
            Self::Gdi => "gdi",
            Self::WlrScreencopy => "wlr-screencopy",
            Self::X11 => "x11",
            Self::Synthetic => "sintetica",
        }
    }

    /// Ordem de tentativa do `Auto` nesta plataforma.
    pub fn platform_order() -> &'static [Backend] {
        if cfg!(windows) {
            &[Backend::Dxgi, Backend::Gdi, Backend::Synthetic]
        } else if cfg!(target_os = "linux") {
            &[Backend::WlrScreencopy, Backend::X11, Backend::Synthetic]
        } else {
            &[Backend::Synthetic]
        }
    }
}

impl fmt::Display for Backend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Backend {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        Ok(match s.to_ascii_lowercase().as_str() {
            "auto" => Self::Auto,
            "dxgi" => Self::Dxgi,
            "gdi" => Self::Gdi,
            "wlr" | "wlr-screencopy" | "wayland" => Self::WlrScreencopy,
            "x11" => Self::X11,
            "sintetica" | "synthetic" => Self::Synthetic,
            other => bail!(
                "backend de captura desconhecido: {other} (use auto, dxgi, gdi, wlr, x11, sintetica)"
            ),
        })
    }
}

/// Monitor do host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MonitorDesc {
    /// Indice usado em [`CaptureOptions::monitor`].
    pub index: u32,
    /// Nome do sistema (ex.: `\.\DISPLAY1`).
    pub name: String,
    /// Posicao X na area de trabalho (pixels fisicos).
    pub x: i32,
    /// Posicao Y na area de trabalho (pixels fisicos).
    pub y: i32,
    /// Largura.
    pub width: u32,
    /// Altura.
    pub height: u32,
    /// Monitor principal (origem 0,0).
    pub primary: bool,
}

/// Tamanho da fonte sintetica do monitor `index` (o segundo monitor sintetico
/// tem outro tamanho para os testes verem a troca).
pub fn synthetic_size_for(base: (u32, u32), index: u32) -> (u32, u32) {
    if index == 0 { base } else { (1024, 768) }
}

/// Monitores sinteticos (dois, lado a lado) para testes sem tela.
pub fn synthetic_monitors(base: (u32, u32)) -> Vec<MonitorDesc> {
    (0..2)
        .map(|i| {
            let (w, h) = synthetic_size_for(base, i);
            MonitorDesc {
                index: i,
                name: format!("sintetico {i}"),
                x: if i == 0 { 0 } else { base.0 as i32 },
                y: 0,
                width: w,
                height: h,
                primary: i == 0,
            }
        })
        .collect()
}

/// Lista os monitores que o backend pode capturar.
///
/// Windows: saidas DXGI (mesma ordem de `--monitor`). Sintetico: dois
/// monitores de teste. Linux: enumeracao ainda nao implementada (erro).
pub fn list_monitors(backend: Backend, synthetic_size: (u32, u32)) -> Result<Vec<MonitorDesc>> {
    if backend == Backend::Synthetic {
        return Ok(synthetic_monitors(synthetic_size));
    }
    #[cfg(windows)]
    {
        win::list_outputs()
    }
    #[cfg(not(windows))]
    {
        bail!("enumeracao de monitores ainda nao implementada nesta plataforma")
    }
}

/// Opcoes de abertura.
#[derive(Clone, Debug)]
pub struct CaptureOptions {
    /// Backend pedido.
    pub backend: Backend,
    /// Indice do monitor (DXGI: saidas na ordem do adaptador; Wayland: `wl_output`).
    pub monitor: u32,
    /// Resolucao da fonte sintetica.
    pub synthetic_size: (u32, u32),
}

impl Default for CaptureOptions {
    fn default() -> Self {
        Self {
            backend: Backend::Auto,
            monitor: 0,
            synthetic_size: (1280, 720),
        }
    }
}

/// Capturador aberto e o historico das tentativas.
pub struct Opened {
    /// Capturador pronto.
    pub capturer: Box<dyn Capturer>,
    /// Backends tentados antes e o motivo da falha.
    pub notes: Vec<String>,
}

/// Abre o capturador. `Auto` tenta na ordem da plataforma e registra cada falha
/// em `notes`; um backend explicito falha sem fallback.
pub fn open(options: &CaptureOptions) -> Result<Opened> {
    if options.backend != Backend::Auto {
        return Ok(Opened {
            capturer: open_one(options.backend, options)?,
            notes: Vec::new(),
        });
    }
    let mut notes = Vec::new();
    #[cfg(windows)]
    if let Some(capturer) = open_dxgi_checked(options, &mut notes) {
        return Ok(Opened { capturer, notes });
    }
    for &backend in Backend::platform_order() {
        #[cfg(windows)]
        if backend == Backend::Dxgi {
            continue; // ja tentado acima
        }
        match open_one(backend, options) {
            Ok(capturer) => return Ok(Opened { capturer, notes }),
            Err(e) => notes.push(format!("{backend}: {e:#}")),
        }
    }
    bail!("nenhum backend de captura disponivel: {}", notes.join("; "))
}

/// DXGI no `Auto`, com uma verificacao: se a tela primaria chega toda preta
/// pelo DXGI mas nao pelo GDI (visto com algumas combinacoes de overlay/HDR),
/// usa GDI e registra o motivo.
#[cfg(windows)]
fn open_dxgi_checked(
    options: &CaptureOptions,
    notes: &mut Vec<String>,
) -> Option<Box<dyn Capturer>> {
    let mut dxgi = match win::DxgiCapturer::new(options.monitor) {
        Ok(d) => d,
        Err(e) => {
            notes.push(format!("{}: {e:#}", Backend::Dxgi));
            return None;
        }
    };
    if dxgi.is_primary()
        && let Ok(Some(true)) = dxgi.first_frame_is_black(Duration::from_millis(700))
        && let Ok(mut gdi) = win::GdiCapturer::new()
        && let Ok(Some(g)) = gdi.capture(Duration::ZERO)
        && g.bgra
            .as_chunks::<4>()
            .0
            .iter()
            .any(|p| p[..3] != [0, 0, 0])
    {
        notes.push(format!(
            "{}: tela primaria chegou toda preta (GDI nao); usando GDI",
            Backend::Dxgi
        ));
        return Some(Box::new(gdi));
    }
    Some(Box::new(dxgi))
}

fn open_one(backend: Backend, options: &CaptureOptions) -> Result<Box<dyn Capturer>> {
    match backend {
        Backend::Synthetic => {
            let (w, h) = synthetic_size_for(options.synthetic_size, options.monitor);
            Ok(Box::new(SyntheticCapturer::new(w, h)))
        }
        #[cfg(windows)]
        Backend::Dxgi => Ok(Box::new(win::DxgiCapturer::new(options.monitor)?)),
        #[cfg(windows)]
        Backend::Gdi => Ok(Box::new(win::GdiCapturer::new()?)),
        #[cfg(target_os = "linux")]
        Backend::WlrScreencopy => Ok(Box::new(linux::WlrCapturer::new(options.monitor)?)),
        #[cfg(target_os = "linux")]
        Backend::X11 => Ok(Box::new(linux::X11Capturer::new()?)),
        Backend::Auto => bail!("auto nao e um backend concreto"),
        #[allow(unreachable_patterns)]
        other => bail!("backend {other} nao existe nesta plataforma"),
    }
}

/// Fonte sintetica animada: fundo em degrade, faixas e um bloco que se move.
pub struct SyntheticCapturer {
    width: u32,
    height: u32,
    tick: u32,
}

impl SyntheticCapturer {
    /// Cria a fonte (dimensoes minimas 16x16).
    pub fn new(width: u32, height: u32) -> Self {
        Self {
            width: width.max(16),
            height: height.max(16),
            tick: 0,
        }
    }
}

impl Capturer for SyntheticCapturer {
    fn backend(&self) -> Backend {
        Backend::Synthetic
    }

    fn describe(&self) -> String {
        format!(
            "fonte sintetica {}x{} (sem tela real)",
            self.width, self.height
        )
    }

    fn capture(&mut self, _timeout: Duration) -> Result<Option<Frame>> {
        let (w, h) = (self.width as usize, self.height as usize);
        let t = self.tick as usize;
        self.tick = self.tick.wrapping_add(1);
        let mut bgra = vec![0u8; w * h * 4];
        let (bx, by) = ((t * 8) % w.saturating_sub(w / 8).max(1), h / 3);
        for y in 0..h {
            for x in 0..w {
                let i = (y * w + x) * 4;
                let px: [u8; 4] = if (bx..bx + w / 8).contains(&x) && (by..by + h / 4).contains(&y)
                {
                    [40, 60, 220, 255]
                } else if (y / 16) % 6 == 0 {
                    [230, 230, 230, 255]
                } else {
                    [(100 + y * 120 / h) as u8, (50 + x * 80 / w) as u8, 30, 255]
                };
                bgra[i..i + 4].copy_from_slice(&px);
            }
        }
        Ok(Some(Frame {
            width: self.width,
            height: self.height,
            bgra,
        }))
    }
}

/// Copia linhas com `stride` para BGRA compacto, forcando alfa 255.
pub fn pack_rows(src: &[u8], stride: usize, width: usize, height: usize) -> Result<Vec<u8>> {
    let row = width * 4;
    if stride < row || src.len() < stride * (height.saturating_sub(1)) + row {
        bail!(
            "buffer curto: {} bytes para {width}x{height} (stride {stride})",
            src.len()
        );
    }
    let mut out = Vec::with_capacity(row * height);
    for y in 0..height {
        out.extend_from_slice(&src[y * stride..y * stride + row]);
    }
    for px in out.as_chunks_mut::<4>().0 {
        px[3] = 255;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_de_texto() {
        assert_eq!("DXGI".parse::<Backend>().unwrap(), Backend::Dxgi);
        assert_eq!(
            "wayland".parse::<Backend>().unwrap(),
            Backend::WlrScreencopy
        );
        assert_eq!("sintetica".parse::<Backend>().unwrap(), Backend::Synthetic);
        assert!("vnc".parse::<Backend>().is_err());
        assert_eq!(Backend::WlrScreencopy.to_string(), "wlr-screencopy");
    }

    #[test]
    fn monitores_sinteticos_e_tamanho_por_monitor() {
        let list = list_monitors(Backend::Synthetic, (1280, 720)).unwrap();
        assert_eq!(list.len(), 2);
        assert!(list[0].primary && !list[1].primary);
        assert_eq!(
            (list[1].x, list[1].width, list[1].height),
            (1280, 1024, 768)
        );
        let mut cap = open(&CaptureOptions {
            backend: Backend::Synthetic,
            monitor: 1,
            ..CaptureOptions::default()
        })
        .unwrap()
        .capturer;
        let f = cap.capture(Duration::ZERO).unwrap().unwrap();
        assert_eq!((f.width, f.height), (1024, 768));
        // Windows real: a lista (se houver monitor) segue a ordem do DXGI
        #[cfg(windows)]
        if let Ok(real) = list_monitors(Backend::Auto, (1280, 720)) {
            for (i, m) in real.iter().enumerate() {
                assert_eq!(m.index, i as u32);
            }
        }
    }

    #[test]
    fn ordem_da_plataforma_termina_na_sintetica() {
        let order = Backend::platform_order();
        assert_eq!(*order.last().unwrap(), Backend::Synthetic);
        #[cfg(windows)]
        assert_eq!(order[0], Backend::Dxgi);
        #[cfg(target_os = "linux")]
        assert_eq!(order[0], Backend::WlrScreencopy);
    }

    #[test]
    fn sintetica_anima_e_e_valida() {
        let mut c = SyntheticCapturer::new(320, 200);
        let a = c.capture(Duration::ZERO).unwrap().unwrap();
        let b = c.capture(Duration::ZERO).unwrap().unwrap();
        assert!(a.is_valid() && b.is_valid());
        assert_ne!(a.bgra, b.bgra, "quadros consecutivos mudam");
        assert!(a.bgra.as_chunks::<4>().0.iter().all(|p| p[3] == 255));
        assert!(c.describe().contains("sem tela real"));
    }

    #[test]
    fn backend_explicito_sem_fallback() {
        let other = if cfg!(windows) {
            Backend::X11
        } else {
            Backend::Dxgi
        };
        let r = open(&CaptureOptions {
            backend: other,
            ..CaptureOptions::default()
        });
        assert!(r.is_err(), "backend de outra plataforma deve falhar");
        let s = open(&CaptureOptions {
            backend: Backend::Synthetic,
            synthetic_size: (64, 48),
            ..CaptureOptions::default()
        })
        .unwrap();
        assert_eq!(s.capturer.backend(), Backend::Synthetic);
        assert!(s.notes.is_empty());
    }

    #[test]
    fn auto_sempre_abre_algo_e_registra_falhas() {
        let opened = open(&CaptureOptions::default()).unwrap();
        let b = opened.capturer.backend();
        assert!(Backend::platform_order().contains(&b));
        // cada backend anterior ao escolhido deixou uma nota
        let pos = Backend::platform_order()
            .iter()
            .position(|&x| x == b)
            .unwrap();
        assert_eq!(opened.notes.len(), pos, "notas: {:?}", opened.notes);
    }

    #[test]
    fn pack_rows_remove_padding_e_forca_alfa() {
        // 2x2, stride 12 (4 bytes de padding por linha)
        let src = [
            1, 2, 3, 0, 4, 5, 6, 0, 9, 9, 9, 9, //
            7, 8, 9, 0, 10, 11, 12, 0, 9, 9, 9, 9,
        ];
        let out = pack_rows(&src, 12, 2, 2).unwrap();
        assert_eq!(
            out,
            vec![1, 2, 3, 255, 4, 5, 6, 255, 7, 8, 9, 255, 10, 11, 12, 255]
        );
        assert!(pack_rows(&src[..10], 12, 2, 2).is_err());
    }
}
