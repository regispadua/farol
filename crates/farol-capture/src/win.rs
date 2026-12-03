//! Windows: DXGI Desktop Duplication (preferido) e GDI BitBlt (fallback).

use std::mem::size_of;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use windows::Win32::Foundation::HMODULE;
use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_UNKNOWN;
use windows::Win32::Graphics::Direct3D11::{
    D3D11_CPU_ACCESS_READ, D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_MAP_READ,
    D3D11_MAPPED_SUBRESOURCE, D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC, D3D11_USAGE_STAGING,
    D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Texture2D,
};
use windows::Win32::Graphics::Dxgi::Common::{
    DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_FORMAT_R16G16B16A16_FLOAT, DXGI_MODE_ROTATION_IDENTITY,
    DXGI_MODE_ROTATION_UNSPECIFIED, DXGI_SAMPLE_DESC,
};
use windows::Win32::Graphics::Dxgi::{
    CreateDXGIFactory1, DXGI_ERROR_ACCESS_LOST, DXGI_ERROR_NOT_FOUND, DXGI_ERROR_WAIT_TIMEOUT,
    DXGI_OUTDUPL_FRAME_INFO, IDXGIAdapter1, IDXGIFactory1, IDXGIOutput1, IDXGIOutput5,
    IDXGIOutputDuplication, IDXGIResource,
};
use windows::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, BitBlt, CAPTUREBLT, CreateCompatibleBitmap,
    CreateCompatibleDC, DIB_RGB_COLORS, DeleteDC, DeleteObject, GetDC, GetDIBits, HGDIOBJ,
    ReleaseDC, SRCCOPY, SelectObject,
};
use windows::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_CXSCREEN, SM_CYSCREEN};
use windows::core::Interface;

use crate::{Backend, Capturer, Frame, pack_rows};

/// DXGI Desktop Duplication de uma saida (monitor).
pub struct DxgiCapturer {
    monitor: u32,
    name: String,
    device: ID3D11Device,
    context: ID3D11DeviceContext,
    output: IDXGIOutput1,
    duplication: IDXGIOutputDuplication,
    staging: Option<(ID3D11Texture2D, u32, u32)>,
    have_frame: bool,
    pending: Option<Frame>,
    primary: bool,
}

// SAFETY: o ID3D11Device e livre de threads; o contexto imediato e a duplicacao
// so sao usados por `&mut self`, ou seja, por uma thread de cada vez.
unsafe impl Send for DxgiCapturer {}

impl DxgiCapturer {
    /// Abre a duplicacao do monitor `monitor` (ordem: adaptador, saida).
    pub fn new(monitor: u32) -> Result<Self> {
        // SAFETY: chamadas COM com argumentos validos; erros viram `Result`.
        unsafe {
            let factory: IDXGIFactory1 =
                CreateDXGIFactory1().context("CreateDXGIFactory1 falhou")?;
            let (adapter, output, name, primary) = find_output(&factory, monitor)?;
            let mut device = None;
            let mut context = None;
            D3D11CreateDevice(
                &adapter,
                D3D_DRIVER_TYPE_UNKNOWN,
                HMODULE::default(),
                D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                None,
                D3D11_SDK_VERSION,
                Some(&mut device),
                None,
                Some(&mut context),
            )
            .context("D3D11CreateDevice falhou")?;
            let device = device.ok_or_else(|| anyhow!("D3D11 sem dispositivo"))?;
            let context = context.ok_or_else(|| anyhow!("D3D11 sem contexto"))?;
            let output: IDXGIOutput1 = output.cast().context("IDXGIOutput1 indisponivel")?;
            let duplication = duplicate(&output, &device)?;
            Ok(Self {
                monitor,
                name,
                device,
                context,
                output,
                duplication,
                staging: None,
                have_frame: false,
                pending: None,
                primary,
            })
        }
    }

    fn reopen(&mut self) -> Result<()> {
        // SAFETY: mesma saida e dispositivo ja validados em `new`.
        self.duplication = unsafe { duplicate(&self.output, &self.device) }?;
        self.have_frame = false;
        Ok(())
    }

    fn copy_frame(&mut self, resource: &IDXGIResource) -> Result<Frame> {
        // SAFETY: textura vinda do AcquireNextFrame; staging com o mesmo tamanho
        // e formato; Map/Unmap pareados e leitura limitada a RowPitch*altura.
        unsafe {
            let texture: ID3D11Texture2D = resource.cast()?;
            let mut desc = D3D11_TEXTURE2D_DESC::default();
            texture.GetDesc(&mut desc);
            let fp16 = desc.Format == DXGI_FORMAT_R16G16B16A16_FLOAT;
            if desc.Format != DXGI_FORMAT_B8G8R8A8_UNORM && !fp16 {
                bail!(
                    "formato DXGI {:?} nao suportado; use --capture gdi",
                    desc.Format
                );
            }
            let (w, h) = (desc.Width, desc.Height);
            let stale = !matches!(&self.staging, Some((_, sw, sh)) if *sw == w && *sh == h);
            if stale {
                let staging_desc = D3D11_TEXTURE2D_DESC {
                    Width: w,
                    Height: h,
                    MipLevels: 1,
                    ArraySize: 1,
                    Format: desc.Format,
                    SampleDesc: DXGI_SAMPLE_DESC {
                        Count: 1,
                        Quality: 0,
                    },
                    Usage: D3D11_USAGE_STAGING,
                    BindFlags: 0,
                    CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
                    MiscFlags: 0,
                };
                let mut tex = None;
                self.device
                    .CreateTexture2D(&staging_desc, None, Some(&mut tex))
                    .context("CreateTexture2D (staging) falhou")?;
                let tex = tex.ok_or_else(|| anyhow!("staging nulo"))?;
                self.staging = Some((tex, w, h));
            }
            let staging = &self.staging.as_ref().expect("staging criado").0;
            self.context.CopyResource(staging, &texture);
            let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
            self.context
                .Map(staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))
                .context("Map da staging falhou")?;
            let pitch = mapped.RowPitch as usize;
            let bpp = if fp16 { 8 } else { 4 };
            let len = pitch * (h as usize - 1) + w as usize * bpp;
            let src = std::slice::from_raw_parts(mapped.pData as *const u8, len);
            let packed = if fp16 {
                scrgb_fp16_to_bgra(src, pitch, w as usize, h as usize)
            } else {
                pack_rows(src, pitch, w as usize, h as usize)
            };
            self.context.Unmap(staging, 0);
            Ok(Frame {
                width: w,
                height: h,
                bgra: packed?,
            })
        }
    }
}

/// Abre a duplicacao pedindo BGRA 8 bits (`DuplicateOutput1`, Windows 10 1703+):
/// com HDR ativo o proprio sistema converte. Sem `IDXGIOutput5`, cai para
/// `DuplicateOutput` (que pode entregar FP16 scRGB, convertido em `copy_frame`).
unsafe fn duplicate(
    output: &IDXGIOutput1,
    device: &ID3D11Device,
) -> Result<IDXGIOutputDuplication> {
    const HINT: &str =
        "sessao sem desktop interativo, area de trabalho segura, RDP ou limite de duplicacoes";
    if let Ok(o5) = output.cast::<IDXGIOutput5>() {
        // SAFETY: dispositivo e saida validos.
        match unsafe { o5.DuplicateOutput1(device, 0, &[DXGI_FORMAT_B8G8R8A8_UNORM]) } {
            Ok(d) => return Ok(d),
            Err(e) => {
                // SAFETY: idem; tenta a API antiga antes de desistir.
                return unsafe { output.DuplicateOutput(device) }.map_err(|e2| {
                    anyhow!("DuplicateOutput1 falhou ({e}); DuplicateOutput falhou ({e2}): {HINT}")
                });
            }
        }
    }
    // SAFETY: dispositivo e saida validos.
    unsafe { output.DuplicateOutput(device) }
        .with_context(|| format!("DuplicateOutput falhou: {HINT}"))
}

/// FP16 scRGB linear (1.0 = branco SDR) -> BGRA sRGB 8 bits, com corte simples.
fn scrgb_fp16_to_bgra(src: &[u8], stride: usize, w: usize, h: usize) -> Result<Vec<u8>> {
    if stride < w * 8 || src.len() < stride * (h.saturating_sub(1)) + w * 8 {
        bail!("buffer FP16 curto");
    }
    let mut out = vec![0u8; w * h * 4];
    for y in 0..h {
        for x in 0..w {
            let p = y * stride + x * 8;
            let ch =
                |i: usize| f16_to_f32(u16::from_le_bytes([src[p + i * 2], src[p + i * 2 + 1]]));
            let (r, g, b) = (ch(0), ch(1), ch(2));
            let o = (y * w + x) * 4;
            out[o] = linear_to_srgb8(b);
            out[o + 1] = linear_to_srgb8(g);
            out[o + 2] = linear_to_srgb8(r);
            out[o + 3] = 255;
        }
    }
    Ok(out)
}

fn f16_to_f32(h: u16) -> f32 {
    let sign = if h & 0x8000 != 0 { -1.0 } else { 1.0 };
    let exp = i32::from((h >> 10) & 0x1f);
    let frac = f32::from(h & 0x3ff);
    sign * match exp {
        0 => frac * 2f32.powi(-24),
        31 => f32::INFINITY,
        e => (1.0 + frac / 1024.0) * 2f32.powi(e - 15),
    }
}

fn linear_to_srgb8(v: f32) -> u8 {
    let v = if v.is_nan() { 0.0 } else { v.clamp(0.0, 1.0) };
    let s = if v <= 0.003_130_8 {
        v * 12.92
    } else {
        1.055 * v.powf(1.0 / 2.4) - 0.055
    };
    (s * 255.0 + 0.5) as u8
}

impl DxgiCapturer {
    /// Saida e a tela primaria (origem 0,0 da area de trabalho)?
    pub fn is_primary(&self) -> bool {
        self.primary
    }

    /// Espera o primeiro quadro real (ate `wait`) e diz se ele e todo preto.
    /// O quadro fica guardado e sai no proximo `capture`.
    pub fn first_frame_is_black(&mut self, wait: Duration) -> Result<Option<bool>> {
        let start = std::time::Instant::now();
        while start.elapsed() < wait {
            if let Some(f) = self.capture(Duration::from_millis(100))? {
                let black = f
                    .bgra
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .all(|p| p[..3] == [0, 0, 0]);
                self.pending = Some(f);
                return Ok(Some(black));
            }
        }
        Ok(None)
    }
}

/// Monitores ligados a area de trabalho, na ordem usada por `DxgiCapturer::new`.
pub fn list_outputs() -> Result<Vec<crate::MonitorDesc>> {
    // SAFETY: enumeracao COM; DXGI_ERROR_NOT_FOUND encerra cada laco.
    unsafe {
        let factory: IDXGIFactory1 = CreateDXGIFactory1().context("CreateDXGIFactory1 falhou")?;
        let mut out = Vec::new();
        let mut a = 0u32;
        loop {
            let adapter = match factory.EnumAdapters1(a) {
                Ok(x) => x,
                Err(e) if e.code() == DXGI_ERROR_NOT_FOUND => break,
                Err(e) => return Err(e).context("EnumAdapters1"),
            };
            let mut o = 0u32;
            loop {
                let output = match adapter.EnumOutputs(o) {
                    Ok(x) => x,
                    Err(e) if e.code() == DXGI_ERROR_NOT_FOUND => break,
                    Err(e) => return Err(e).context("EnumOutputs"),
                };
                let desc = output.GetDesc()?;
                if desc.AttachedToDesktop.as_bool() {
                    let n = desc.DeviceName.iter().position(|&c| c == 0).unwrap_or(32);
                    let r = desc.DesktopCoordinates;
                    out.push(crate::MonitorDesc {
                        index: out.len() as u32,
                        name: String::from_utf16_lossy(&desc.DeviceName[..n]),
                        x: r.left,
                        y: r.top,
                        width: (r.right - r.left).max(0) as u32,
                        height: (r.bottom - r.top).max(0) as u32,
                        primary: r.left == 0 && r.top == 0,
                    });
                }
                o += 1;
            }
            a += 1;
        }
        Ok(out)
    }
}

unsafe fn find_output(
    factory: &IDXGIFactory1,
    monitor: u32,
) -> Result<(
    IDXGIAdapter1,
    windows::Win32::Graphics::Dxgi::IDXGIOutput,
    String,
    bool,
)> {
    let mut index = 0u32;
    let mut a = 0u32;
    loop {
        // SAFETY: enumeracao COM; DXGI_ERROR_NOT_FOUND encerra.
        let adapter = match unsafe { factory.EnumAdapters1(a) } {
            Ok(x) => x,
            Err(e) if e.code() == DXGI_ERROR_NOT_FOUND => break,
            Err(e) => return Err(e).context("EnumAdapters1"),
        };
        let mut o = 0u32;
        loop {
            // SAFETY: idem.
            let output = match unsafe { adapter.EnumOutputs(o) } {
                Ok(x) => x,
                Err(e) if e.code() == DXGI_ERROR_NOT_FOUND => break,
                Err(e) => return Err(e).context("EnumOutputs"),
            };
            // SAFETY: saida valida.
            let desc = unsafe { output.GetDesc() }?;
            if desc.AttachedToDesktop.as_bool() {
                if index == monitor {
                    let n = desc.DeviceName.iter().position(|&c| c == 0).unwrap_or(32);
                    let r = desc.DesktopCoordinates;
                    // SAFETY: adaptador valido.
                    let gpu = unsafe { adapter.GetDesc1() }
                        .map(|d| {
                            let k = d.Description.iter().position(|&c| c == 0).unwrap_or(128);
                            String::from_utf16_lossy(&d.Description[..k])
                        })
                        .unwrap_or_default();
                    let mut name = format!(
                        "{} {}x{}, {gpu}",
                        String::from_utf16_lossy(&desc.DeviceName[..n]),
                        r.right - r.left,
                        r.bottom - r.top
                    );
                    if desc.Rotation != DXGI_MODE_ROTATION_IDENTITY
                        && desc.Rotation != DXGI_MODE_ROTATION_UNSPECIFIED
                    {
                        name.push_str(" (girado: imagem sem correcao de rotacao)");
                    }
                    let primary = r.left == 0 && r.top == 0;
                    return Ok((adapter, output, name, primary));
                }
                index += 1;
            }
            o += 1;
        }
        a += 1;
    }
    bail!("monitor {monitor} nao encontrado ({index} saida(s) ativa(s))")
}

impl Capturer for DxgiCapturer {
    fn backend(&self) -> Backend {
        Backend::Dxgi
    }

    fn describe(&self) -> String {
        format!(
            "DXGI Desktop Duplication, monitor {} ({})",
            self.monitor, self.name
        )
    }

    fn capture(&mut self, timeout: Duration) -> Result<Option<Frame>> {
        if let Some(f) = self.pending.take() {
            return Ok(Some(f));
        }
        let ms = timeout.as_millis().min(u128::from(u32::MAX)) as u32;
        let mut info = DXGI_OUTDUPL_FRAME_INFO::default();
        let mut resource: Option<IDXGIResource> = None;
        // SAFETY: ponteiros para variaveis locais validas.
        match unsafe {
            self.duplication
                .AcquireNextFrame(ms, &mut info, &mut resource)
        } {
            Ok(()) => {}
            Err(e) if e.code() == DXGI_ERROR_WAIT_TIMEOUT => return Ok(None),
            Err(e) if e.code() == DXGI_ERROR_ACCESS_LOST => {
                // troca de modo, UAC/tela segura ou troca de sessao: reabre
                self.reopen()?;
                return Ok(None);
            }
            Err(e) => return Err(e).context("AcquireNextFrame"),
        }
        let result = if info.LastPresentTime == 0 {
            // so o ponteiro mudou (antes do primeiro "present" a textura vem preta)
            Ok(None)
        } else {
            match resource.as_ref() {
                Some(r) => self.copy_frame(r).map(Some),
                None => Ok(None),
            }
        };
        // SAFETY: par do AcquireNextFrame bem-sucedido.
        let _ = unsafe { self.duplication.ReleaseFrame() };
        if matches!(result, Ok(Some(_))) {
            self.have_frame = true;
        }
        result
    }
}

/// GDI BitBlt da tela primaria (funciona onde DXGI nao abre, ex.: algumas sessoes RDP).
pub struct GdiCapturer;

impl GdiCapturer {
    /// Confere que ha uma tela com dimensoes validas.
    pub fn new() -> Result<Self> {
        let (w, h) = screen_size();
        if w <= 0 || h <= 0 {
            bail!("GetSystemMetrics sem tela ({w}x{h})");
        }
        Ok(Self)
    }
}

fn screen_size() -> (i32, i32) {
    // SAFETY: sem argumentos de ponteiro.
    unsafe { (GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)) }
}

impl Capturer for GdiCapturer {
    fn backend(&self) -> Backend {
        Backend::Gdi
    }

    fn describe(&self) -> String {
        let (w, h) = screen_size();
        format!("GDI BitBlt, tela primaria {w}x{h}")
    }

    fn capture(&mut self, _timeout: Duration) -> Result<Option<Frame>> {
        let (w, h) = screen_size();
        if w <= 0 || h <= 0 {
            bail!("tela indisponivel");
        }
        let mut buf = vec![0u8; w as usize * h as usize * 4];
        // SAFETY: DCs e bitmap criados e liberados neste bloco; GetDIBits escreve
        // no maximo `h` linhas de `w*4` bytes (32 bpp top-down) em `buf`.
        let lines = unsafe {
            let screen = GetDC(None);
            if screen.is_invalid() {
                bail!("GetDC falhou");
            }
            let mem = CreateCompatibleDC(Some(screen));
            let bmp = CreateCompatibleBitmap(screen, w, h);
            let old = SelectObject(mem, HGDIOBJ(bmp.0));
            let blt = BitBlt(mem, 0, 0, w, h, Some(screen), 0, 0, SRCCOPY | CAPTUREBLT);
            let mut bmi = BITMAPINFO {
                bmiHeader: BITMAPINFOHEADER {
                    biSize: size_of::<BITMAPINFOHEADER>() as u32,
                    biWidth: w,
                    biHeight: -h,
                    biPlanes: 1,
                    biBitCount: 32,
                    biCompression: BI_RGB.0,
                    ..Default::default()
                },
                ..Default::default()
            };
            let lines = if blt.is_ok() {
                GetDIBits(
                    mem,
                    bmp,
                    0,
                    h as u32,
                    Some(buf.as_mut_ptr().cast()),
                    &mut bmi,
                    DIB_RGB_COLORS,
                )
            } else {
                0
            };
            SelectObject(mem, old);
            let _ = DeleteObject(HGDIOBJ(bmp.0));
            let _ = DeleteDC(mem);
            ReleaseDC(None, screen);
            lines
        };
        if lines != h {
            bail!("BitBlt/GetDIBits falhou ({lines} de {h} linhas)");
        }
        for px in buf.as_chunks_mut::<4>().0 {
            px[3] = 255;
        }
        Ok(Some(Frame {
            width: w as u32,
            height: h as u32,
            bgra: buf,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Executa so com desktop interativo; em servico/CI sem tela, registra e sai.
    #[test]
    fn dxgi_ou_gdi_capturam_tela_real_quando_ha_desktop() {
        match DxgiCapturer::new(0) {
            Ok(mut c) => {
                let mut frame = None;
                for _ in 0..20 {
                    if let Some(f) = c.capture(Duration::from_millis(100)).unwrap() {
                        frame = Some(f);
                        break;
                    }
                }
                let f = frame.expect("DXGI abriu mas nao entregou quadro");
                assert!(f.is_valid());
                eprintln!("dxgi: {} -> {}x{}", c.describe(), f.width, f.height);
            }
            Err(e) => eprintln!("dxgi indisponivel neste ambiente: {e:#}"),
        }
        match GdiCapturer::new() {
            Ok(mut g) => {
                let f = g.capture(Duration::ZERO).unwrap().unwrap();
                assert!(f.is_valid());
                eprintln!("gdi: {}", g.describe());
            }
            Err(e) => eprintln!("gdi indisponivel: {e:#}"),
        }
    }

    #[test]
    fn fp16_scrgb_vira_bgra() {
        assert_eq!(f16_to_f32(0x3c00), 1.0);
        assert_eq!(f16_to_f32(0x0000), 0.0);
        assert_eq!(f16_to_f32(0x3800), 0.5);
        // 1 pixel: r=1.0, g=0.0, b=0.5 (linear), a=1.0
        let px = [0x00, 0x3c, 0x00, 0x00, 0x00, 0x38, 0x00, 0x3c];
        let out = scrgb_fp16_to_bgra(&px, 8, 1, 1).unwrap();
        assert_eq!(out[2], 255);
        assert_eq!(out[1], 0);
        assert_eq!(out[0], linear_to_srgb8(0.5));
        assert!(
            (186..=189).contains(&out[0]),
            "sRGB(0.5) ~ 188, veio {}",
            out[0]
        );
        assert_eq!(out[3], 255);
    }

    #[test]
    fn monitor_inexistente_falha_com_mensagem() {
        let err = DxgiCapturer::new(999)
            .err()
            .expect("monitor 999 nao existe");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("monitor 999") || msg.contains("DXGI") || msg.contains("Factory"),
            "{msg}"
        );
    }
}
