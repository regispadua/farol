//! Codecs de video do Farol.
//!
//! - **H.264** por software via OpenH264 (crate `openh264`, BSD-2-Clause). Por
//!   padrao o codigo C do OpenH264 e compilado junto (sem `nasm`). Para usar o
//!   binario oficial da Cisco (que traz a licenca de patentes MPEG LA paga pela
//!   Cisco), informe o caminho em [`EncoderSettings::openh264_library`]; o hash do
//!   arquivo e conferido pelo crate antes de carregar.
//! - **BGRA bruto** como fallback: reduzido por vizinho mais proximo ate
//!   [`EncoderSettings::raw_max_bytes`].
//! - **VP8/VP9 (libvpx)** nao esta integrado nesta build: pedir VP9 cai para H.264
//!   (ou bruto) e a escolha e informada em [`EncoderSelection::fallback`]; o quadro
//!   sai rotulado com o codec realmente usado.
//!
//! A conversao BGRA <-> I420 (BT.601, faixa limitada) e feita aqui, em Rust puro.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use farol_core::codec::fit_bgra_to_max_frame;
use farol_core::session_proto::VideoCodec;
use openh264::OpenH264API;
use openh264::decoder::{Decoder, DecoderConfig};
use openh264::encoder::{
    BitRate, Encoder, EncoderConfig, FrameRate, FrameType, IntraFramePeriod, RateControlMode,
    UsageType,
};
use openh264::formats::{YUVBuffer, YUVSource};

/// Maior lado aceito pelo OpenH264 (nivel 5.2).
pub const H264_MAX_LONG_SIDE: u32 = 3840;
/// Menor lado maximo aceito pelo OpenH264 (nivel 5.2).
pub const H264_MAX_SHORT_SIDE: u32 = 2160;
/// Limite padrao de um quadro bruto (fallback), em bytes.
pub const RAW_MAX_BYTES_DEFAULT: usize = 256 * 1024;

/// Parametros do codificador.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncoderSettings {
    /// Taxa alvo em kbps (H.264).
    pub bitrate_kbps: u32,
    /// FPS maximo (H.264: dica de controle de taxa).
    pub max_fps: u8,
    /// Periodo de keyframe em quadros (0 = so o primeiro e os pedidos).
    pub keyframe_interval: u32,
    /// Teto de bytes do quadro bruto de fallback.
    pub raw_max_bytes: usize,
    /// Binario OpenH264 da Cisco (`openh264-2.x.x-*.dll/.so`); `None` = embutido.
    pub openh264_library: Option<PathBuf>,
}

impl Default for EncoderSettings {
    fn default() -> Self {
        Self {
            bitrate_kbps: 2000,
            max_fps: 30,
            keyframe_interval: 0,
            raw_max_bytes: RAW_MAX_BYTES_DEFAULT,
            openh264_library: None,
        }
    }
}

impl EncoderSettings {
    /// Parametros a partir do `QualityConfig` recebido do controlador.
    pub fn from_quality(max_fps: u8, bitrate_kbps: u32) -> Self {
        Self {
            bitrate_kbps,
            max_fps,
            ..Self::default()
        }
    }
}

/// Quadro codificado, pronto para `fragment_video_frame`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodedFrame {
    /// Codec realmente usado.
    pub codec: VideoCodec,
    /// Largura codificada.
    pub width: u32,
    /// Altura codificada.
    pub height: u32,
    /// Quadro independente (IDR ou bruto).
    pub keyframe: bool,
    /// Bytes do quadro (Annex B no H.264; BGRA no bruto).
    pub data: Vec<u8>,
}

/// Quadro decodificado em BGRA.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedFrame {
    /// Largura em pixels.
    pub width: u32,
    /// Altura em pixels.
    pub height: u32,
    /// `width * height * 4` bytes BGRA.
    pub bgra: Vec<u8>,
}

/// Codificador de quadros BGRA.
pub trait FrameEncoder: Send {
    /// Codec produzido.
    fn codec(&self) -> VideoCodec;
    /// Descricao legivel (codec e origem da biblioteca).
    fn describe(&self) -> String;
    /// Codifica um quadro BGRA (`width * height * 4`). `None` = encoder pulou o quadro.
    fn encode(&mut self, width: u32, height: u32, bgra: &[u8]) -> Result<Option<EncodedFrame>>;
    /// Pede que o proximo quadro seja keyframe.
    fn request_keyframe(&mut self);
}

fn load_api(library: Option<&Path>) -> Result<(OpenH264API, String)> {
    match library {
        None => Ok((
            OpenH264API::from_source(),
            "OpenH264 embutido (compilado do codigo-fonte)".into(),
        )),
        Some(path) => {
            let api = OpenH264API::from_blob_path(path).map_err(|e| {
                anyhow!(
                    "nao foi possivel carregar o OpenH264 de {}: {e}",
                    path.display()
                )
            })?;
            Ok((api, format!("OpenH264 binario ({})", path.display())))
        }
    }
}

/// Encoder H.264 (OpenH264, perfil de conteudo de tela em tempo real).
pub struct H264Encoder {
    inner: Encoder,
    source: String,
    force_key: bool,
    frames: u64,
}

impl H264Encoder {
    /// Cria o encoder.
    pub fn new(settings: &EncoderSettings) -> Result<Self> {
        let (api, source) = load_api(settings.openh264_library.as_deref())?;
        let mut config = EncoderConfig::new()
            .usage_type(UsageType::ScreenContentRealTime)
            .rate_control_mode(RateControlMode::Bitrate)
            .bitrate(BitRate::from_bps(
                settings.bitrate_kbps.clamp(100, 100_000) * 1000,
            ))
            .max_frame_rate(FrameRate::from_hz(f32::from(settings.max_fps.max(1))))
            // tempo real: acima do orcamento o encoder pula quadros (encode -> None)
            .skip_frames(true)
            // nao suportados em conteudo de tela; desligados para nao gerar aviso
            .adaptive_quantization(false)
            .background_detection(false);
        if settings.keyframe_interval > 0 {
            config = config.intra_frame_period(IntraFramePeriod::from_num_frames(
                settings.keyframe_interval,
            ));
        }
        let inner = Encoder::with_api_config(api, config)
            .map_err(|e| anyhow!("falha ao iniciar encoder H.264: {e}"))?;
        Ok(Self {
            inner,
            source,
            force_key: false,
            frames: 0,
        })
    }

    /// Quadros entregues ate agora.
    pub fn frames(&self) -> u64 {
        self.frames
    }
}

impl FrameEncoder for H264Encoder {
    fn codec(&self) -> VideoCodec {
        VideoCodec::H264
    }

    fn describe(&self) -> String {
        format!("H.264 via {}", self.source)
    }

    fn encode(&mut self, width: u32, height: u32, bgra: &[u8]) -> Result<Option<EncodedFrame>> {
        check_len(width, height, bgra)?;
        let (w, h, scaled) = fit_h264_limits(width, height, bgra);
        let src: &[u8] = scaled.as_deref().unwrap_or(bgra);
        let ew = w & !1;
        let eh = h & !1;
        if ew < 16 || eh < 16 {
            bail!("quadro {w}x{h} pequeno demais para H.264 (minimo 16x16)");
        }
        let yuv = bgra_to_i420(src, w as usize, ew as usize, eh as usize);
        let yuv = YUVBuffer::from_vec(yuv, ew as usize, eh as usize);
        if self.force_key && self.frames > 0 {
            self.inner.force_intra_frame();
        }
        let stream = self
            .inner
            .encode(&yuv)
            .map_err(|e| anyhow!("falha ao codificar H.264: {e}"))?;
        let frame_type = stream.frame_type();
        let data = stream.to_vec();
        if data.is_empty() || matches!(frame_type, FrameType::Skip | FrameType::Invalid) {
            return Ok(None);
        }
        self.force_key = false;
        self.frames += 1;
        Ok(Some(EncodedFrame {
            codec: VideoCodec::H264,
            width: ew,
            height: eh,
            keyframe: matches!(frame_type, FrameType::IDR | FrameType::I),
            data,
        }))
    }

    fn request_keyframe(&mut self) {
        self.force_key = true;
    }
}

/// Fallback sem compressao: BGRA reduzido ate caber em `max_bytes`.
pub struct RawEncoder {
    max_bytes: usize,
}

impl RawEncoder {
    /// Cria o encoder bruto.
    pub fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes: max_bytes.max(4),
        }
    }
}

impl FrameEncoder for RawEncoder {
    fn codec(&self) -> VideoCodec {
        VideoCodec::RawBgra
    }

    fn describe(&self) -> String {
        format!("BGRA bruto (ate {} bytes por quadro)", self.max_bytes)
    }

    fn encode(&mut self, width: u32, height: u32, bgra: &[u8]) -> Result<Option<EncodedFrame>> {
        check_len(width, height, bgra)?;
        let (w, h, data) = fit_bgra_to_max_frame(width, height, bgra, self.max_bytes);
        Ok(Some(EncodedFrame {
            codec: VideoCodec::RawBgra,
            width: w,
            height: h,
            keyframe: true,
            data,
        }))
    }

    fn request_keyframe(&mut self) {}
}

/// Resultado da escolha de encoder.
pub struct EncoderSelection {
    /// Encoder pronto.
    pub encoder: Box<dyn FrameEncoder>,
    /// Codec pedido pelo controlador.
    pub requested: VideoCodec,
    /// Motivo, quando o codec entregue difere do pedido.
    pub fallback: Option<String>,
}

/// Codecs que esta build consegue codificar e decodificar.
pub fn available_codecs() -> Vec<VideoCodec> {
    vec![VideoCodec::H264, VideoCodec::RawBgra]
}

/// Escolhe o encoder para o codec pedido, com fallback explicito.
///
/// - `H264` -> OpenH264; se nao iniciar, bruto.
/// - `Vp9` -> nao integrado nesta build: H.264 (ou bruto).
/// - `RawBgra` -> bruto.
pub fn select_encoder(requested: VideoCodec, settings: &EncoderSettings) -> EncoderSelection {
    let raw = || Box::new(RawEncoder::new(settings.raw_max_bytes)) as Box<dyn FrameEncoder>;
    match requested {
        VideoCodec::RawBgra => EncoderSelection {
            encoder: raw(),
            requested,
            fallback: None,
        },
        VideoCodec::H264 => match H264Encoder::new(settings) {
            Ok(enc) => EncoderSelection {
                encoder: Box::new(enc),
                requested,
                fallback: None,
            },
            Err(e) => EncoderSelection {
                encoder: raw(),
                requested,
                fallback: Some(format!("H.264 indisponivel ({e:#}); usando BGRA bruto")),
            },
        },
        VideoCodec::Vp9 => match H264Encoder::new(settings) {
            Ok(enc) => EncoderSelection {
                encoder: Box::new(enc),
                requested,
                fallback: Some("VP9 (libvpx) nao integrado nesta build; usando H.264".into()),
            },
            Err(e) => EncoderSelection {
                encoder: raw(),
                requested,
                fallback: Some(format!(
                    "VP9 (libvpx) nao integrado e H.264 indisponivel ({e:#}); usando BGRA bruto"
                )),
            },
        },
    }
}

/// Decoder H.264 (OpenH264).
pub struct H264Decoder {
    inner: Decoder,
}

impl H264Decoder {
    /// Cria o decoder (`library` = binario Cisco opcional).
    pub fn new(library: Option<&Path>) -> Result<Self> {
        let (api, _) = load_api(library)?;
        let inner = Decoder::with_api_config(api, DecoderConfig::new())
            .map_err(|e| anyhow!("falha ao iniciar decoder H.264: {e}"))?;
        Ok(Self { inner })
    }

    /// Decodifica uma unidade de acesso Annex B. `None` = ainda sem imagem.
    pub fn decode(&mut self, data: &[u8]) -> Result<Option<DecodedFrame>> {
        let Some(yuv) = self
            .inner
            .decode(data)
            .map_err(|e| anyhow!("falha ao decodificar H.264: {e}"))?
        else {
            return Ok(None);
        };
        let (w, h) = yuv.dimensions();
        let (sy, su, sv) = yuv.strides();
        let bgra = i420_to_bgra(yuv.y(), yuv.u(), yuv.v(), (sy, su, sv), w, h);
        Ok(Some(DecodedFrame {
            width: w as u32,
            height: h as u32,
            bgra,
        }))
    }
}

/// Decoder de sessao: aceita H.264 e bruto, descarta H.264 ate o primeiro keyframe.
pub struct SessionDecoder {
    h264: Option<H264Decoder>,
    library: Option<PathBuf>,
    waiting_keyframe: bool,
}

impl SessionDecoder {
    /// Cria o decoder (`library` = binario Cisco opcional).
    pub fn new(library: Option<PathBuf>) -> Self {
        Self {
            h264: None,
            library,
            waiting_keyframe: true,
        }
    }

    /// Decodifica um quadro remontado. `Ok(None)` = descartado/aguardando keyframe.
    pub fn decode(
        &mut self,
        codec: VideoCodec,
        width: u32,
        height: u32,
        keyframe: bool,
        data: &[u8],
    ) -> Result<Option<DecodedFrame>> {
        match codec {
            VideoCodec::RawBgra => {
                let expected = (width as usize)
                    .checked_mul(height as usize)
                    .and_then(|n| n.checked_mul(4))
                    .context("dimensoes invalidas")?;
                if data.len() != expected {
                    bail!(
                        "quadro bruto {width}x{height} com {} bytes (esperado {expected})",
                        data.len()
                    );
                }
                Ok(Some(DecodedFrame {
                    width,
                    height,
                    bgra: data.to_vec(),
                }))
            }
            VideoCodec::H264 => {
                if self.waiting_keyframe && !keyframe {
                    return Ok(None);
                }
                if self.h264.is_none() {
                    self.h264 = Some(H264Decoder::new(self.library.as_deref())?);
                }
                let decoder = self.h264.as_mut().expect("decoder criado acima");
                match decoder.decode(data) {
                    Ok(frame) => {
                        self.waiting_keyframe = false;
                        if let Some(f) = &frame
                            && (f.width != width || f.height != height)
                        {
                            bail!(
                                "H.264 decodificado {}x{} difere do anunciado {width}x{height}",
                                f.width,
                                f.height
                            );
                        }
                        Ok(frame)
                    }
                    Err(e) => {
                        self.waiting_keyframe = true;
                        Err(e)
                    }
                }
            }
            VideoCodec::Vp9 => bail!("VP9 nao suportado nesta build (libvpx nao integrado)"),
        }
    }
}

fn check_len(width: u32, height: u32, bgra: &[u8]) -> Result<()> {
    let expected = (width as usize)
        .checked_mul(height as usize)
        .and_then(|n| n.checked_mul(4))
        .context("dimensoes invalidas")?;
    if width == 0 || height == 0 || bgra.len() < expected {
        bail!(
            "quadro {width}x{height} com {} bytes (esperado {expected})",
            bgra.len()
        );
    }
    Ok(())
}

/// Reduz (vizinho mais proximo) para os limites do OpenH264, se preciso.
fn fit_h264_limits(width: u32, height: u32, bgra: &[u8]) -> (u32, u32, Option<Vec<u8>>) {
    let long = width.max(height);
    let short = width.min(height);
    if long <= H264_MAX_LONG_SIDE && short <= H264_MAX_SHORT_SIDE {
        return (width, height, None);
    }
    let f = (f64::from(H264_MAX_LONG_SIDE) / f64::from(long))
        .min(f64::from(H264_MAX_SHORT_SIDE) / f64::from(short));
    let nw = ((f64::from(width) * f).floor() as u32).max(16);
    let nh = ((f64::from(height) * f).floor() as u32).max(16);
    (nw, nh, Some(scale_bgra(bgra, width, height, nw, nh)))
}

/// Redimensiona BGRA por vizinho mais proximo.
pub fn scale_bgra(src: &[u8], sw: u32, sh: u32, dw: u32, dh: u32) -> Vec<u8> {
    let (sw, sh, dw, dh) = (sw as usize, sh as usize, dw as usize, dh as usize);
    let mut out = vec![0u8; dw * dh * 4];
    for y in 0..dh {
        let sy = (y * sh / dh).min(sh - 1);
        let row = &src[sy * sw * 4..(sy + 1) * sw * 4];
        for x in 0..dw {
            let sx = (x * sw / dw).min(sw - 1);
            out[(y * dw + x) * 4..(y * dw + x) * 4 + 4].copy_from_slice(&row[sx * 4..sx * 4 + 4]);
        }
    }
    out
}

/// BGRA (com `stride_px` pixels por linha) -> I420 `w x h` (pares), BT.601 faixa limitada.
pub fn bgra_to_i420(bgra: &[u8], stride_px: usize, w: usize, h: usize) -> Vec<u8> {
    let (cw, ch) = (w / 2, h / 2);
    let mut out = vec![0u8; w * h + 2 * cw * ch];
    let (y_plane, uv) = out.split_at_mut(w * h);
    let (u_plane, v_plane) = uv.split_at_mut(cw * ch);
    let px = |x: usize, y: usize| -> (i32, i32, i32) {
        let i = (y * stride_px + x) * 4;
        (
            i32::from(bgra[i + 2]),
            i32::from(bgra[i + 1]),
            i32::from(bgra[i]),
        )
    };
    for y in 0..h {
        for x in 0..w {
            let (r, g, b) = px(x, y);
            y_plane[y * w + x] = (((66 * r + 129 * g + 25 * b + 128) >> 8) + 16) as u8;
        }
    }
    for cy in 0..ch {
        for cx in 0..cw {
            let (mut r, mut g, mut b) = (0, 0, 0);
            for (dx, dy) in [(0, 0), (1, 0), (0, 1), (1, 1)] {
                let p = px(cx * 2 + dx, cy * 2 + dy);
                r += p.0;
                g += p.1;
                b += p.2;
            }
            let (r, g, b) = (r / 4, g / 4, b / 4);
            u_plane[cy * cw + cx] = (((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128) as u8;
            v_plane[cy * cw + cx] = (((112 * r - 94 * g - 18 * b + 128) >> 8) + 128) as u8;
        }
    }
    out
}

/// I420 (planos com strides) -> BGRA opaco, BT.601 faixa limitada.
pub fn i420_to_bgra(
    y_plane: &[u8],
    u_plane: &[u8],
    v_plane: &[u8],
    strides: (usize, usize, usize),
    w: usize,
    h: usize,
) -> Vec<u8> {
    let mut out = vec![0u8; w * h * 4];
    let clamp = |v: i32| v.clamp(0, 255) as u8;
    for y in 0..h {
        for x in 0..w {
            let c = i32::from(y_plane[y * strides.0 + x]) - 16;
            let d = i32::from(u_plane[(y / 2) * strides.1 + x / 2]) - 128;
            let e = i32::from(v_plane[(y / 2) * strides.2 + x / 2]) - 128;
            let i = (y * w + x) * 4;
            out[i] = clamp((298 * c + 516 * d + 128) >> 8);
            out[i + 1] = clamp((298 * c - 100 * d - 208 * e + 128) >> 8);
            out[i + 2] = clamp((298 * c + 409 * e + 128) >> 8);
            out[i + 3] = 255;
        }
    }
    out
}

/// PSNR (dB) entre dois BGRA do mesmo tamanho, considerando so B, G e R.
pub fn psnr_bgra(a: &[u8], b: &[u8]) -> f64 {
    assert_eq!(a.len(), b.len(), "tamanhos diferentes");
    let mut sum = 0f64;
    let mut n = 0usize;
    for (pa, pb) in a.as_chunks::<4>().0.iter().zip(b.as_chunks::<4>().0.iter()) {
        for c in 0..3 {
            let d = f64::from(pa[c]) - f64::from(pb[c]);
            sum += d * d;
            n += 1;
        }
    }
    if sum == 0.0 {
        return f64::INFINITY;
    }
    let mse = sum / n as f64;
    10.0 * (255.0f64 * 255.0 / mse).log10()
}

/// Quadro sintetico estilo "area de trabalho" para testes (janelas, texto, cursor).
pub fn synthetic_desktop(width: u32, height: u32, t: u32) -> Vec<u8> {
    let (w, h) = (width as usize, height as usize);
    let mut out = vec![0u8; w * h * 4];
    for y in 0..h {
        for x in 0..w {
            let i = (y * w + x) * 4;
            // fundo em degrade azul
            out[i] = (120 + (y * 100 / h.max(1))) as u8;
            out[i + 1] = (60 + (x * 60 / w.max(1))) as u8;
            out[i + 2] = 30;
            out[i + 3] = 255;
        }
    }
    let rect = |out: &mut [u8], x0: usize, y0: usize, rw: usize, rh: usize, bgr: [u8; 3]| {
        for y in y0..(y0 + rh).min(h) {
            for x in x0..(x0 + rw).min(w) {
                let i = (y * w + x) * 4;
                out[i..i + 3].copy_from_slice(&bgr);
            }
        }
    };
    // janela clara com barra de titulo
    let (wx, wy, ww, wh) = (w / 8, h / 8, w / 2, h / 2);
    rect(&mut out, wx, wy, ww, wh, [235, 235, 235]);
    rect(&mut out, wx, wy, ww, (h / 20).max(2), [140, 70, 20]);
    // "linhas de texto"
    let mut ty = wy + h / 12;
    while ty + 2 < wy + wh {
        let len = ww * (3 + (ty % 5)) / 9;
        rect(&mut out, wx + 6, ty, len, 2, [40, 40, 40]);
        ty += 7;
    }
    // janela vermelha que se move com `t`
    let mx = (w / 3 + (t as usize * 4) % (w / 3).max(1)).min(w.saturating_sub(1));
    rect(&mut out, mx, h * 5 / 8, w / 5, h / 5, [30, 40, 200]);
    // cursor
    let cx = (t as usize * 7) % w.max(1);
    rect(&mut out, cx, h / 3, 6, 10, [255, 255, 255]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h264() -> H264Encoder {
        // taxa alta: sem quadros pulados nos testes deterministicos
        H264Encoder::new(&EncoderSettings {
            bitrate_kbps: 20_000,
            ..EncoderSettings::default()
        })
        .expect("encoder H.264")
    }

    #[test]
    fn conversao_bgra_i420_ida_e_volta() {
        let (w, h) = (64usize, 48usize);
        let src = synthetic_desktop(w as u32, h as u32, 0);
        let yuv = bgra_to_i420(&src, w, w, h);
        let (yp, rest) = yuv.split_at(w * h);
        let (up, vp) = rest.split_at(w * h / 4);
        let back = i420_to_bgra(yp, up, vp, (w, w / 2, w / 2), w, h);
        let psnr = psnr_bgra(&src, &back);
        assert!(psnr > 28.0, "psnr {psnr}");
    }

    #[test]
    fn h264_ida_e_volta_preserva_imagem_e_cores() {
        let (w, h) = (320, 240);
        let src = synthetic_desktop(w, h, 3);
        let mut enc = h264();
        let frame = enc.encode(w, h, &src).unwrap().expect("quadro");
        assert_eq!(frame.codec, VideoCodec::H264);
        assert!(frame.keyframe, "primeiro quadro deve ser IDR");
        assert_eq!((frame.width, frame.height), (w, h));
        let mut dec = H264Decoder::new(None).unwrap();
        let out = dec.decode(&frame.data).unwrap().expect("imagem");
        assert_eq!((out.width, out.height), (w, h));
        let psnr = psnr_bgra(&src, &out.bgra);
        assert!(psnr > 30.0, "psnr {psnr}");
        // a janela vermelha continua vermelha (ordem B/R correta)
        let (x, y) = (w as usize / 3 + 12 + 10, h as usize * 5 / 8 + 10);
        let i = (y * w as usize + x) * 4;
        assert!(
            out.bgra[i + 2] > 150 && out.bgra[i] < 90,
            "pixel {:?}",
            &out.bgra[i..i + 4]
        );
    }

    #[test]
    fn h264_comprime_e_quadros_p_sao_menores() {
        let (w, h) = (640, 360);
        let mut enc = h264();
        let mut dec = H264Decoder::new(None).unwrap();
        let raw_len = (w * h * 4) as usize;
        let mut sizes = Vec::new();
        for t in 0..8 {
            let src = synthetic_desktop(w, h, t);
            let f = enc.encode(w, h, &src).unwrap().expect("quadro");
            assert_eq!(f.keyframe, t == 0, "quadro {t}");
            let out = dec.decode(&f.data).unwrap().expect("imagem");
            let psnr = psnr_bgra(&src, &out.bgra);
            assert!(psnr > 28.0, "quadro {t}: psnr {psnr}");
            sizes.push(f.data.len());
        }
        assert!(
            sizes[0] * 10 < raw_len,
            "IDR {} vs bruto {raw_len}",
            sizes[0]
        );
        let max_p = *sizes[1..].iter().max().unwrap();
        assert!(max_p < sizes[0], "P {max_p} >= IDR {}", sizes[0]);
        assert_eq!(enc.frames(), 8);
    }

    #[test]
    fn h264_keyframe_sob_pedido_e_troca_de_resolucao() {
        let mut enc = h264();
        let a = synthetic_desktop(320, 240, 0);
        assert!(enc.encode(320, 240, &a).unwrap().unwrap().keyframe);
        assert!(!enc.encode(320, 240, &a).unwrap().unwrap().keyframe);
        enc.request_keyframe();
        assert!(enc.encode(320, 240, &a).unwrap().unwrap().keyframe);
        let b = synthetic_desktop(160, 120, 1);
        let f = enc.encode(160, 120, &b).unwrap().unwrap();
        assert!(f.keyframe, "nova resolucao comeca com IDR");
        let mut dec = SessionDecoder::new(None);
        let out = dec
            .decode(f.codec, 160, 120, true, &f.data)
            .unwrap()
            .unwrap();
        assert_eq!((out.width, out.height), (160, 120));
    }

    #[test]
    fn h264_dimensoes_impares_sao_recortadas() {
        let src = synthetic_desktop(321, 241, 0);
        let f = h264().encode(321, 241, &src).unwrap().unwrap();
        assert_eq!((f.width, f.height), (320, 240));
        let out = H264Decoder::new(None)
            .unwrap()
            .decode(&f.data)
            .unwrap()
            .unwrap();
        assert_eq!((out.width, out.height), (320, 240));
    }

    #[test]
    fn h264_reduz_acima_do_limite_do_nivel() {
        let (w, h) = (4000u32, 1000u32);
        let src = vec![128u8; (w * h * 4) as usize];
        let f = h264().encode(w, h, &src).unwrap().unwrap();
        assert!(f.width <= H264_MAX_LONG_SIDE && f.height <= H264_MAX_SHORT_SIDE);
        assert_eq!(f.width, 3840);
    }

    #[test]
    fn h264_recusa_quadro_curto_ou_pequeno() {
        let mut enc = h264();
        assert!(enc.encode(32, 32, &[0u8; 10]).is_err());
        assert!(enc.encode(8, 8, &[0u8; 8 * 8 * 4]).is_err());
    }

    #[test]
    fn decoder_de_sessao_espera_keyframe_e_valida_bruto() {
        let mut enc = h264();
        let a = synthetic_desktop(160, 120, 0);
        let k = enc.encode(160, 120, &a).unwrap().unwrap();
        let p = enc.encode(160, 120, &a).unwrap().unwrap();
        let mut dec = SessionDecoder::new(None);
        // P antes do IDR e descartado
        assert!(
            dec.decode(VideoCodec::H264, 160, 120, false, &p.data)
                .unwrap()
                .is_none()
        );
        assert!(
            dec.decode(VideoCodec::H264, 160, 120, true, &k.data)
                .unwrap()
                .is_some()
        );
        assert!(
            dec.decode(VideoCodec::H264, 160, 120, false, &p.data)
                .unwrap()
                .is_some()
        );
        // bruto com tamanho errado e recusado; certo e aceito
        assert!(
            dec.decode(VideoCodec::RawBgra, 2, 2, true, &[0; 15])
                .is_err()
        );
        let ok = dec
            .decode(VideoCodec::RawBgra, 2, 2, true, &[7; 16])
            .unwrap()
            .unwrap();
        assert_eq!(ok.bgra, vec![7; 16]);
        assert!(dec.decode(VideoCodec::Vp9, 2, 2, true, &[0; 16]).is_err());
    }

    #[test]
    fn h264_taxa_baixa_pula_quadros_sem_erro() {
        let mut enc = H264Encoder::new(&EncoderSettings {
            bitrate_kbps: 100,
            max_fps: 30,
            ..EncoderSettings::default()
        })
        .unwrap();
        let mut dec = SessionDecoder::new(None);
        let (mut sent, mut skipped) = (0, 0);
        for t in 0..20 {
            let src = synthetic_desktop(640, 360, t * 5);
            match enc.encode(640, 360, &src).unwrap() {
                Some(f) => {
                    sent += 1;
                    dec.decode(f.codec, f.width, f.height, f.keyframe, &f.data)
                        .unwrap();
                }
                None => skipped += 1,
            }
        }
        assert!(sent >= 1, "ao menos o IDR sai");
        assert_eq!(sent + skipped, 20);
    }

    #[test]
    fn decoder_recusa_lixo() {
        let mut dec = SessionDecoder::new(None);
        let lixo = [0u8, 0, 0, 1, 0x65, 0xff, 0x00, 0x13, 0x37];
        let r = dec.decode(VideoCodec::H264, 16, 16, true, &lixo);
        assert!(!matches!(r, Ok(Some(_))), "lixo nao vira imagem");
    }

    #[test]
    fn bruto_respeita_teto() {
        let src = synthetic_desktop(800, 600, 0);
        let mut enc = RawEncoder::new(64 * 1024);
        let f = enc.encode(800, 600, &src).unwrap().unwrap();
        assert_eq!(f.codec, VideoCodec::RawBgra);
        assert!(f.data.len() <= 64 * 1024);
        assert_eq!(f.data.len(), (f.width * f.height * 4) as usize);
        let small = synthetic_desktop(40, 30, 0);
        let g = enc.encode(40, 30, &small).unwrap().unwrap();
        assert_eq!(g.data, small);
    }

    #[test]
    fn selecao_com_fallback_honesto() {
        let s = EncoderSettings::default();
        let h = select_encoder(VideoCodec::H264, &s);
        assert_eq!(h.encoder.codec(), VideoCodec::H264);
        assert!(h.fallback.is_none());
        assert!(h.encoder.describe().contains("OpenH264"));

        let v = select_encoder(VideoCodec::Vp9, &s);
        assert_eq!(v.encoder.codec(), VideoCodec::H264, "VP9 cai para H.264");
        assert!(v.fallback.as_deref().unwrap().contains("VP9"));

        let r = select_encoder(VideoCodec::RawBgra, &s);
        assert_eq!(r.encoder.codec(), VideoCodec::RawBgra);

        let bad = EncoderSettings {
            openh264_library: Some(PathBuf::from("nao-existe/openh264.dll")),
            ..EncoderSettings::default()
        };
        let f = select_encoder(VideoCodec::H264, &bad);
        assert_eq!(
            f.encoder.codec(),
            VideoCodec::RawBgra,
            "sem OpenH264 cai para bruto"
        );
        assert!(
            f.fallback
                .as_deref()
                .unwrap()
                .contains("H.264 indisponivel")
        );
        assert!(!available_codecs().contains(&VideoCodec::Vp9));
    }
}
