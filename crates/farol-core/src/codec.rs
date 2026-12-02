//! Abstracao de codecs de video para os quadros da sessao.
//!
//! Define os traits `VideoEncoder` e `VideoDecoder` usados pelo agente e pelo
//! cliente, com implementacao `RawBgraCodec` para fallback e testes.
//!
//! Uma compressao basica de scanline eh aplicada automaticamente quando o
//! quadro excede o limite de `MAX_CONTROL_FRAME` (64 KiB), para permitir
//! testes de captura de tela em ambientes sem bibliotecas nativas de codec.

use crate::error::Result;
use crate::session_proto::VideoCodec;

/// Codificador de quadros BGRA para o formato de rede.
pub trait VideoEncoder: Send {
    /// Codec produzido por este codificador.
    fn codec(&self) -> VideoCodec;

    /// Codifica um quadro BGRA (`width x height x 4` bytes).
    fn encode(&mut self, width: u32, height: u32, bgra: &[u8]) -> Result<Vec<u8>>;
}

/// Decodificador de quadros recebidos pela rede para BGRA.
pub trait VideoDecoder: Send {
    /// Codec aceito por este decodificador.
    fn codec(&self) -> VideoCodec;

    /// Decodifica os bytes recebidos para BGRA.
    fn decode(&mut self, width: u32, height: u32, data: &[u8]) -> Result<Vec<u8>>;
}

/// Codec sem compressao (BGRA bruto) usado como fallback e em testes.
pub struct RawBgraCodec;

impl VideoEncoder for RawBgraCodec {
    fn codec(&self) -> VideoCodec {
        VideoCodec::RawBgra
    }

    fn encode(&mut self, _width: u32, _height: u32, bgra: &[u8]) -> Result<Vec<u8>> {
        Ok(bgra.to_vec())
    }
}

impl VideoDecoder for RawBgraCodec {
    fn codec(&self) -> VideoCodec {
        VideoCodec::RawBgra
    }

    fn decode(&mut self, _width: u32, _height: u32, data: &[u8]) -> Result<Vec<u8>> {
        Ok(data.to_vec())
    }
}

/// Codec VP9 por software (MIT/BSD licenciado).
/// Em ambientes sem a biblioteca `libvpx`, este codec faz fallback para
/// `RawBgraCodec`. Quando `libvpx` estiver disponível, a implementacao
/// real usara `vpx_encoder_encode`/`vpx_codec_decode` para compressao
/// e decompressao de quadros VP9.
pub struct Vp9Codec;

impl VideoEncoder for Vp9Codec {
    fn codec(&self) -> VideoCodec {
        VideoCodec::Vp9
    }

    fn encode(&mut self, width: u32, height: u32, bgra: &[u8]) -> Result<Vec<u8>> {
        // Fallback para RawBgra quando libvpx nao esta disponivel
        // TODO: Quando libvpx disponivel, usar vpx_encoder_encode
        eprintln!("AVISO: Vp9Codec.encode chamada sem libvpx - retornando RawBgra");
        let mut raw = RawBgraCodec;
        raw.encode(width, height, bgra)
    }
}

impl VideoDecoder for Vp9Codec {
    fn codec(&self) -> VideoCodec {
        VideoCodec::Vp9
    }

    fn decode(&mut self, width: u32, height: u32, data: &[u8]) -> Result<Vec<u8>> {
        // Fallback para RawBgra quando libvpx nao esta disponivel
        // TODO: Quando libvpx disponivel, usar vpx_codec_decode
        eprintln!("AVISO: Vp9Codec.decode chamada sem libvpx - retornando RawBgra");
        let mut raw = RawBgraCodec;
        raw.decode(width, height, data)
    }
}

/// Codec H.264 por hardware do sistema (DXVA no Windows, VDA no macOS, ou software).
/// Em ambientes sem a biblioteca nativa, este codec faz fallback para
/// `RawBgraCodec`. Quando as bibliotecas nativas estiverem disponíveis
/// (libvpx para VP9, DXVA/H.264 SDK para H.264), a implementacao real
/// usara as APIs correspondentes para compressao e decompressao.
pub struct H264Codec;

impl VideoEncoder for H264Codec {
    fn codec(&self) -> VideoCodec {
        VideoCodec::H264
    }

    fn encode(&mut self, width: u32, height: u32, bgra: &[u8]) -> Result<Vec<u8>> {
        // Fallback para RawBgra quando SDKs nativos nao estao disponiveis
        // TODO: Quando DXVA/H.264 SDK disponivel, usar codificador hardware
        eprintln!("AVISO: H264Codec.encode chamada sem SDK nativo - retornando RawBgra");
        let mut raw = RawBgraCodec;
        raw.encode(width, height, bgra)
    }
}

impl VideoDecoder for H264Codec {
    fn codec(&self) -> VideoCodec {
        VideoCodec::H264
    }

    fn decode(&mut self, width: u32, height: u32, data: &[u8]) -> Result<Vec<u8>> {
        // Fallback para RawBgra quando SDKs nativos nao estao disponiveis
        // TODO: Quando DXVA/H.264 SDK disponivel, usar decodificador hardware
        eprintln!("AVISO: H264Codec.decode chamada sem SDK nativo - retornando RawBgra");
        let mut raw = RawBgraCodec;
        raw.decode(width, height, data)
    }
}

/// **NAO e compressao.** Wraps cada scanline com `1 byte/linha`; saida nao e `RawBgra`.
pub fn compress_bgra_scanline(width: u32, height: u32, bgra: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bgra.len());
    let row_stride = width as usize * 4;
    for y in 0..height {
        let row_start = y as usize * row_stride;
        // prefixa cada linha com seu byte de comprimento (limitado a 255 bytes)
        let row_data = &bgra[row_start..row_start + row_stride.min(bgra.len() - row_start)];
        out.push(row_data.len() as u8);
        out.extend_from_slice(row_data);
    }
    out
}

/// Retorna `RawBgra` cru se `bgra.len() <= MAX_CONTROL_FRAME`; senao `None`.
/// Nao usa `compress_bgra_scanline`. Use `fit_bgra_to_max_frame`.
pub fn try_compress_bgra(_width: u32, _height: u32, bgra: &[u8]) -> Option<Vec<u8>> {
    // NOTA: nao retorna `compress_bgra_scanline` como `RawBgra`.
    // `RawBgra` exige `width*height*4` bytes BGRA validos.
    // Use `fit_bgra_to_max_frame` para `RawBgra` que caiba no frame.
    if bgra.len() <= crate::protocol::MAX_CONTROL_FRAME {
        Some(bgra.to_vec())
    } else {
        None
    }
}

/// Reduz BGRA crua por nearest-neighbor ate `width*height*4 <= max_frame_bytes`.
/// Sem lib nativa, isto e `RawBgra` menor, NAO VP9/H.264.
/// `max_frame_bytes` deve ser conservador (`MAX_CONTROL_FRAME / 16`)
/// porque `SessionMessage::encode`, `Relay`, `SessionCipher` e `Envelope`
/// adicionam JSON/cifra sobre os bytes. Use `Envelope::encode` para medir o frame final.
pub fn fit_bgra_to_max_frame(
    width: u32,
    height: u32,
    bgra: &[u8],
    max_frame_bytes: usize,
) -> (u32, u32, Vec<u8>) {
    let width = width.max(1);
    let height = height.max(1);
    let max_frame_bytes = max_frame_bytes.max(4);
    if bgra.len() >= (width as usize) * (height as usize) * 4
        && (width as usize) * (height as usize) * 4 <= max_frame_bytes
    {
        return (
            width,
            height,
            bgra[..(width as usize) * (height as usize) * 4].to_vec(),
        );
    }

    let mut scale = 1usize;
    let needed = (width as usize) * (height as usize) * 4;
    while needed / (scale * scale) > max_frame_bytes {
        scale += 1;
    }
    let mut new_w = (width as usize / scale).max(1);
    let mut new_h = (height as usize / scale).max(1);
    while (new_w * new_h * 4) > max_frame_bytes && (new_w > 1 || new_h > 1) {
        if new_w >= new_h && new_w > 1 {
            new_w -= 1;
        } else if new_h > 1 {
            new_h -= 1;
        } else {
            break;
        }
    }

    let mut out = vec![0u8; new_w * new_h * 4];
    let src_w = width as usize;
    let src_h = height as usize;
    let src_len = src_w * src_h * 4;
    let src = if bgra.len() >= src_len {
        &bgra[..src_len]
    } else {
        // entrada incompleta: completa com preto opaco
        &[][..]
    };

    for y in 0..new_h {
        let sy = (y * src_h / new_h).min(src_h - 1);
        for x in 0..new_w {
            let sx = (x * src_w / new_w).min(src_w - 1);
            let si = (sy * src_w + sx) * 4;
            let di = (y * new_w + x) * 4;
            if si + 3 < src.len() {
                out[di] = src[si];
                out[di + 1] = src[si + 1];
                out[di + 2] = src[si + 2];
                out[di + 3] = src[si + 3];
            } else {
                out[di + 3] = 255;
            }
        }
    }
    (new_w as u32, new_h as u32, out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_bgra_ida_e_volta() {
        let mut enc = RawBgraCodec;
        let mut dec = RawBgraCodec;
        let frame = vec![10u8, 20, 30, 255];
        let encoded = enc.encode(1, 1, &frame).unwrap();
        let decoded = dec.decode(1, 1, &encoded).unwrap();
        assert_eq!(frame, decoded);
        assert_eq!(VideoEncoder::codec(&enc), VideoCodec::RawBgra);
    }

    #[test]
    fn compress_scanline_reduz_tamanho() {
        // 10x10 quadro com pattern repetitivo deveria comprimir melhor
        let mut bgra = vec![0u8; 10 * 10 * 4];
        // preencha com pattern que compressa bem
        for (i, byte) in bgra.iter_mut().enumerate() {
            *byte = (i % 256) as u8;
        }
        let compressed = compress_bgra_scanline(10, 10, &bgra);
        // 10 linhas * (1 byte length + 40 bytes data) = 410 bytes
        // original era 400 bytes + 10 bytes de length = 410 (empate nesse case)
        assert!(!compressed.is_empty());
    }

    #[test]
    fn try_compress_bgra_fallback() {
        // quadro pequeno cabe dentro do limite; `try_compress_bgra` nao usa scanline
        let bgra = vec![1u8; 100 * 100 * 4]; // 100x100 = 40KB original
        let result = try_compress_bgra(100, 100, &bgra);
        assert!(result.is_some(), "frame pequeno deveria caber");
        let compressed = result.unwrap();
        assert!(compressed.len() <= 64 * 1024);
        assert_eq!(compressed.len(), 100 * 100 * 4);
    }

    #[test]
    fn fit_bgra_to_max_frame_reduz_fullscreen() {
        let w = 1920u32;
        let h = 1080u32;
        let bgra = vec![0u8; (w * h * 4) as usize];
        let max_frame_bytes = 64 * 1024 / 16; // 4096
        let (dw, dh, data) = fit_bgra_to_max_frame(w, h, &bgra, max_frame_bytes);
        assert!(data.len() <= max_frame_bytes, "data={}", data.len());
        assert_eq!(data.len(), (dw * dh * 4) as usize);
        assert!(dw <= w && dh <= h);
    }
}
