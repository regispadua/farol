//! Abstracao de codecs de video para os quadros da sessao.
//!
//! Define os traits `VideoEncoder` e `VideoDecoder` usados pelo agente e pelo
//! cliente, com implementacao `RawBgraCodec` para fallback e testes.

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
}
