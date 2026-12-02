//! Framing de envelopes sobre streams de bytes.
//!
//! QUIC fornece streams confiaveis, mas ainda e um fluxo de bytes. Cada
//! envelope de controle e prefixado por um comprimento u32 big-endian.

use crate::error::{Error, Result};
use crate::protocol::{Envelope, MAX_CONTROL_FRAME};

/// Tamanho do prefixo de comprimento.
pub const LEN_PREFIX: usize = 4;

/// Codifica um envelope com prefixo de comprimento.
pub fn encode_frame(envelope: &Envelope) -> Result<Vec<u8>> {
    let payload = envelope.encode()?;
    let len =
        u32::try_from(payload.len()).map_err(|_| Error::Malformed("frame grande demais".into()))?;
    let mut frame = Vec::with_capacity(LEN_PREFIX + payload.len());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

/// Decodifica um frame completo (sem o prefixo ja lido separadamente).
pub fn decode_frame(payload: &[u8]) -> Result<Envelope> {
    if payload.len() > MAX_CONTROL_FRAME {
        return Err(Error::Malformed("frame de controle grande demais".into()));
    }
    Envelope::decode(payload)
}

/// Le o comprimento do prefixo.
pub fn read_len_prefix(prefix: [u8; LEN_PREFIX]) -> usize {
    u32::from_be_bytes(prefix) as usize
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::Message;

    #[test]
    fn frame_ida_e_volta() {
        let env = Envelope::new(Message::Ping { nonce: 9 });
        let frame = encode_frame(&env).expect("codifica");
        let len = read_len_prefix(frame[..4].try_into().unwrap());
        assert_eq!(len, frame.len() - 4);
        let decoded = decode_frame(&frame[4..]).expect("decodifica");
        assert_eq!(decoded, env);
    }
}
