//! Formatos binarios do protocolo v3: envelope `relay` e mensagens de midia.
//!
//! Ate o protocolo v2 o `relay` e os fragmentos de video viajavam em JSON, com
//! cada byte do bitstream virando um numero decimal num array (ate ~4 bytes por
//! byte, duas vezes: dentro e fora da cifra). No v3:
//!
//! - **Relay** (fora da cifra, lido pelo servidor):
//!   `"FR" | formato u8 (=1) | tipo u8 (=1) | protocolo u16 | sessao[16] | origem[16] | seq u64 | payload`
//! - **Midia** (dentro da cifra, so as pontas leem):
//!   `"FS" | formato u8 (=1) | tipo u8 | campos fixos | dados`
//!   com tipo 1 = `VideoChunk`, 2 = `AudioChunk`, 3 = `FileChunk`.
//!
//! Inteiros em big-endian. O JSON comeca sempre por `{`, entao o prefixo
//! magico distingue os formatos sem ambiguidade; o JSON continua aceito na
//! leitura. Demais mensagens (controle, chat, avisos...) seguem em JSON.

use crate::error::{Error, Result};
use crate::ids::{DeviceId, SessionId};
use crate::session_proto::{SessionMessage, VideoCodec};

/// Prefixo do envelope `relay` binario.
pub const RELAY_MAGIC: [u8; 2] = *b"FR";
/// Versao do formato binario de relay.
pub const RELAY_FORMAT: u8 = 1;
const RELAY_KIND: u8 = 1;
/// Cabecalho fixo do relay binario.
pub const RELAY_HEADER_LEN: usize = 2 + 1 + 1 + 2 + 16 + 16 + 8;

/// Prefixo das mensagens de midia binarias.
pub const MEDIA_MAGIC: [u8; 2] = *b"FS";
/// Versao do formato binario de midia.
pub const MEDIA_FORMAT: u8 = 1;
const KIND_VIDEO_CHUNK: u8 = 1;
const KIND_AUDIO_CHUNK: u8 = 2;
const KIND_FILE_CHUNK: u8 = 3;
/// Cabecalho fixo de um `VideoChunk` binario.
pub const VIDEO_CHUNK_HEADER_LEN: usize = 4 + 8 + 4 + 4 + 4 + 1 + 1 + 4 + 4 + 8 + 32;

/// Envelope `relay` decodificado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayFrame {
    /// Versao do protocolo do remetente.
    pub protocol: u16,
    /// Sessao.
    pub session: SessionId,
    /// Remetente.
    pub from: DeviceId,
    /// Contador do remetente (nonce da cifra).
    pub seq: u64,
    /// Conteudo cifrado ponta a ponta.
    pub payload: Vec<u8>,
}

/// Bytes comecam com o prefixo do relay binario?
pub fn is_binary_relay(bytes: &[u8]) -> bool {
    bytes.starts_with(&RELAY_MAGIC)
}

/// Bytes comecam com o prefixo de midia binaria?
pub fn is_binary_media(bytes: &[u8]) -> bool {
    bytes.starts_with(&MEDIA_MAGIC)
}

/// Codifica um `relay` binario.
pub fn encode_relay(
    protocol: u16,
    session: &SessionId,
    from: &DeviceId,
    seq: u64,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(RELAY_HEADER_LEN + payload.len());
    out.extend_from_slice(&RELAY_MAGIC);
    out.push(RELAY_FORMAT);
    out.push(RELAY_KIND);
    out.extend_from_slice(&protocol.to_be_bytes());
    out.extend_from_slice(session.as_bytes());
    out.extend_from_slice(from.as_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Decodifica um `relay` binario.
pub fn decode_relay(bytes: &[u8]) -> Result<RelayFrame> {
    let mut r = Reader::new(bytes);
    if r.array::<2>()? != RELAY_MAGIC {
        return Err(malformed("relay binario sem prefixo"));
    }
    let format = r.u8()?;
    if format != RELAY_FORMAT {
        return Err(malformed(&format!(
            "formato de relay binario v{format} nao suportado"
        )));
    }
    if r.u8()? != RELAY_KIND {
        return Err(malformed("tipo de relay binario desconhecido"));
    }
    Ok(RelayFrame {
        protocol: r.u16()?,
        session: SessionId::from_bytes(r.array::<16>()?),
        from: DeviceId::from_bytes(r.array::<16>()?),
        seq: r.u64()?,
        payload: r.rest().to_vec(),
    })
}

/// Codec -> byte do formato binario.
pub fn codec_to_u8(c: VideoCodec) -> u8 {
    match c {
        VideoCodec::RawBgra => 0,
        VideoCodec::Vp9 => 1,
        VideoCodec::H264 => 2,
    }
}

/// Byte do formato binario -> codec.
pub fn codec_from_u8(v: u8) -> Result<VideoCodec> {
    Ok(match v {
        0 => VideoCodec::RawBgra,
        1 => VideoCodec::Vp9,
        2 => VideoCodec::H264,
        other => return Err(malformed(&format!("codec de video desconhecido: {other}"))),
    })
}

fn media_header(kind: u8, capacity: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(capacity);
    out.extend_from_slice(&MEDIA_MAGIC);
    out.push(MEDIA_FORMAT);
    out.push(kind);
    out
}

/// Codifica mensagens de midia em binario; `None` para as demais (JSON).
pub fn encode_media(msg: &SessionMessage) -> Option<Vec<u8>> {
    match msg {
        SessionMessage::VideoChunk {
            frame_id,
            monitor_id,
            width,
            height,
            codec,
            keyframe,
            index,
            total,
            total_len,
            sha256,
            data,
        } => {
            let mut out = media_header(KIND_VIDEO_CHUNK, VIDEO_CHUNK_HEADER_LEN + data.len());
            out.extend_from_slice(&frame_id.to_be_bytes());
            out.extend_from_slice(&monitor_id.to_be_bytes());
            out.extend_from_slice(&width.to_be_bytes());
            out.extend_from_slice(&height.to_be_bytes());
            out.push(codec_to_u8(*codec));
            out.push(u8::from(*keyframe));
            out.extend_from_slice(&index.to_be_bytes());
            out.extend_from_slice(&total.to_be_bytes());
            out.extend_from_slice(&total_len.to_be_bytes());
            out.extend_from_slice(sha256);
            out.extend_from_slice(data);
            Some(out)
        }
        SessionMessage::AudioChunk {
            stream_id,
            offset,
            data,
        } => {
            let mut out = media_header(KIND_AUDIO_CHUNK, 20 + data.len());
            out.extend_from_slice(&stream_id.to_be_bytes());
            out.extend_from_slice(&offset.to_be_bytes());
            out.extend_from_slice(data);
            Some(out)
        }
        SessionMessage::FileChunk {
            transfer_id,
            offset,
            data,
        } => {
            let mut out = media_header(KIND_FILE_CHUNK, 20 + data.len());
            out.extend_from_slice(&transfer_id.to_be_bytes());
            out.extend_from_slice(&offset.to_be_bytes());
            out.extend_from_slice(data);
            Some(out)
        }
        _ => None,
    }
}

/// Decodifica uma mensagem de midia binaria.
pub fn decode_media(bytes: &[u8]) -> Result<SessionMessage> {
    let mut r = Reader::new(bytes);
    if r.array::<2>()? != MEDIA_MAGIC {
        return Err(malformed("midia binaria sem prefixo"));
    }
    let format = r.u8()?;
    if format != MEDIA_FORMAT {
        return Err(malformed(&format!(
            "formato de midia binaria v{format} nao suportado"
        )));
    }
    match r.u8()? {
        KIND_VIDEO_CHUNK => {
            let frame_id = r.u64()?;
            let monitor_id = r.u32()?;
            let width = r.u32()?;
            let height = r.u32()?;
            let codec = codec_from_u8(r.u8()?)?;
            let flags = r.u8()?;
            if flags & !1 != 0 {
                return Err(malformed("flags de video desconhecidas"));
            }
            Ok(SessionMessage::VideoChunk {
                frame_id,
                monitor_id,
                width,
                height,
                codec,
                keyframe: flags & 1 == 1,
                index: r.u32()?,
                total: r.u32()?,
                total_len: r.u64()?,
                sha256: r.array::<32>()?,
                data: r.rest().to_vec(),
            })
        }
        KIND_AUDIO_CHUNK => Ok(SessionMessage::AudioChunk {
            stream_id: r.u64()?,
            offset: r.u64()?,
            data: r.rest().to_vec(),
        }),
        KIND_FILE_CHUNK => Ok(SessionMessage::FileChunk {
            transfer_id: r.u64()?,
            offset: r.u64()?,
            data: r.rest().to_vec(),
        }),
        other => Err(malformed(&format!(
            "tipo de midia binaria desconhecido: {other}"
        ))),
    }
}

fn malformed(msg: &str) -> Error {
    Error::Malformed(msg.to_string())
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let end = self.pos + N;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| malformed("mensagem binaria truncada"))?;
        self.pos = end;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }

    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    fn rest(&mut self) -> &'a [u8] {
        let rest = &self.bytes[self.pos..];
        self.pos = self.bytes.len();
        rest
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{Envelope, MAX_CONTROL_FRAME, Message};
    use crate::session_proto::{VIDEO_CHUNK_MAX, fragment_video_frame};

    fn noise(n: usize) -> Vec<u8> {
        // pseudoaleatorio deterministico (bitstream comprimido ~ alta entropia)
        let mut x = 0x2545_f491_4f6c_dd1du64;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect()
    }

    #[test]
    fn relay_binario_ida_e_volta_e_prefixo() {
        let env = Envelope::new(Message::Relay {
            session: uuid::Uuid::new_v4(),
            from: DeviceId::random(),
            seq: 77,
            payload: noise(1000),
        });
        let bytes = env.encode().unwrap();
        assert!(is_binary_relay(&bytes));
        assert_eq!(bytes.len(), RELAY_HEADER_LEN + 1000);
        assert_eq!(Envelope::decode(&bytes).unwrap(), env);
    }

    #[test]
    fn relay_json_antigo_continua_legivel() {
        let env = Envelope::new(Message::Relay {
            session: uuid::Uuid::new_v4(),
            from: DeviceId::random(),
            seq: 1,
            payload: vec![1, 2, 3],
        });
        let json = serde_json::to_vec(&env).unwrap();
        assert_eq!(json[0], b'{');
        assert_eq!(Envelope::decode(&json).unwrap(), env);
        // outras mensagens continuam JSON
        let ping = Envelope::new(Message::Ping { nonce: 5 }).encode().unwrap();
        assert_eq!(ping[0], b'{');
    }

    #[test]
    fn relay_truncado_ou_formato_futuro_recusado() {
        let bytes = encode_relay(3, &uuid::Uuid::new_v4(), &DeviceId::random(), 9, b"x");
        assert!(decode_relay(&bytes[..RELAY_HEADER_LEN - 1]).is_err());
        let mut future = bytes.clone();
        future[2] = 9;
        let err = decode_relay(&future).unwrap_err().to_string();
        assert!(err.contains("v9"), "{err}");
    }

    #[test]
    fn midia_binaria_ida_e_volta() {
        for msg in fragment_video_frame(3, 1, 1920, 1080, VideoCodec::H264, true, &noise(70_000))
            .into_iter()
            .chain([
                SessionMessage::AudioChunk {
                    stream_id: 2,
                    offset: 4096,
                    data: noise(512),
                },
                SessionMessage::FileChunk {
                    transfer_id: 11,
                    offset: 8,
                    data: noise(300),
                },
            ])
        {
            let bytes = msg.encode().unwrap();
            assert!(is_binary_media(&bytes));
            assert_eq!(SessionMessage::decode(&bytes).unwrap(), msg);
        }
        // controle continua JSON
        let chat = SessionMessage::ChatMessage {
            sender: "a".into(),
            text: "oi".into(),
            timestamp_ms: 1,
        };
        assert_eq!(chat.encode().unwrap()[0], b'{');
    }

    #[test]
    fn midia_invalida_recusada() {
        let msg = fragment_video_frame(1, 0, 2, 2, VideoCodec::RawBgra, true, &[0; 16]).remove(0);
        let good = msg.encode().unwrap();
        let mut bad_codec = good.clone();
        bad_codec[4 + 20] = 99;
        assert!(SessionMessage::decode(&bad_codec).is_err());
        let mut bad_flags = good.clone();
        bad_flags[4 + 21] = 0x80;
        assert!(SessionMessage::decode(&bad_flags).is_err());
        assert!(SessionMessage::decode(&good[..VIDEO_CHUNK_HEADER_LEN - 1]).is_err());
        let mut bad_kind = good;
        bad_kind[3] = 42;
        assert!(SessionMessage::decode(&bad_kind).is_err());
    }

    /// Quadro H.264 tipico de 200 KB: no v2 (JSON duplo) passava de 600 KB no
    /// fio; no v3 a sobra fica abaixo de 1% e cada fragmento cabe no frame.
    #[test]
    fn overhead_binario_menor_que_um_por_cento() {
        let frame = noise(200_000);
        let session = uuid::Uuid::new_v4();
        let from = DeviceId::random();
        let mut wire = 0usize;
        let mut json_v2 = 0usize;
        for (i, chunk) in fragment_video_frame(1, 0, 1920, 1080, VideoCodec::H264, true, &frame)
            .into_iter()
            .enumerate()
        {
            let inner = chunk.encode().unwrap();
            // a cifra soma 16 bytes de tag (ChaCha20-Poly1305)
            let sealed = [inner.as_slice(), &[0u8; 16]].concat();
            let env = Envelope::new(Message::Relay {
                session,
                from,
                seq: i as u64,
                payload: sealed.clone(),
            });
            let bytes = env.encode().unwrap();
            assert!(bytes.len() <= MAX_CONTROL_FRAME, "{}", bytes.len());
            wire += bytes.len() + 4;
            json_v2 += serde_json::to_vec(&Envelope::new(Message::Relay {
                session,
                from,
                seq: i as u64,
                payload: [serde_json::to_vec(&chunk).unwrap(), vec![0u8; 16]].concat(),
            }))
            .unwrap()
            .len();
        }
        let overhead = (wire - frame.len()) as f64 / frame.len() as f64;
        eprintln!(
            "quadro de {} B: v3 {wire} B no fio ({:.2}%), JSON v2 {json_v2} B",
            frame.len(),
            overhead * 100.0
        );
        assert!(overhead < 0.01, "overhead {overhead}");
        assert!(json_v2 > frame.len() * 3, "JSON v2: {json_v2}");
        assert!(frame.len().div_ceil(VIDEO_CHUNK_MAX) <= 4);
    }
}
