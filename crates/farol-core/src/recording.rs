//! Gravacao local da sessao (`.frec`) com cadeia de hash e assinatura.
//!
//! ```text
//! "FAROLREC" | formato u16 (=1)
//! registro*  = tipo u8 | t_ms u64 | len u32 | dados[len] | elo[32]
//! elo_i      = SHA-256("farol-rec-v1\0" || elo_{i-1} || tipo || t_ms || len || dados)
//!              (elo_0 anterior = 32 zeros)
//! selo final = tipo 0xFF | assinatura Ed25519[64] sobre
//!              "farol-rec-sig-v1\0" || elo do registro de fim
//! ```
//!
//! Tipos: 1 cabecalho (JSON, primeiro registro), 2 info de midia (JSON),
//! 3 quadro de video (`codec u8 | keyframe u8 | largura u32 | altura u32 |
//! frame_id u64 | bitstream`), 0xFE fim (JSON com totais).
//!
//! A cadeia detecta alteracao, remocao, reordenacao e truncamento; a
//! assinatura (chave do dispositivo que gravou, publicada no cabecalho) prova
//! a origem. Quem tem a chave privada pode gerar outro arquivo valido: a
//! assinatura nao prova que o conteudo e verdadeiro, so que nao mudou depois.

use std::io::{Read, Write};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::crypto::{PublicKey, SIGNATURE_LEN, SignatureBytes};
use crate::error::{Error, Result};
use crate::session_proto::VideoCodec;

/// Prefixo do arquivo.
pub const MAGIC: &[u8; 8] = b"FAROLREC";
/// Versao do formato.
pub const FORMAT: u16 = 1;
const KIND_HEADER: u8 = 1;
const KIND_MEDIA_INFO: u8 = 2;
const KIND_VIDEO: u8 = 3;
const KIND_END: u8 = 0xFE;
const KIND_SEAL: u8 = 0xFF;
/// Maior registro aceito na leitura (protege a memoria).
pub const MAX_RECORD: usize = 64 * 1024 * 1024;

/// Metadados gravados no primeiro registro.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordingHeader {
    /// Sessao.
    pub session: String,
    /// Dispositivo que gravou (controlador).
    pub recorder: String,
    /// Chave publica Ed25519 (hex) de quem gravou; confere o selo.
    pub recorder_key: String,
    /// Host gravado.
    pub host: String,
    /// Inicio (Unix, ms).
    pub started_at_unix_ms: u64,
    /// Versao do Farol que gravou.
    pub farol_version: String,
}

/// Quadro gravado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedFrame {
    /// Codec do bitstream.
    pub codec: VideoCodec,
    /// Keyframe?
    pub keyframe: bool,
    /// Largura.
    pub width: u32,
    /// Altura.
    pub height: u32,
    /// ID do quadro no host.
    pub frame_id: u64,
    /// Bitstream (Annex B no H.264; BGRA no bruto).
    pub data: Vec<u8>,
}

/// Totais gravados no registro de fim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordingEnd {
    /// Quadros.
    pub frames: u64,
    /// Bytes de bitstream.
    pub bytes: u64,
    /// Duracao (ms).
    pub duration_ms: u64,
}

fn link(prev: &[u8; 32], kind: u8, t_ms: u64, data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"farol-rec-v1\0");
    h.update(prev);
    h.update([kind]);
    h.update(t_ms.to_be_bytes());
    h.update((data.len() as u32).to_be_bytes());
    h.update(data);
    h.finalize().into()
}

fn seal_message(last: &[u8; 32]) -> Vec<u8> {
    [b"farol-rec-sig-v1\0".as_slice(), last].concat()
}

/// Escreve uma gravacao.
pub struct RecordingWriter<W: Write> {
    out: W,
    prev: [u8; 32],
    frames: u64,
    bytes: u64,
    last_t: u64,
}

impl<W: Write> RecordingWriter<W> {
    /// Escreve prefixo e cabecalho.
    pub fn new(mut out: W, header: &RecordingHeader) -> Result<Self> {
        out.write_all(MAGIC).map_err(io)?;
        out.write_all(&FORMAT.to_be_bytes()).map_err(io)?;
        let mut w = Self {
            out,
            prev: [0; 32],
            frames: 0,
            bytes: 0,
            last_t: 0,
        };
        w.record(KIND_HEADER, 0, &serde_json::to_vec(header)?)?;
        Ok(w)
    }

    fn record(&mut self, kind: u8, t_ms: u64, data: &[u8]) -> Result<()> {
        if data.len() > MAX_RECORD {
            return Err(Error::Malformed(
                "registro de gravacao grande demais".into(),
            ));
        }
        let l = link(&self.prev, kind, t_ms, data);
        self.out.write_all(&[kind]).map_err(io)?;
        self.out.write_all(&t_ms.to_be_bytes()).map_err(io)?;
        self.out
            .write_all(&(data.len() as u32).to_be_bytes())
            .map_err(io)?;
        self.out.write_all(data).map_err(io)?;
        self.out.write_all(&l).map_err(io)?;
        self.prev = l;
        self.last_t = self.last_t.max(t_ms);
        Ok(())
    }

    /// Registra a descricao de midia recebida do host (JSON livre).
    pub fn media_info(&mut self, t_ms: u64, json: &str) -> Result<()> {
        self.record(KIND_MEDIA_INFO, t_ms, json.as_bytes())
    }

    /// Registra um quadro.
    pub fn video_frame(&mut self, t_ms: u64, f: &RecordedFrame) -> Result<()> {
        let mut data = Vec::with_capacity(18 + f.data.len());
        data.push(crate::wire::codec_to_u8(f.codec));
        data.push(u8::from(f.keyframe));
        data.extend_from_slice(&f.width.to_be_bytes());
        data.extend_from_slice(&f.height.to_be_bytes());
        data.extend_from_slice(&f.frame_id.to_be_bytes());
        data.extend_from_slice(&f.data);
        self.record(KIND_VIDEO, t_ms, &data)?;
        self.frames += 1;
        self.bytes += f.data.len() as u64;
        Ok(())
    }

    /// Fecha com totais e selo assinado; devolve o escritor e os totais.
    pub fn finish(
        mut self,
        sign: impl FnOnce(&[u8]) -> SignatureBytes,
    ) -> Result<(W, RecordingEnd)> {
        let end = RecordingEnd {
            frames: self.frames,
            bytes: self.bytes,
            duration_ms: self.last_t,
        };
        self.record(KIND_END, self.last_t, &serde_json::to_vec(&end)?)?;
        let sig = sign(&seal_message(&self.prev));
        self.out.write_all(&[KIND_SEAL]).map_err(io)?;
        self.out.write_all(&sig.0).map_err(io)?;
        self.out.flush().map_err(io)?;
        Ok((self.out, end))
    }
}

/// Resultado da verificacao.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// Cabecalho.
    pub header: RecordingHeader,
    /// Quadros.
    pub frames: Vec<RecordedFrame>,
    /// Instante (ms) de cada quadro.
    pub times_ms: Vec<u64>,
    /// Infos de midia registradas.
    pub media_info: Vec<String>,
    /// Totais do registro de fim (`None` = gravacao interrompida).
    pub end: Option<RecordingEnd>,
    /// Selo presente e valido para `header.recorder_key`.
    pub sealed: bool,
}

/// Le e verifica a cadeia inteira. Alteracao/reordenacao/remocao = erro;
/// truncamento sem fim/selo = `end: None`, `sealed: false`.
pub fn verify<R: Read>(mut input: R) -> Result<Verified> {
    let mut magic = [0u8; 8];
    input
        .read_exact(&mut magic)
        .map_err(|_| bad("arquivo curto"))?;
    if &magic != MAGIC {
        return Err(bad("nao e uma gravacao do Farol"));
    }
    let mut fmt = [0u8; 2];
    input
        .read_exact(&mut fmt)
        .map_err(|_| bad("arquivo curto"))?;
    if u16::from_be_bytes(fmt) != FORMAT {
        return Err(bad(&format!(
            "formato de gravacao v{} nao suportado",
            u16::from_be_bytes(fmt)
        )));
    }
    let mut prev = [0u8; 32];
    let mut header: Option<RecordingHeader> = None;
    let mut out = Verified {
        header: RecordingHeader {
            session: String::new(),
            recorder: String::new(),
            recorder_key: String::new(),
            host: String::new(),
            started_at_unix_ms: 0,
            farol_version: String::new(),
        },
        frames: Vec::new(),
        times_ms: Vec::new(),
        media_info: Vec::new(),
        end: None,
        sealed: false,
    };
    let mut index = 0usize;
    loop {
        let mut kind = [0u8; 1];
        match input.read(&mut kind) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) => return Err(io(e)),
        }
        if kind[0] == KIND_SEAL {
            if out.end.is_none() {
                return Err(bad("selo antes do registro de fim"));
            }
            let mut sig = [0u8; SIGNATURE_LEN];
            input
                .read_exact(&mut sig)
                .map_err(|_| bad("selo truncado"))?;
            let key_hex = &header.as_ref().expect("cabecalho lido").recorder_key;
            let key =
                PublicKey::from_hex(key_hex).map_err(|_| bad("chave do cabecalho invalida"))?;
            key.verify(&seal_message(&prev), &SignatureBytes(sig).to_signature())
                .map_err(|_| bad("assinatura do selo invalida"))?;
            out.sealed = true;
            let mut extra = [0u8; 1];
            if input.read(&mut extra).map_err(io)? != 0 {
                return Err(bad("dados depois do selo"));
            }
            break;
        }
        if out.end.is_some() {
            return Err(bad("registro depois do fim"));
        }
        let mut fixed = [0u8; 12];
        if input.read_exact(&mut fixed).is_err() {
            break; // truncado no meio do registro: para aqui
        }
        let t_ms = u64::from_be_bytes(fixed[..8].try_into().expect("8 bytes"));
        let len = u32::from_be_bytes(fixed[8..].try_into().expect("4 bytes")) as usize;
        if len > MAX_RECORD {
            return Err(bad("registro grande demais"));
        }
        let mut data = vec![0u8; len];
        let mut stored = [0u8; 32];
        if input.read_exact(&mut data).is_err() || input.read_exact(&mut stored).is_err() {
            break;
        }
        let expected = link(&prev, kind[0], t_ms, &data);
        if expected != stored {
            return Err(bad(&format!(
                "cadeia de hash quebrada no registro {index} (alterado, removido ou fora de ordem)"
            )));
        }
        prev = expected;
        match (index, kind[0]) {
            (0, KIND_HEADER) => {
                let h: RecordingHeader = serde_json::from_slice(&data)?;
                out.header = h.clone();
                header = Some(h);
            }
            (0, _) | (_, KIND_HEADER) => return Err(bad("cabecalho ausente ou repetido")),
            (_, KIND_MEDIA_INFO) => out
                .media_info
                .push(String::from_utf8_lossy(&data).into_owned()),
            (_, KIND_VIDEO) => {
                if data.len() < 18 {
                    return Err(bad("quadro gravado curto"));
                }
                out.frames.push(RecordedFrame {
                    codec: crate::wire::codec_from_u8(data[0])?,
                    keyframe: data[1] == 1,
                    width: u32::from_be_bytes(data[2..6].try_into().expect("4")),
                    height: u32::from_be_bytes(data[6..10].try_into().expect("4")),
                    frame_id: u64::from_be_bytes(data[10..18].try_into().expect("8")),
                    data: data[18..].to_vec(),
                });
                out.times_ms.push(t_ms);
            }
            (_, KIND_END) => {
                let end: RecordingEnd = serde_json::from_slice(&data)?;
                if end.frames != out.frames.len() as u64 {
                    return Err(bad("total de quadros do fim nao confere"));
                }
                out.end = Some(end);
            }
            (_, other) => return Err(bad(&format!("tipo de registro desconhecido: {other}"))),
        }
        index += 1;
    }
    if header.is_none() {
        return Err(bad("gravacao sem cabecalho"));
    }
    Ok(out)
}

/// Exporta os quadros H.264 como fluxo Annex B (`.h264`, toca em ffplay/VLC).
/// Devolve (quadros exportados, quadros ignorados por outro codec).
pub fn export_h264<W: Write>(rec: &Verified, mut out: W) -> Result<(u64, u64)> {
    let (mut n, mut skipped) = (0, 0);
    for f in &rec.frames {
        if f.codec == VideoCodec::H264 {
            out.write_all(&f.data).map_err(io)?;
            n += 1;
        } else {
            skipped += 1;
        }
    }
    out.flush().map_err(io)?;
    Ok((n, skipped))
}

fn bad(msg: &str) -> Error {
    Error::Malformed(format!("gravacao: {msg}"))
}

fn io(e: std::io::Error) -> Error {
    Error::Malformed(format!("gravacao: E/S: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Identity;

    fn sample(id: &Identity, frames: u64) -> Vec<u8> {
        let header = RecordingHeader {
            session: "s".into(),
            recorder: id.public_key().device_id().to_string(),
            recorder_key: crate::access::hex_lower(&id.public_key().to_bytes()),
            host: "HOST".into(),
            started_at_unix_ms: 1_700_000_000_000,
            farol_version: "0.1.0".into(),
        };
        let mut w = RecordingWriter::new(Vec::new(), &header).unwrap();
        w.media_info(1, r#"{"codec":"h264"}"#).unwrap();
        for i in 0..frames {
            w.video_frame(
                10 * i,
                &RecordedFrame {
                    codec: VideoCodec::H264,
                    keyframe: i == 0,
                    width: 64,
                    height: 48,
                    frame_id: i,
                    data: vec![0, 0, 0, 1, 0x65, i as u8, 7, 7],
                },
            )
            .unwrap();
        }
        let (bytes, end) = w.finish(|m| id.sign_bytes(m)).unwrap();
        assert_eq!(end.frames, frames);
        bytes
    }

    #[test]
    fn gravacao_ida_e_volta_selada() {
        let id = Identity::generate();
        let bytes = sample(&id, 5);
        let v = verify(bytes.as_slice()).unwrap();
        assert!(v.sealed);
        assert_eq!(v.frames.len(), 5);
        assert_eq!(v.end.as_ref().unwrap().duration_ms, 40);
        assert_eq!(v.media_info, vec![r#"{"codec":"h264"}"#.to_string()]);
        assert_eq!(v.header.host, "HOST");
        let mut h264 = Vec::new();
        assert_eq!(export_h264(&v, &mut h264).unwrap(), (5, 0));
        assert_eq!(h264.len(), 5 * 8);
    }

    #[test]
    fn alteracao_de_um_byte_e_detectada() {
        let id = Identity::generate();
        let bytes = sample(&id, 3);
        // altera um byte em cada posicao relevante: todos devem falhar
        for pos in [12, 40, bytes.len() / 2, bytes.len() - 70, bytes.len() - 1] {
            let mut t = bytes.clone();
            t[pos] ^= 0x01;
            assert!(verify(t.as_slice()).is_err(), "byte {pos} alterado passou");
        }
    }

    #[test]
    fn truncamento_vira_incompleta_sem_selo() {
        let id = Identity::generate();
        let bytes = sample(&id, 4);
        let cut = &bytes[..bytes.len() - 200];
        let v = verify(cut).unwrap();
        assert!(!v.sealed);
        assert!(v.end.is_none());
        assert!(v.frames.len() < 4);
    }

    #[test]
    fn selo_de_outra_chave_recusado() {
        let id = Identity::generate();
        let other = Identity::generate();
        let header = RecordingHeader {
            session: "s".into(),
            recorder: "x".into(),
            recorder_key: crate::access::hex_lower(&id.public_key().to_bytes()),
            host: "h".into(),
            started_at_unix_ms: 0,
            farol_version: "0".into(),
        };
        let w = RecordingWriter::new(Vec::new(), &header).unwrap();
        let (bytes, _) = w.finish(|m| other.sign_bytes(m)).unwrap();
        let err = verify(bytes.as_slice()).unwrap_err().to_string();
        assert!(err.contains("assinatura"), "{err}");
    }
}
