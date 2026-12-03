//! Fase 6 no controlador: gravacao local, verificacao/exportacao e agenda
//! Wake-on-LAN. Tambem incluido pelo `farol-gui` (mesmo codigo, sem saida
//! no terminal nas funcoes de biblioteca).

use std::fs::File;
use std::io::{BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Context, Result, bail};
use farol_core::recording::{RecordedFrame, RecordingEnd, RecordingHeader, RecordingWriter};
use farol_core::session_proto::VideoCodec;
use serde::{Deserialize, Serialize};

/// Gravacao em andamento (`.frec`, encadeada por SHA-256 e selada no fim).
pub struct Recorder {
    path: PathBuf,
    writer: RecordingWriter<BufWriter<File>>,
    start: Instant,
    next_id: u64,
}

impl Recorder {
    /// Cria o arquivo (recusa sobrescrever) e grava o cabecalho.
    pub fn create(path: &Path, header: &RecordingHeader) -> Result<Self> {
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .with_context(|| format!("nao foi possivel criar {}", path.display()))?;
        let writer = RecordingWriter::new(BufWriter::new(file), header)?;
        Ok(Self {
            path: path.to_path_buf(),
            writer,
            start: Instant::now(),
            next_id: 0,
        })
    }

    fn t_ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }

    /// Registra a descricao de midia do host.
    pub fn media_info(&mut self, json: &str) -> Result<()> {
        let t = self.t_ms();
        Ok(self.writer.media_info(t, json)?)
    }

    /// Registra um quadro remontado.
    pub fn frame(
        &mut self,
        codec: VideoCodec,
        keyframe: bool,
        width: u32,
        height: u32,
        data: &[u8],
    ) -> Result<()> {
        let t = self.t_ms();
        let frame_id = self.next_id;
        self.next_id += 1;
        Ok(self.writer.video_frame(
            t,
            &RecordedFrame {
                codec,
                keyframe,
                width,
                height,
                frame_id,
                data: data.to_vec(),
            },
        )?)
    }

    /// Arquivo de destino.
    #[allow(dead_code)] // usado pelo farol-gui (inclui este arquivo)
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Quadros gravados ate agora.
    #[allow(dead_code)] // usado pelo farol-gui (inclui este arquivo)
    pub fn frames(&self) -> u64 {
        self.next_id
    }

    /// Fecha com o selo assinado pela identidade do controlador.
    pub fn finish(
        self,
        identity: &farol_core::crypto::Identity,
    ) -> Result<(PathBuf, RecordingEnd)> {
        let path = self.path;
        let (mut out, end) = self.writer.finish(|m| identity.sign_bytes(m))?;
        out.flush()?;
        Ok((path, end))
    }
}

/// `--verify-recording` (e `--export-h264`).
pub fn verify_recording(path: &Path, export: Option<&Path>) -> Result<()> {
    let file = File::open(path).with_context(|| format!("falha ao abrir {}", path.display()))?;
    let rec = farol_core::recording::verify(BufReader::new(file))
        .with_context(|| format!("gravacao {} invalida ou adulterada", path.display()))?;
    let h = &rec.header;
    println!("gravacao: {}", path.display());
    println!("  sessao     : {}", h.session);
    println!("  host       : {}", h.host);
    println!("  gravada por: {} (chave {})", h.recorder, h.recorder_key);
    println!("  inicio     : {} (unix ms)", h.started_at_unix_ms);
    println!("  versao     : farol {}", h.farol_version);
    println!("  midia      : {} registro(s)", rec.media_info.len());
    match &rec.end {
        Some(end) => println!(
            "  quadros    : {} ({} bytes, {} ms)",
            end.frames, end.bytes, end.duration_ms
        ),
        None => println!(
            "  quadros    : {} (gravacao interrompida: sem registro de fim)",
            rec.frames.len()
        ),
    }
    println!(
        "  integridade: cadeia SHA-256 ok; selo {}",
        if rec.sealed {
            "Ed25519 valido"
        } else {
            "AUSENTE"
        }
    );
    if let Some(out) = export {
        let file =
            File::create(out).with_context(|| format!("falha ao criar {}", out.display()))?;
        let (n, skipped) = farol_core::recording::export_h264(&rec, BufWriter::new(file))?;
        println!(
            "exportado: {n} quadro(s) H.264 (Annex B) -> {} ({skipped} de outro codec ignorado(s))",
            out.display()
        );
    }
    if !rec.sealed {
        bail!("gravacao sem selo: incompleta ou interrompida");
    }
    Ok(())
}

/// Host cadastrado para Wake-on-LAN.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WolHost {
    /// Nome local.
    pub name: String,
    /// MAC.
    pub mac: String,
    /// Destino `ip[:porta]` (padrao broadcast:9).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Agente da mesma rede que envia o pacote (proxy).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
}

/// Agenda `wol.json` no diretorio de dados do cliente.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct WolBook {
    /// Hosts.
    pub hosts: Vec<WolHost>,
}

impl WolBook {
    fn path(data_dir: &Path) -> PathBuf {
        data_dir.join("wol.json")
    }

    /// Le a agenda (vazia se nao existe).
    pub fn load(data_dir: &Path) -> Result<Self> {
        match std::fs::read_to_string(Self::path(data_dir)) {
            Ok(t) => serde_json::from_str(&t).context("wol.json invalido"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e).context("falha ao ler wol.json"),
        }
    }

    /// Grava a agenda.
    pub fn save(&self, data_dir: &Path) -> Result<()> {
        std::fs::create_dir_all(data_dir)?;
        std::fs::write(Self::path(data_dir), serde_json::to_vec_pretty(self)?)
            .context("falha ao gravar wol.json")
    }

    /// Inclui ou substitui (pelo nome), validando MAC, destino e agente.
    pub fn upsert(&mut self, host: WolHost) -> Result<()> {
        let mac: farol_core::wol::MacAddr = host.mac.parse()?;
        if let Some(t) = &host.target {
            farol_core::wol::parse_target(t)?;
        }
        if let Some(v) = &host.via {
            v.parse::<farol_core::ids::DeviceId>()
                .with_context(|| format!("--wol-via: ID invalido: {v}"))?;
        }
        let host = WolHost {
            mac: mac.to_string(),
            ..host
        };
        self.hosts.retain(|h| h.name != host.name);
        self.hosts.push(host);
        self.hosts.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(())
    }

    /// Resolve nome cadastrado ou MAC literal.
    pub fn resolve(&self, name_or_mac: &str) -> Result<WolHost> {
        if let Some(h) = self.hosts.iter().find(|h| h.name == name_or_mac) {
            return Ok(h.clone());
        }
        let mac: farol_core::wol::MacAddr = name_or_mac.parse().with_context(|| {
            format!("{name_or_mac}: nem host cadastrado (--wol-list) nem MAC valido")
        })?;
        Ok(WolHost {
            name: mac.to_string(),
            mac: mac.to_string(),
            target: None,
            via: None,
        })
    }
}

/// Envio local (o controlador esta na mesma rede do alvo). Devolve os bytes
/// enviados, o MAC normalizado e o destino.
pub fn wake_local(host: &WolHost) -> Result<(usize, String, std::net::SocketAddr)> {
    let mac: farol_core::wol::MacAddr = host.mac.parse()?;
    let target = match &host.target {
        Some(t) => farol_core::wol::parse_target(t)?,
        None => farol_core::wol::DEFAULT_TARGET,
    };
    let n = farol_net::wol::send(mac, target)?;
    Ok((n, mac.to_string(), target))
}

impl WolBook {
    /// Remove pelo nome; devolve se existia.
    #[allow(dead_code)] // usado pelo farol-gui (inclui este arquivo)
    pub fn remove(&mut self, name: &str) -> bool {
        let before = self.hosts.len();
        self.hosts.retain(|h| h.name != name);
        before != self.hosts.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agenda_wol_valida_resolve_e_persiste() {
        let dir = std::env::temp_dir().join(format!("farol-wolbook-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut book = WolBook::load(&dir).unwrap();
        assert!(book.hosts.is_empty());
        book.upsert(WolHost {
            name: "pc-sala".into(),
            mac: "aa-bb-cc-dd-ee-f0".into(),
            target: Some("192.168.0.255".into()),
            via: None,
        })
        .unwrap();
        assert!(
            book.upsert(WolHost {
                name: "x".into(),
                mac: "nao-e-mac".into(),
                target: None,
                via: None,
            })
            .is_err()
        );
        book.save(&dir).unwrap();
        let book = WolBook::load(&dir).unwrap();
        let h = book.resolve("pc-sala").unwrap();
        assert_eq!(h.mac, "AA:BB:CC:DD:EE:F0");
        assert_eq!(book.resolve("02:00:00:00:00:01").unwrap().target, None);
        assert!(book.resolve("desconhecido").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
