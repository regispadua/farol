//! Pipeline de video do host: captura (farol-capture) -> codec (farol-codec).
//!
//! Roda numa thread do SO (captura e codificacao bloqueiam) e entrega eventos
//! por um canal limitado: se a rede atrasar, a captura espera (contrapressao).
//! A cifra E2E e o envio ficam no lado assincrono (`main.rs`), sem mudanca.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use farol_capture::{Backend, CaptureOptions, Frame};
use farol_codec::{EncodedFrame, EncoderSettings};
use farol_core::ids::SessionId;
use farol_core::session_proto::{SessionMessage, VideoCodec};
use tokio::sync::mpsc;

/// Configuracao de midia do agente (flags de linha de comando).
#[derive(Clone, Debug)]
pub struct MediaSettings {
    /// Backend de captura pedido.
    pub capture: Backend,
    /// Monitor.
    pub monitor: u32,
    /// Binario OpenH264 da Cisco (opcional).
    pub openh264_library: Option<PathBuf>,
}

static SETTINGS: OnceLock<MediaSettings> = OnceLock::new();

/// Registra a configuracao (uma vez, no inicio).
pub fn configure(settings: MediaSettings) {
    let _ = SETTINGS.set(settings);
}

fn settings() -> MediaSettings {
    SETTINGS.get().cloned().unwrap_or(MediaSettings {
        capture: Backend::Auto,
        monitor: 0,
        openh264_library: None,
    })
}

/// Evento do pipeline.
pub enum MediaEvent {
    /// O que foi aberto (enviar ao controlador antes dos quadros).
    Info(SessionMessage),
    /// Quadro codificado.
    Frame(EncodedFrame),
    /// Falha que encerra o pipeline.
    Error(String),
}

/// Pedido de video vindo do `QualityConfig`.
#[derive(Clone, Copy, Debug)]
pub struct VideoRequest {
    /// Codec pedido.
    pub codec: VideoCodec,
    /// FPS maximo (1..=60).
    pub max_fps: u8,
    /// Taxa alvo.
    pub bitrate_kbps: u32,
    /// Quadros (0 = continuo).
    pub frames: u32,
}

/// Duracao maxima do modo continuo (`frames = 0`): o controlador renova
/// reenviando `QualityConfig`. Evita transmitir para um controlador que sumiu.
pub const CONTINUOUS_LEASE: Duration = Duration::from_secs(60);

/// Geracao do pipeline por sessao: um `QualityConfig` novo encerra o anterior.
fn generations() -> &'static Mutex<std::collections::HashMap<SessionId, Arc<AtomicU64>>> {
    static G: OnceLock<Mutex<std::collections::HashMap<SessionId, Arc<AtomicU64>>>> =
        OnceLock::new();
    G.get_or_init(Default::default)
}

/// Token que fica invalido quando outro pipeline da mesma sessao comeca
/// (ou quando a sessao termina, via [`stop`]).
#[derive(Clone)]
pub struct Generation {
    counter: Arc<AtomicU64>,
    mine: u64,
}

impl Generation {
    /// Ainda e o pipeline vigente?
    pub fn current(&self) -> bool {
        self.counter.load(Ordering::SeqCst) == self.mine
    }
}

/// Inicia uma nova geracao para a sessao.
pub fn begin(session: SessionId) -> Generation {
    let counter = generations()
        .lock()
        .expect("mutex de geracoes")
        .entry(session)
        .or_default()
        .clone();
    let mine = counter.fetch_add(1, Ordering::SeqCst) + 1;
    Generation { counter, mine }
}

/// Encerra o pipeline da sessao (fim de sessao).
pub fn stop(session: SessionId) {
    if let Some(c) = generations()
        .lock()
        .expect("mutex de geracoes")
        .remove(&session)
    {
        c.fetch_add(1, Ordering::SeqCst);
    }
}

/// Inicia captura + codificacao numa thread dedicada.
pub fn start(
    req: VideoRequest,
    headless: bool,
    generation: Generation,
) -> mpsc::Receiver<MediaEvent> {
    let (tx, rx) = mpsc::channel(2);
    let cfg = settings();
    std::thread::Builder::new()
        .name("farol-video".into())
        .spawn(move || run(req, headless, cfg, generation, tx))
        .expect("thread de video");
    rx
}

fn run(
    req: VideoRequest,
    headless: bool,
    cfg: MediaSettings,
    generation: Generation,
    tx: mpsc::Sender<MediaEvent>,
) {
    let options = CaptureOptions {
        backend: if headless {
            Backend::Synthetic
        } else {
            cfg.capture
        },
        monitor: cfg.monitor,
        ..CaptureOptions::default()
    };
    let opened = match farol_capture::open(&options) {
        Ok(o) => o,
        Err(e) => {
            let _ = tx.blocking_send(MediaEvent::Error(format!("captura: {e:#}")));
            return;
        }
    };
    let mut capturer = opened.capturer;
    let fps = req.max_fps.clamp(1, 60);
    let selection = farol_codec::select_encoder(
        req.codec,
        &EncoderSettings {
            bitrate_kbps: req.bitrate_kbps,
            max_fps: fps,
            openh264_library: cfg.openh264_library.clone(),
            ..EncoderSettings::default()
        },
    );
    let mut encoder = selection.encoder;
    let info = SessionMessage::MediaInfo {
        capture: capturer.describe(),
        capture_notes: opened.notes,
        encoder: encoder.describe(),
        codec: encoder.codec(),
        fallback: selection.fallback,
    };
    if tx.blocking_send(MediaEvent::Info(info)).is_err() {
        return;
    }

    let interval = Duration::from_secs_f64(1.0 / f64::from(fps));
    let mut last: Option<Frame> = None;
    let mut sent = 0u32;
    let mut next = Instant::now();
    let started = Instant::now();
    while generation.current() && !tx.is_closed() {
        if req.frames > 0 && sent >= req.frames {
            break;
        }
        if req.frames == 0 && started.elapsed() > CONTINUOUS_LEASE {
            break;
        }
        match capturer.capture(interval) {
            Ok(Some(f)) => last = Some(f),
            Ok(None) => {}
            Err(e) => {
                let _ = tx.blocking_send(MediaEvent::Error(format!("captura: {e:#}")));
                return;
            }
        }
        // tela parada: reenvia o ultimo quadro (no H.264 vira um P minusculo)
        let Some(frame) = last.as_ref() else {
            if started.elapsed() > Duration::from_secs(5) {
                let _ = tx.blocking_send(MediaEvent::Error(
                    "captura: nenhum quadro em 5 s".to_string(),
                ));
                return;
            }
            continue;
        };
        match encoder.encode(frame.width, frame.height, &frame.bgra) {
            Ok(Some(encoded)) => {
                if tx.blocking_send(MediaEvent::Frame(encoded)).is_err() {
                    return;
                }
                sent += 1;
            }
            Ok(None) => {} // encoder pulou (acima do orcamento de taxa)
            Err(e) => {
                let _ = tx.blocking_send(MediaEvent::Error(format!("codec: {e:#}")));
                return;
            }
        }
        next += interval;
        let now = Instant::now();
        if next > now {
            std::thread::sleep(next - now);
        } else {
            next = now;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collect(mut rx: mpsc::Receiver<MediaEvent>) -> (Option<SessionMessage>, Vec<EncodedFrame>) {
        let mut info = None;
        let mut frames = Vec::new();
        while let Some(ev) = rx.blocking_recv() {
            match ev {
                MediaEvent::Info(m) => info = Some(m),
                MediaEvent::Frame(f) => frames.push(f),
                MediaEvent::Error(e) => panic!("erro no pipeline: {e}"),
            }
        }
        (info, frames)
    }

    #[test]
    fn pipeline_headless_entrega_n_quadros_h264_decodificaveis() {
        let session = farol_core::ids::new_session_id();
        let rx = start(
            VideoRequest {
                codec: VideoCodec::H264,
                max_fps: 60,
                bitrate_kbps: 20_000,
                frames: 4,
            },
            true,
            begin(session),
        );
        let (info, frames) = collect(rx);
        let Some(SessionMessage::MediaInfo {
            capture,
            codec,
            fallback,
            ..
        }) = info
        else {
            panic!("sem MediaInfo");
        };
        assert!(capture.contains("sintetica"), "{capture}");
        assert_eq!(codec, VideoCodec::H264);
        assert!(fallback.is_none());
        assert_eq!(frames.len(), 4);
        assert!(frames[0].keyframe);
        let mut dec = farol_codec::SessionDecoder::new(None);
        for f in &frames {
            dec.decode(f.codec, f.width, f.height, f.keyframe, &f.data)
                .unwrap()
                .expect("imagem");
        }
    }

    #[test]
    fn nova_geracao_encerra_pipeline_continuo() {
        let session = farol_core::ids::new_session_id();
        let mut rx = start(
            VideoRequest {
                codec: VideoCodec::RawBgra,
                max_fps: 60,
                bitrate_kbps: 1000,
                frames: 0,
            },
            true,
            begin(session),
        );
        let mut got = 0;
        while let Some(ev) = rx.blocking_recv() {
            if let MediaEvent::Frame(_) = ev {
                got += 1;
                if got == 3 {
                    stop(session);
                }
            }
        }
        assert!(got >= 3, "continuo ate o stop: {got}");
    }
}
