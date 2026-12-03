//! Pipeline de video do host: captura (farol-capture) -> codec (farol-codec).
//!
//! Roda numa thread do SO (captura e codificacao bloqueiam) e entrega eventos
//! por um canal limitado: se a rede atrasar, a captura espera (contrapressao).
//! A cifra E2E e o envio ficam no lado assincrono (`main.rs`), sem mudanca.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use farol_capture::{Backend, CaptureOptions, Frame, MonitorDesc};
use farol_codec::{EncodedFrame, EncoderSettings};
use farol_core::ids::SessionId;
use farol_core::session_proto::{MonitorInfo, SessionMessage, VideoCodec};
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
    /// Monitores do host e o escolhido (antes do `Info`).
    Monitors {
        /// Lista para o controlador.
        list: Vec<MonitorInfo>,
        /// Monitor capturado.
        active: u32,
        /// Descricao do capturado (posicao na area de trabalho).
        desc: Option<MonitorDesc>,
    },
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
    /// Monitor pedido (`None` = `--monitor` do agente).
    pub monitor: Option<u32>,
}

/// Escolhe o monitor: o pedido, se existe; senao o padrao do agente (com aviso).
pub fn resolve_monitor(
    requested: Option<u32>,
    default: u32,
    list: &[MonitorDesc],
) -> (u32, Option<String>) {
    match requested {
        None => (default, None),
        Some(m) if list.is_empty() || list.iter().any(|d| d.index == m) => (m, None),
        Some(m) => (
            default,
            Some(format!(
                "monitor {m} nao existe no host ({} disponivel(is)); usando {default}",
                list.len()
            )),
        ),
    }
}

/// Monitores atuais (para o pedido `MonitorList` do controlador).
pub fn monitor_list(headless: bool) -> Vec<MonitorInfo> {
    let backend = if headless {
        Backend::Synthetic
    } else {
        settings().capture
    };
    farol_capture::list_monitors(backend, CaptureOptions::default().synthetic_size)
        .map(|l| l.iter().map(monitor_info).collect())
        .unwrap_or_default()
}

/// Converte para o formato do protocolo.
pub fn monitor_info(d: &MonitorDesc) -> MonitorInfo {
    MonitorInfo {
        id: d.index,
        name: d.name.clone(),
        width: d.width,
        height: d.height,
        primary: d.primary,
        x: d.x,
        y: d.y,
    }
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

/// Tamanho do ultimo quadro enviado por sessao: a entrada do controlador
/// chega em pixels desse quadro (que pode ter sido reduzido).
fn frame_sizes() -> &'static Mutex<std::collections::HashMap<SessionId, (u32, u32)>> {
    static S: OnceLock<Mutex<std::collections::HashMap<SessionId, (u32, u32)>>> = OnceLock::new();
    S.get_or_init(Default::default)
}

fn active_monitors() -> &'static Mutex<std::collections::HashMap<SessionId, MonitorDesc>> {
    static M: OnceLock<Mutex<std::collections::HashMap<SessionId, MonitorDesc>>> = OnceLock::new();
    M.get_or_init(Default::default)
}

/// Registra o monitor capturado na sessao (a entrada vai para ele).
pub fn note_monitor(session: SessionId, desc: Option<MonitorDesc>) {
    let mut m = active_monitors().lock().expect("mutex de monitores");
    match desc {
        Some(d) => {
            m.insert(session, d);
        }
        None => {
            m.remove(&session);
        }
    }
}

/// Monitor capturado na sessao.
pub fn active_monitor(session: SessionId) -> Option<MonitorDesc> {
    active_monitors()
        .lock()
        .expect("mutex de monitores")
        .get(&session)
        .cloned()
}

/// Registra o tamanho do quadro enviado.
pub fn note_frame_size(session: SessionId, width: u32, height: u32) {
    frame_sizes()
        .lock()
        .expect("mutex de tamanhos")
        .insert(session, (width, height));
}

/// Tamanho do ultimo quadro enviado a sessao.
pub fn frame_size(session: SessionId) -> Option<(u32, u32)> {
    frame_sizes()
        .lock()
        .expect("mutex de tamanhos")
        .get(&session)
        .copied()
}

/// Pixel do quadro -> coordenada da tela do host (proporcional; vale para
/// quadro reduzido e para escala de DPI, ja que o quadro cobre o monitor).
pub fn frame_to_screen(x: i32, y: i32, frame: (u32, u32), screen: (i32, i32)) -> (i32, i32) {
    let (fw, fh) = (i64::from(frame.0.max(1)), i64::from(frame.1.max(1)));
    let (sw, sh) = (i64::from(screen.0.max(1)), i64::from(screen.1.max(1)));
    let x = (i64::from(x).clamp(0, fw - 1) * sw / fw).clamp(0, sw - 1);
    let y = (i64::from(y).clamp(0, fh - 1) * sh / fh).clamp(0, sh - 1);
    (x as i32, y as i32)
}

/// Encerra o pipeline da sessao (fim de sessao).
pub fn stop(session: SessionId) {
    note_monitor(session, None);
    frame_sizes()
        .lock()
        .expect("mutex de tamanhos")
        .remove(&session);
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
    let backend = if headless {
        Backend::Synthetic
    } else {
        cfg.capture
    };
    let synthetic_size = CaptureOptions::default().synthetic_size;
    let mut extra_notes = Vec::new();
    let monitors = match farol_capture::list_monitors(backend, synthetic_size) {
        Ok(l) => l,
        Err(e) => {
            extra_notes.push(format!("lista de monitores: {e:#}"));
            Vec::new()
        }
    };
    let (monitor, note) = resolve_monitor(req.monitor, cfg.monitor, &monitors);
    extra_notes.extend(note);
    let event = MediaEvent::Monitors {
        list: monitors.iter().map(monitor_info).collect(),
        active: monitor,
        desc: monitors.iter().find(|d| d.index == monitor).cloned(),
    };
    if tx.blocking_send(event).is_err() {
        return;
    }
    let options = CaptureOptions {
        backend,
        monitor,
        synthetic_size,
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
        capture_notes: opened.notes.into_iter().chain(extra_notes).collect(),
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

    #[test]
    fn entrada_do_quadro_para_a_tela() {
        // mesmo tamanho: identidade
        assert_eq!(
            frame_to_screen(100, 50, (1920, 1080), (1920, 1080)),
            (100, 50)
        );
        // quadro bruto reduzido 4x
        assert_eq!(
            frame_to_screen(240, 135, (480, 270), (1920, 1080)),
            (960, 540)
        );
        // DPI 150%: tela logica menor que o quadro fisico
        assert_eq!(
            frame_to_screen(1920, 1080, (2880, 1620), (1920, 1080)),
            (1280, 720)
        );
        // fora do quadro e limitado a borda
        assert_eq!(
            frame_to_screen(-5, 99_999, (100, 100), (200, 200)),
            (0, 198)
        );
        let s = farol_core::ids::new_session_id();
        assert_eq!(frame_size(s), None);
        note_frame_size(s, 640, 360);
        assert_eq!(frame_size(s), Some((640, 360)));
        stop(s);
        assert_eq!(frame_size(s), None);
    }

    fn collect(mut rx: mpsc::Receiver<MediaEvent>) -> (Option<SessionMessage>, Vec<EncodedFrame>) {
        let mut info = None;
        let mut frames = Vec::new();
        while let Some(ev) = rx.blocking_recv() {
            match ev {
                MediaEvent::Info(m) => info = Some(m),
                MediaEvent::Frame(f) => frames.push(f),
                MediaEvent::Error(e) => panic!("erro no pipeline: {e}"),
                MediaEvent::Monitors { .. } => {}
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
                monitor: None,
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
    fn monitor_pedido_e_resolvido_e_anunciado() {
        let list = farol_capture::synthetic_monitors((1280, 720));
        assert_eq!(resolve_monitor(None, 0, &list), (0, None));
        assert_eq!(resolve_monitor(Some(1), 0, &list), (1, None));
        let (m, note) = resolve_monitor(Some(7), 0, &list);
        assert_eq!(m, 0);
        assert!(note.unwrap().contains("monitor 7 nao existe"));
        // sem lista (Linux): confia no pedido
        assert_eq!(resolve_monitor(Some(2), 0, &[]), (2, None));
        assert_eq!(monitor_info(&list[1]).x, 1280);

        let session = farol_core::ids::new_session_id();
        let mut rx = start(
            VideoRequest {
                codec: VideoCodec::H264,
                max_fps: 60,
                bitrate_kbps: 8000,
                frames: 1,
                monitor: Some(1),
            },
            true,
            begin(session),
        );
        let mut seen_list = false;
        let mut size = None;
        while let Some(ev) = rx.blocking_recv() {
            match ev {
                MediaEvent::Monitors { list, active, desc } => {
                    assert_eq!(list.len(), 2);
                    assert_eq!(active, 1);
                    assert_eq!(desc.unwrap().width, 1024);
                    seen_list = true;
                }
                MediaEvent::Frame(f) => size = Some((f.width, f.height)),
                MediaEvent::Error(e) => panic!("{e}"),
                MediaEvent::Info(_) => assert!(seen_list, "lista antes do MediaInfo"),
            }
        }
        assert_eq!(size, Some((1024, 768)));
        note_monitor(session, Some(list[1].clone()));
        assert_eq!(active_monitor(session).unwrap().index, 1);
        stop(session);
        assert!(active_monitor(session).is_none());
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
                monitor: None,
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
