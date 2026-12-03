//! Estado da GUI do controlador, sem egui: formulario de conexao, validacao
//! e maquina de telas dirigida pelos eventos do motor. Testado em unidade.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use farol_core::ids::DeviceId;
use farol_core::protocol::Permissions;
use farol_core::session_proto::{MonitorInfo, SharedFile, VideoCodec};

use crate::engine::{ConnectParams, EngineEvent, PathKind, RecordingEvent, TransferEvent};
use crate::recents::Recent;

/// Campos da tela inicial (texto livre ate validar).
#[derive(Debug, Clone, PartialEq)]
pub struct ConnectForm {
    /// Servidor `ip:porta`.
    pub server: String,
    /// ID do host.
    pub target: String,
    /// CA do QUIC (PEM).
    pub quic_ca: String,
    /// Nome no certificado QUIC.
    pub quic_name: String,
    /// Aceitar servidor sem verificacao de certificado (TOFU).
    pub insecure: bool,
    /// Fallback WSS `host[:porta]`.
    pub wss: String,
    /// CA do WSS.
    pub wss_ca: String,
    /// Nome no certificado WSS.
    pub wss_name: String,
    /// Forcar WSS.
    pub force_wss: bool,
    /// Sem caminho direto.
    pub no_p2p: bool,
    /// Senha de acesso nao assistido (nunca gravada).
    pub password: String,
    /// Codigo TOTP (nunca gravado).
    pub totp: String,
    /// Codec.
    pub codec: VideoCodec,
    /// FPS.
    pub fps: u8,
    /// Taxa (kbps).
    pub bitrate_kbps: u32,
    /// Pedir a permissao de modo privacidade (fora de `full`).
    pub want_privacy: bool,
    /// Pedir a permissao de gravacao (fora de `full`).
    pub want_record: bool,
}

impl Default for ConnectForm {
    fn default() -> Self {
        Self {
            server: "127.0.0.1:47800".into(),
            target: String::new(),
            quic_ca: String::new(),
            quic_name: String::new(),
            insecure: false,
            wss: String::new(),
            wss_ca: String::new(),
            wss_name: String::new(),
            force_wss: false,
            no_p2p: false,
            password: String::new(),
            totp: String::new(),
            codec: VideoCodec::H264,
            fps: 30,
            bitrate_kbps: 4000,
            want_privacy: false,
            want_record: false,
        }
    }
}

fn opt(s: &str) -> Option<String> {
    let t = s.trim();
    (!t.is_empty()).then(|| t.to_string())
}

impl ConnectForm {
    /// Valida e monta os parametros. Erros em portugues, um por campo.
    pub fn validate(
        &self,
        data_dir: &Path,
        openh264_lib: Option<PathBuf>,
    ) -> Result<ConnectParams, Vec<String>> {
        let mut errors = Vec::new();
        let server = match self.server.trim().parse() {
            Ok(s) => Some(s),
            Err(_) => {
                errors.push("Servidor: use ip:porta (ex.: 192.168.0.10:47800)".to_string());
                None
            }
        };
        let target = match self.target.trim().parse::<DeviceId>() {
            Ok(t) => Some(t),
            Err(_) => {
                errors.push("ID do host invalido (ex.: K7QX-3M2A-...)".to_string());
                None
            }
        };
        let quic_ca = opt(&self.quic_ca).map(PathBuf::from);
        if let Some(ca) = &quic_ca
            && !ca.is_file()
        {
            errors.push(format!("CA do QUIC nao encontrada: {}", ca.display()));
        }
        let wss_ca = opt(&self.wss_ca).map(PathBuf::from);
        if let Some(ca) = &wss_ca
            && !ca.is_file()
        {
            errors.push(format!("CA do WSS nao encontrada: {}", ca.display()));
        }
        if self.force_wss && opt(&self.wss).is_none() {
            errors.push("Forcar WSS exige o endereco WSS".to_string());
        }
        if let Some(t) = opt(&self.totp)
            && (t.len() != 6 || !t.chars().all(|c| c.is_ascii_digit()))
        {
            errors.push("Codigo TOTP: 6 digitos".to_string());
        }
        if !(1..=60).contains(&self.fps) {
            errors.push("FPS entre 1 e 60".to_string());
        }
        if !(100..=100_000).contains(&self.bitrate_kbps) {
            errors.push("Taxa entre 100 e 100000 kbps".to_string());
        }
        if !errors.is_empty() {
            return Err(errors);
        }
        Ok(ConnectParams {
            server: server.expect("validado"),
            target: target.expect("validado"),
            data_dir: data_dir.to_path_buf(),
            quic_ca,
            quic_name: opt(&self.quic_name),
            insecure: self.insecure,
            wss: opt(&self.wss),
            wss_ca,
            wss_name: opt(&self.wss_name),
            force_wss: self.force_wss,
            quic_timeout: Duration::from_millis(3000),
            no_p2p: self.no_p2p,
            p2p_timeout: Duration::from_millis(2000),
            password: opt(&self.password),
            totp: opt(&self.totp),
            codec: self.codec,
            fps: self.fps,
            bitrate_kbps: self.bitrate_kbps,
            openh264_lib,
            permissions: self.permissions(),
            video: true,
            monitor: None,
            wake: None,
        })
    }

    /// Permissoes pedidas: `full` + as opcionais marcadas (o consentimento do
    /// host mostra exatamente esta lista).
    pub fn permissions(&self) -> Permissions {
        Permissions {
            privacy: self.want_privacy,
            record: self.want_record,
            ..Permissions::FULL
        }
    }

    /// Parametros de uma sessao curta so para Wake-on-LAN pelo agente `via`
    /// (mesmo servidor e TLS do formulario; pede apenas `wake`).
    pub fn wake_params(
        &self,
        data_dir: &Path,
        via: &str,
        mac: &str,
        target: Option<String>,
    ) -> Result<ConnectParams, Vec<String>> {
        let form = ConnectForm {
            target: via.to_string(),
            ..self.clone()
        };
        let mut p = form.validate(data_dir, None)?;
        p.permissions = Permissions {
            wake: true,
            ..Permissions::NONE
        };
        p.video = false;
        p.no_p2p = true;
        p.wake = Some((mac.to_string(), target));
        Ok(p)
    }

    /// Preenche a partir de uma conexao lembrada (sem segredos).
    pub fn apply_recent(&mut self, r: &Recent) {
        self.server = r.server.clone();
        self.target = r.target.clone();
        self.quic_ca = r.quic_ca.clone();
        self.quic_name = r.quic_name.clone();
        self.wss = r.wss.clone();
        self.password.clear();
        self.totp.clear();
    }

    /// Entrada para a lista de recentes (sem senha/TOTP).
    pub fn to_recent(&self) -> Recent {
        Recent {
            label: String::new(),
            target: self.target.trim().to_string(),
            server: self.server.trim().to_string(),
            quic_ca: self.quic_ca.trim().to_string(),
            quic_name: self.quic_name.trim().to_string(),
            wss: self.wss.trim().to_string(),
            favorite: false,
            last_used: 0,
        }
    }

    /// Apaga senha e codigo da memoria do formulario.
    pub fn clear_secrets(&mut self) {
        self.password.clear();
        self.totp.clear();
    }
}

/// Tela atual.
#[derive(Debug, Clone, PartialEq)]
pub enum Screen {
    /// Formulario e recentes.
    Home,
    /// Conectando (etapa atual).
    Connecting(String),
    /// Host pediu senha/TOTP.
    Auth(String),
    /// Sessao ativa.
    Session,
    /// Fim (mensagem, sucesso?).
    Ended(String, bool),
}

/// Estado do modo privacidade devolvido pelo host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivacyState {
    /// Ativo?
    pub enabled: bool,
    /// Tela local coberta.
    pub screen_hidden: bool,
    /// Entrada local bloqueada.
    pub input_blocked: bool,
    /// Segundos ate expirar.
    pub expires_in_secs: u32,
    /// Detalhe do host.
    pub detail: String,
}

/// Gravacao local (`.frec`) no controlador.
#[derive(Debug, Clone, PartialEq)]
pub struct RecordingState {
    /// Arquivo quando iniciou, `None` sem gravacao.
    pub path: Option<PathBuf>,
    /// Quadros.
    pub frames: u64,
    /// Bytes de video.
    pub bytes: u64,
    /// Duracao (ms).
    pub duration_ms: u64,
    /// Motivo da falha, se falhou.
    pub failed: Option<String>,
}

/// Mensagem de chat da sessao.
#[derive(Debug, Clone, PartialEq)]
pub struct ChatMessage {
    /// Remetente.
    pub sender: String,
    /// Texto.
    pub text: String,
    /// Horario (Unix, ms).
    pub timestamp_ms: u64,
}

/// Transferencia de arquivo (envio ou download) conhecida.
#[derive(Debug, Clone, PartialEq)]
pub struct TransferState {
    /// Id local.
    pub id: u64,
    /// Nome.
    pub name: String,
    /// Tamanho (bytes).
    pub size: u64,
    /// Confirmado/recebido (bytes).
    pub done: u64,
    /// `true` = envio, `false` = download.
    pub upload: bool,
    /// Arquivo local (download concluido).
    pub path: Option<PathBuf>,
    /// Motivo da falha, se falhou.
    pub error: Option<String>,
}

/// Lista da pasta compartilhada do host.
#[derive(Debug, Clone, PartialEq)]
pub struct RemoteFilesState {
    /// Arquivos listados.
    pub files: Vec<SharedFile>,
    /// Observacao do host.
    pub detail: String,
}

/// Resultado do Wake-on-LAN.
#[derive(Debug, Clone, PartialEq)]
pub struct WakeState {
    /// Enviado?
    pub sent: bool,
    /// Detalhe.
    pub detail: String,
}

/// Dados da barra de status da sessao.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SessionView {
    /// Caminho.
    pub path: Option<PathKind>,
    /// Host.
    pub peer: String,
    /// Impressao digital do host.
    pub fingerprint: String,
    /// Codec dos quadros.
    pub codec: Option<VideoCodec>,
    /// Captura no host.
    pub capture: String,
    /// Encoder no host.
    pub encoder: String,
    /// Aviso de fallback.
    pub fallback: Option<String>,
    /// RTT (ms).
    pub rtt_ms: Option<f64>,
    /// Permissoes efetivas, se informadas.
    pub permissions: Option<Permissions>,
    /// Avisos (negacoes etc.).
    pub notices: Vec<String>,
    /// Estado do modo privacidade devolvido pelo host.
    pub privacy: Option<PrivacyState>,
    /// Gravacao local (`.frec`): caminho, frames, bytes, duracao ou falha.
    pub recording: Option<RecordingState>,
    /// Mensagens de chat da sessao.
    pub chat: Vec<ChatMessage>,
    /// Ultima transferencia conhecida (envio ou download).
    pub transfer: Option<TransferState>,
    /// Lista da pasta compartilhada do host.
    pub remote_files: Option<RemoteFilesState>,
    /// Monitores do host.
    pub monitors: Vec<MonitorInfo>,
    /// Monitor ativo da sessao.
    pub active_monitor: Option<u32>,
    /// Resultado do Wake-on-LAN.
    pub wake: Option<WakeState>,
}

/// Maquina de telas.
#[derive(Debug, Clone, PartialEq)]
pub struct Flow {
    /// Tela.
    pub screen: Screen,
    /// Dados da sessao.
    pub view: SessionView,
}

impl Default for Flow {
    fn default() -> Self {
        Self {
            screen: Screen::Home,
            view: SessionView::default(),
        }
    }
}

impl Flow {
    /// Usuario pediu para conectar.
    pub fn start(&mut self) {
        self.view = SessionView::default();
        self.screen = Screen::Connecting("iniciando".into());
    }

    /// Usuario enviou credenciais.
    pub fn auth_sent(&mut self) {
        self.screen = Screen::Connecting("verificando credenciais".into());
    }

    /// Volta ao inicio.
    pub fn home(&mut self) {
        self.screen = Screen::Home;
    }

    /// A sessao esta ativa (precisa de motor)?
    pub fn active(&self) -> bool {
        matches!(
            self.screen,
            Screen::Connecting(_) | Screen::Auth(_) | Screen::Session
        )
    }

    /// Aplica um evento do motor.
    pub fn on_event(&mut self, ev: EngineEvent) {
        if matches!(self.screen, Screen::Home | Screen::Ended(..)) {
            return; // eventos atrasados de uma sessao ja encerrada
        }
        match ev {
            EngineEvent::Status(s) => {
                if let Screen::Connecting(_) = self.screen {
                    self.screen = Screen::Connecting(s);
                }
            }
            EngineEvent::Connected {
                path,
                peer,
                fingerprint,
            } => {
                self.view.path = Some(path);
                self.view.peer = peer;
                self.view.fingerprint = fingerprint;
                self.screen = Screen::Session;
            }
            EngineEvent::AuthRequired { reason } => self.screen = Screen::Auth(reason),
            EngineEvent::AccessGranted { permissions } => {
                self.view.permissions = Some(permissions);
                self.screen = Screen::Session;
            }
            EngineEvent::MediaInfo {
                capture,
                encoder,
                codec,
                fallback,
            } => {
                self.view.capture = capture;
                self.view.encoder = encoder;
                self.view.codec = Some(codec);
                self.view.fallback = fallback;
            }
            EngineEvent::PermissionDenied(a) => {
                self.view
                    .notices
                    .push(format!("permissao negada pelo host: {a}"));
            }
            EngineEvent::Privacy {
                enabled,
                screen_hidden,
                input_blocked,
                expires_in_secs,
                detail,
            } => {
                self.view.privacy = Some(PrivacyState {
                    enabled,
                    screen_hidden,
                    input_blocked,
                    expires_in_secs,
                    detail,
                });
            }
            EngineEvent::Recording(rec) => {
                self.view.recording = Some(match rec {
                    RecordingEvent::Started { path } => RecordingState {
                        path: Some(path),
                        frames: 0,
                        bytes: 0,
                        duration_ms: 0,
                        failed: None,
                    },
                    RecordingEvent::Progress { frames } => RecordingState {
                        path: self.view.recording.as_ref().and_then(|r| r.path.clone()),
                        frames,
                        bytes: self.view.recording.as_ref().map(|r| r.bytes).unwrap_or(0),
                        duration_ms: self
                            .view
                            .recording
                            .as_ref()
                            .map(|r| r.duration_ms)
                            .unwrap_or(0),
                        failed: None,
                    },
                    RecordingEvent::Stopped {
                        path,
                        frames,
                        bytes,
                        duration_ms,
                    } => RecordingState {
                        path: Some(path),
                        frames,
                        bytes,
                        duration_ms,
                        failed: None,
                    },
                    RecordingEvent::Failed(f) => RecordingState {
                        path: None,
                        frames: 0,
                        bytes: 0,
                        duration_ms: 0,
                        failed: Some(f),
                    },
                });
            }
            EngineEvent::Chat {
                sender,
                text,
                timestamp_ms,
            } => {
                self.view.chat.push(ChatMessage {
                    sender,
                    text,
                    timestamp_ms,
                });
            }
            EngineEvent::Transfer(t) => {
                self.view.transfer = Some(match t {
                    TransferEvent::Started {
                        id,
                        name,
                        size,
                        upload,
                    } => TransferState {
                        id,
                        name,
                        size,
                        done: 0,
                        upload,
                        path: None,
                        error: None,
                    },
                    TransferEvent::Progress { id, done } => TransferState {
                        id,
                        name: self
                            .view
                            .transfer
                            .as_ref()
                            .map(|t| t.name.clone())
                            .unwrap_or_default(),
                        size: self.view.transfer.as_ref().map(|t| t.size).unwrap_or(0),
                        done,
                        upload: self
                            .view
                            .transfer
                            .as_ref()
                            .map(|t| t.upload)
                            .unwrap_or(false),
                        path: self.view.transfer.as_ref().and_then(|t| t.path.clone()),
                        error: None,
                    },
                    TransferEvent::Done { id, path } => TransferState {
                        id,
                        name: self
                            .view
                            .transfer
                            .as_ref()
                            .map(|t| t.name.clone())
                            .unwrap_or_default(),
                        size: self.view.transfer.as_ref().map(|t| t.size).unwrap_or(0),
                        done: self.view.transfer.as_ref().map(|t| t.size).unwrap_or(0),
                        upload: self
                            .view
                            .transfer
                            .as_ref()
                            .map(|t| t.upload)
                            .unwrap_or(false),
                        path,
                        error: None,
                    },
                    TransferEvent::Failed { id, error } => TransferState {
                        id,
                        name: self
                            .view
                            .transfer
                            .as_ref()
                            .map(|t| t.name.clone())
                            .unwrap_or_default(),
                        size: self.view.transfer.as_ref().map(|t| t.size).unwrap_or(0),
                        done: self.view.transfer.as_ref().map(|t| t.done).unwrap_or(0),
                        upload: self
                            .view
                            .transfer
                            .as_ref()
                            .map(|t| t.upload)
                            .unwrap_or(false),
                        path: self.view.transfer.as_ref().and_then(|t| t.path.clone()),
                        error: Some(error),
                    },
                });
            }
            EngineEvent::RemoteFiles { files, detail } => {
                self.view.remote_files = Some(RemoteFilesState { files, detail });
            }
            EngineEvent::Monitors(monitors) => {
                self.view.monitors = monitors;
            }
            EngineEvent::ActiveMonitor(monitor_id) => {
                self.view.active_monitor = Some(monitor_id);
            }
            EngineEvent::WakeResult { sent, detail } => {
                self.view.wake = Some(WakeState { sent, detail });
            }
            EngineEvent::Rtt(ms) => self.view.rtt_ms = Some(ms),
            EngineEvent::Ended { error } => {
                self.screen = match error {
                    Some(e) => Screen::Ended(e, false),
                    None => Screen::Ended("Sessao encerrada.".into(), true),
                };
            }
        }
    }
}

/// Medidor de quadros por segundo (janela de ~1 s).
#[derive(Debug, Default)]
pub struct FpsMeter {
    mark: Option<(Instant, u64)>,
    fps: f64,
}

impl FpsMeter {
    /// Atualiza com o contador acumulado de quadros decodificados.
    pub fn update(&mut self, now: Instant, decoded: u64) -> f64 {
        match self.mark {
            None => self.mark = Some((now, decoded)),
            Some((t, n)) => {
                let dt = now.duration_since(t).as_secs_f64();
                if dt >= 1.0 {
                    self.fps = decoded.saturating_sub(n) as f64 / dt;
                    self.mark = Some((now, decoded));
                }
            }
        }
        self.fps
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid() -> ConnectForm {
        ConnectForm {
            target: farol_core::crypto::Identity::generate()
                .public_key()
                .device_id()
                .to_string(),
            ..ConnectForm::default()
        }
    }

    #[test]
    fn formulario_valida_campos() {
        let dir = Path::new(".");
        let p = valid().validate(dir, None).unwrap();
        assert_eq!(p.server.port(), 47800);
        assert!(p.password.is_none() && p.quic_ca.is_none());
        let bad = ConnectForm {
            server: "sem-porta".into(),
            target: "xyz".into(),
            totp: "12a".into(),
            fps: 0,
            force_wss: true,
            quic_ca: "nao/existe.pem".into(),
            ..ConnectForm::default()
        };
        let errs = bad.validate(dir, None).unwrap_err();
        assert_eq!(errs.len(), 6, "{errs:#?}");
        let f = ConnectForm {
            password: "  segredo ".into(),
            totp: "123456".into(),
            ..valid()
        };
        let p = f.validate(dir, None).unwrap();
        assert_eq!(p.password.as_deref(), Some("segredo"));
        assert_eq!(p.totp.as_deref(), Some("123456"));
        // permissoes: full por padrao; privacidade/gravacao so se marcadas
        assert!(!p.permissions.privacy && !p.permissions.record && p.permissions.input);
        let f = ConnectForm {
            want_privacy: true,
            want_record: true,
            ..valid()
        };
        let p = f.validate(dir, None).unwrap();
        assert!(p.permissions.privacy && p.permissions.record && !p.permissions.wake);
        // sessao de Wake-on-LAN: so `wake`, sem video
        let via = valid().target;
        let w = valid()
            .wake_params(dir, &via, "AA:BB:CC:DD:EE:F0", None)
            .unwrap();
        assert!(w.permissions.wake && !w.permissions.view && !w.video);
        assert_eq!(w.wake.unwrap().0, "AA:BB:CC:DD:EE:F0");
        assert!(valid().wake_params(dir, "nao-e-id", "x", None).is_err());
    }

    #[test]
    fn recentes_nunca_levam_segredos() {
        let mut f = ConnectForm {
            password: "x".into(),
            totp: "123456".into(),
            wss: "srv:443".into(),
            ..valid()
        };
        let r = f.to_recent();
        assert_eq!(r.wss, "srv:443");
        let json = serde_json::to_string(&r).unwrap();
        assert!(!json.contains("123456"));
        f.apply_recent(&r);
        assert!(f.password.is_empty() && f.totp.is_empty());
    }

    #[test]
    fn fluxo_conexao_autenticacao_e_fim() {
        let mut f = Flow::default();
        f.on_event(EngineEvent::Status("ignorado".into()));
        assert_eq!(f.screen, Screen::Home);
        f.start();
        f.on_event(EngineEvent::Status("aguardando o host".into()));
        assert_eq!(f.screen, Screen::Connecting("aguardando o host".into()));
        f.on_event(EngineEvent::Connected {
            path: PathKind::RelayQuic,
            peer: "HOST".into(),
            fingerprint: "AB".into(),
        });
        assert_eq!(f.screen, Screen::Session);
        f.on_event(EngineEvent::AuthRequired {
            reason: "senha".into(),
        });
        assert_eq!(f.screen, Screen::Auth("senha".into()));
        f.auth_sent();
        assert!(matches!(f.screen, Screen::Connecting(_)));
        f.on_event(EngineEvent::AccessGranted {
            permissions: Permissions::FULL,
        });
        assert_eq!(f.screen, Screen::Session);
        f.on_event(EngineEvent::MediaInfo {
            capture: "sintetica".into(),
            encoder: "OpenH264".into(),
            codec: VideoCodec::H264,
            fallback: None,
        });
        f.on_event(EngineEvent::Rtt(12.5));
        f.on_event(EngineEvent::PermissionDenied("input".into()));
        assert_eq!(f.view.codec, Some(VideoCodec::H264));
        assert_eq!(f.view.rtt_ms, Some(12.5));
        assert_eq!(f.view.notices.len(), 1);
        assert!(f.active());
        f.on_event(EngineEvent::Ended { error: None });
        assert_eq!(f.screen, Screen::Ended("Sessao encerrada.".into(), true));
        assert!(!f.active());
        // evento atrasado nao reabre a sessao
        f.on_event(EngineEvent::Connected {
            path: PathKind::Direct,
            peer: "x".into(),
            fingerprint: "y".into(),
        });
        assert!(matches!(f.screen, Screen::Ended(..)));
        f.home();
        f.start();
        f.on_event(EngineEvent::Ended {
            error: Some("recusado".into()),
        });
        assert_eq!(f.screen, Screen::Ended("recusado".into(), false));
    }

    #[test]
    fn fluxo_recursos_sessao_eventos_atualizam_estado() {
        let mut f = Flow::default();
        f.start();
        f.on_event(EngineEvent::Privacy {
            enabled: true,
            screen_hidden: true,
            input_blocked: true,
            expires_in_secs: 60,
            detail: "janela exclusa".into(),
        });
        let p = f.view.privacy.clone().expect("privacidade");
        assert!(p.enabled && p.screen_hidden && p.input_blocked && p.expires_in_secs == 60);

        f.on_event(EngineEvent::Recording(RecordingEvent::Started {
            path: PathBuf::from("/tmp/sessao.frec"),
        }));
        assert_eq!(
            f.view.recording.as_ref().unwrap().path,
            Some(PathBuf::from("/tmp/sessao.frec"))
        );
        f.on_event(EngineEvent::Recording(RecordingEvent::Progress {
            frames: 3,
        }));
        assert_eq!(f.view.recording.as_ref().unwrap().frames, 3);
        f.on_event(EngineEvent::Recording(RecordingEvent::Stopped {
            path: PathBuf::from("/tmp/sessao.frec"),
            frames: 5,
            bytes: 120,
            duration_ms: 200,
        }));
        assert_eq!(f.view.recording.as_ref().unwrap().frames, 5);
        assert_eq!(f.view.recording.as_ref().unwrap().bytes, 120);

        f.on_event(EngineEvent::Chat {
            sender: "HOST".into(),
            text: "oi".into(),
            timestamp_ms: 42,
        });
        assert_eq!(f.view.chat.len(), 1);
        assert_eq!(f.view.chat[0].text, "oi");

        f.on_event(EngineEvent::Transfer(TransferEvent::Failed {
            id: 7,
            error: "host nao concedeu".into(),
        }));
        assert_eq!(
            f.view.transfer.as_ref().unwrap().error.as_deref(),
            Some("host nao concedeu")
        );

        f.on_event(EngineEvent::Monitors(Vec::new()));
        f.on_event(EngineEvent::ActiveMonitor(1));
        assert_eq!(f.view.active_monitor, Some(1));
        f.on_event(EngineEvent::WakeResult {
            sent: true,
            detail: "magic packet enviado".into(),
        });
        assert!(f.view.wake.as_ref().unwrap().sent);
    }

    #[test]
    fn fps_por_janela_de_um_segundo() {
        let t0 = Instant::now();
        let mut m = FpsMeter::default();
        assert_eq!(m.update(t0, 0), 0.0);
        assert_eq!(m.update(t0 + Duration::from_millis(500), 15), 0.0);
        let fps = m.update(t0 + Duration::from_millis(1000), 30);
        assert!((fps - 30.0).abs() < 0.01);
        let fps = m.update(t0 + Duration::from_millis(3000), 70);
        assert!((fps - 20.0).abs() < 0.01);
    }
}
