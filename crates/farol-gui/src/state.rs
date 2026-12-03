//! Estado da GUI do controlador, sem egui: formulario de conexao, validacao
//! e maquina de telas dirigida pelos eventos do motor. Testado em unidade.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use farol_core::ids::DeviceId;
use farol_core::protocol::Permissions;
use farol_core::session_proto::VideoCodec;

use crate::engine::{ConnectParams, EngineEvent, PathKind};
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
        })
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
