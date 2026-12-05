//! Telas do controlador: conexao + recentes, autenticacao, sessao e fim.

use std::path::{Path, PathBuf};
use std::process::{Child, Command as ProcessCommand, Stdio};
use std::sync::Arc;
use std::time::Duration;

use farol_core::protocol::Permissions;
use farol_core::session_proto::VideoCodec;

use crate::engine::{Command, DecodedImage, Engine, Waker};
use crate::input_map::{self, InputTranslator, Rect};
use crate::recents::Recents;
use crate::shell::GuiApp;
use crate::state::{ConnectForm, Flow, FpsMeter, Screen};

/// Gera uma nova senha temporaria aleatoria (16 caracteres alfanumericos).
fn new_temp_password() -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789abcdefghjkmnpqrstuvwxyz";
    let mut buf = [0u8; 16];
    getrandom::fill(&mut buf).expect("falha ao gerar senha temporaria");
    buf.iter()
        .map(|b| ALPHABET[(*b as usize) % ALPHABET.len()] as char)
        .collect()
}

/// Valor de `--grant` correspondente a permissao rapida da tela.
fn grant_arg(perm: Permissions) -> &'static str {
    if perm == Permissions::VIEW_ONLY {
        "view"
    } else if perm == Permissions::NONE {
        "none"
    } else {
        "full"
    }
}

/// Diretorio de dados do agente (mesmo do binario `farol-agent`).
fn default_agent_data_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("FAROL_AGENT_DATA_DIR") {
        return PathBuf::from(dir);
    }
    #[cfg(windows)]
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        return PathBuf::from(local).join("Farol");
    }
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("farol");
    }
    PathBuf::from(".farol")
}

/// Caminho do `farol-agent` ao lado do `farol-gui`.
fn agent_exe_path() -> PathBuf {
    let name = if cfg!(windows) {
        "farol-agent.exe"
    } else {
        "farol-agent"
    };
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|p| p.join(name)))
        .unwrap_or_else(|| PathBuf::from(name))
}

/// Le o ID publico da identidade do agente, se o arquivo ja existir.
fn read_agent_id(agent_data_dir: &Path) -> Option<String> {
    use farol_core::crypto::{Identity, KEY_LEN};
    let bytes = std::fs::read(agent_data_dir.join("identity.key")).ok()?;
    // Fase 5: no Windows a semente do agente e selada com DPAPI.
    #[cfg(windows)]
    if let Some(blob) = bytes.strip_prefix(farol_vault::SEALED_USER_SECRET_MAGIC) {
        let seed = farol_vault::open_user_secret("farol-identity-v1", blob).ok()?;
        let seed: [u8; KEY_LEN] = seed.as_slice().try_into().ok()?;
        return Some(
            Identity::from_secret_bytes(&seed)
                .public_key()
                .device_id()
                .to_string(),
        );
    }
    let seed: [u8; KEY_LEN] = bytes.as_slice().try_into().ok()?;
    let identity = Identity::from_secret_bytes(&seed);
    Some(identity.public_key().device_id().to_string())
}

/// Executa um comando `--vault-*` do agente (sem console no Windows).
fn agent_vault(
    agent_data_dir: &Path,
    args: &[&str],
    stdin_text: Option<&str>,
) -> Result<String, String> {
    let mut cmd = ProcessCommand::new(agent_exe_path());
    cmd.args(args).arg("--data-dir").arg(agent_data_dir);
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    cmd.stdin(if stdin_text.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("falha ao iniciar o agente: {e}"))?;
    if let Some(text) = stdin_text
        && let Some(mut stdin) = child.stdin.take()
    {
        use std::io::Write;
        let _ = stdin.write_all(text.as_bytes());
        let _ = stdin.write_all(b"\n");
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("falha ao aguardar o agente: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(if err.is_empty() {
            "o agente recusou o comando".to_string()
        } else {
            err
        })
    }
}

/// Ha senha gravada no cofre do agente?
fn agent_password_set(agent_data_dir: &Path) -> bool {
    agent_vault(agent_data_dir, &["--vault-status"], None)
        .map(|out| out.contains("senha=true"))
        .unwrap_or(false)
}

/// Aplicacao do controlador.
pub struct ClientApp {
    /// Formulario.
    pub form: ConnectForm,
    /// Recentes/favoritos.
    pub recents: Recents,
    /// Maquina de telas.
    pub flow: Flow,
    /// Erros de validacao/arquivo.
    pub errors: Vec<String>,
    data_dir: PathBuf,
    openh264_lib: Option<PathBuf>,
    engine: Option<Engine>,
    waker: Waker,
    texture: Option<egui::TextureHandle>,
    frame_size: (u32, u32),
    frame_codec: Option<VideoCodec>,
    fps: FpsMeter,
    decoded: u64,
    translator: InputTranslator,
    input_active: bool,
    show_tls: bool,
    auth_password: String,
    auth_totp: String,
    // Lobby compacto (estilo RustDesk): acesso local, senha temporaria,
    // permissao rapida, modal de configuracoes, aviso temporario e barra.
    portable: bool,
    temp_password: String,
    temp_visible: bool,
    perm_preset: Permissions,
    settings_open: bool,
    settings_tab: u8,
    notice: Option<String>,
    recents_fav_tab: bool,
    bar_pinned: bool,
    copied_flash: bool,
    menu: Option<String>,
    // Agente local no modo portatil (`--quickstart`): a GUI sobe e reinicia o
    // processo quando a permissao ou a senha muda, e le o ID real do agente.
    agent_data_dir: PathBuf,
    local_agent: Option<Child>,
    manages_local_agent: bool,
    agent_id: Option<String>,
    password_applied: bool,
}

impl ClientApp {
    /// Nova aplicacao (le recentes; arquivo corrompido vira aviso).
    pub fn new(data_dir: PathBuf, openh264_lib: Option<PathBuf>) -> Self {
        let mut errors = Vec::new();
        // Garante que a identidade do controlador existe (TOFU e sessao); o ID
        // mostrado em "Seu Acesso" e o do agente, nao o do controlador.
        let id_err = crate::identity_store::load_or_create(&data_dir)
            .err()
            .map(|e| format!("{e:#}"));
        if let Some(e) = id_err {
            errors.push(e);
        }
        let recents = Recents::load(&data_dir).unwrap_or_else(|e| {
            errors.push(format!("{e:#}"));
            Recents::default()
        });
        let agent_data_dir = default_agent_data_dir();
        let agent_id = read_agent_id(&agent_data_dir);
        let password_applied = agent_password_set(&agent_data_dir);
        Self {
            form: ConnectForm::default(),
            recents,
            flow: Flow::default(),
            errors,
            data_dir,
            openh264_lib,
            engine: None,
            waker: Arc::new(|| {}),
            texture: None,
            frame_size: (0, 0),
            frame_codec: None,
            fps: FpsMeter::default(),
            decoded: 0,
            translator: InputTranslator::new(),
            input_active: false,
            show_tls: false,
            auth_password: String::new(),
            auth_totp: String::new(),
            portable: true,
            temp_password: String::new(),
            temp_visible: false,
            perm_preset: Permissions::FULL,
            settings_open: false,
            settings_tab: 0,
            notice: None,
            recents_fav_tab: false,
            bar_pinned: false,
            copied_flash: false,
            menu: None,
            agent_data_dir,
            local_agent: None,
            manages_local_agent: false,
            agent_id,
            password_applied,
        }
    }

    /// Sobe o agente local da mesma pasta em `--quickstart` (modo portatil).
    ///
    /// O `--grant` vem da permissao escolhida na tela, entao o teto mostrado e
    /// o teto real aplicado pelo agente; o ID exibido e lido da identidade do
    /// proprio agente. Nao abre console no Windows.
    pub fn start_local_agent(&mut self) {
        self.manages_local_agent = true;
        self.restart_local_agent();
    }

    /// Para o agente local (se a GUI o iniciou).
    pub fn stop_local_agent(&mut self) {
        if let Some(mut child) = self.local_agent.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn restart_local_agent(&mut self) {
        self.stop_local_agent();
        let grant = grant_arg(self.perm_preset);
        let mut cmd = ProcessCommand::new(agent_exe_path());
        cmd.arg("--quickstart")
            .arg("--grant")
            .arg(grant)
            .arg("--data-dir")
            .arg(&self.agent_data_dir);
        let server = self.form.server.trim();
        if !server.is_empty() {
            cmd.arg("--server").arg(server);
        }
        if let Some(lib) = &self.openh264_lib {
            cmd.arg("--openh264-lib").arg(lib);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }
        match cmd.spawn() {
            Ok(child) => {
                self.local_agent = Some(child);
                // O agente cria a identidade na partida; espera curta pelo
                // arquivo para exibir o ID real em vez de um valor inventado.
                for _ in 0..20 {
                    self.agent_id = read_agent_id(&self.agent_data_dir);
                    if self.agent_id.is_some() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
            Err(e) => {
                self.local_agent = None;
                self.notice = Some(format!("Nao foi possivel iniciar o agente local: {e}"));
            }
        }
    }

    fn apply_agent_password(&mut self) {
        let password = self.temp_password.trim().to_string();
        if password.chars().count() < 8 {
            self.notice = Some("A senha precisa de pelo menos 8 caracteres.".into());
            return;
        }
        match agent_vault(
            &self.agent_data_dir,
            &["--vault-set-password"],
            Some(&password),
        ) {
            Ok(_) => {
                self.password_applied = true;
                self.notice =
                    Some("Senha aplicada no agente. Conexoes agora exigem esta senha.".into());
                if self.manages_local_agent {
                    self.restart_local_agent();
                }
            }
            Err(e) => self.notice = Some(format!("Falha ao aplicar a senha: {e}")),
        }
    }

    fn clear_agent_password(&mut self) {
        match agent_vault(&self.agent_data_dir, &["--vault-clear"], None) {
            Ok(_) => {
                self.password_applied = false;
                self.notice =
                    Some("Senha removida: o modo portatil aceita conexoes sem senha.".into());
                if self.manages_local_agent {
                    self.restart_local_agent();
                }
            }
            Err(e) => self.notice = Some(format!("Falha ao remover a senha: {e}")),
        }
    }

    /// Mostra um quadro (usado pelo motor e pelos testes fora de tela).
    pub fn show_image(&mut self, ctx: &egui::Context, img: DecodedImage) {
        let color = egui::ColorImage::from_rgba_unmultiplied(
            [img.width as usize, img.height as usize],
            &img.rgba,
        );
        match &mut self.texture {
            Some(t) => t.set(color, egui::TextureOptions::LINEAR),
            None => {
                self.texture =
                    Some(ctx.load_texture("tela-remota", color, egui::TextureOptions::LINEAR))
            }
        }
        self.frame_size = (img.width, img.height);
        self.frame_codec = Some(img.codec);
    }

    /// Tamanho do ultimo quadro exibido.
    pub fn frame_size(&self) -> (u32, u32) {
        self.frame_size
    }

    fn connect(&mut self) {
        self.errors.clear();
        match self
            .form
            .validate(&self.data_dir, self.openh264_lib.clone())
        {
            Ok(params) => {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                self.recents.touch(self.form.to_recent(), now);
                if let Err(e) = self.recents.save(&self.data_dir) {
                    self.errors.push(format!("{e:#}"));
                }
                self.form.clear_secrets();
                self.texture = None;
                self.frame_size = (0, 0);
                self.decoded = 0;
                self.fps = FpsMeter::default();
                self.translator = InputTranslator::new();
                self.flow.start();
                self.engine = Some(Engine::start(params, self.waker.clone()));
            }
            Err(errs) => self.errors = errs,
        }
    }

    fn disconnect(&mut self) {
        if let Some(e) = &self.engine {
            for ev in self.translator.release_all() {
                e.send(Command::Input(ev));
            }
            e.send(Command::Disconnect);
        }
    }

    fn pump(&mut self, ctx: &egui::Context) {
        let Some(engine) = &self.engine else { return };
        for ev in engine.poll() {
            self.flow.on_event(ev);
        }
        let latest = {
            let mut slot = engine.frames.lock().unwrap_or_else(|p| p.into_inner());
            self.decoded = slot.decoded;
            slot.latest.take()
        };
        if let Some(img) = latest {
            self.show_image(ctx, img);
        }
        if !self.flow.active() {
            // sessao terminou: libera a thread do motor
            self.engine = None;
        }
    }

    fn home_ui(&mut self, ctx: &egui::Context) {
        self.copied_flash = false;
        // Header slim (~34px): titulo + badge + acoes.
        egui::TopBottomPanel::top("home_header")
            .exact_height(34.0)
            .frame(egui::Frame::new().outer_margin(egui::vec2(4.0, 0.0)))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.strong("Farol");
                    ui.label(if self.portable {
                        "Portátil"
                    } else {
                        "Serviço"
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if self.portable
                            && ui
                                .add(
                                    egui::Button::new("Instalar Serviço")
                                        .min_size(egui::vec2(96.0, 24.0)),
                                )
                                .clicked()
                        {
                            self.notice = Some("Instalação de serviço pendente.".into());
                        }
                        if ui
                            .add(egui::Button::new("⚙️").min_size(egui::vec2(30.0, 24.0)))
                            .on_hover_text("Configurações")
                            .clicked()
                        {
                            self.settings_open = true;
                        }
                    });
                });
            });

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.heading("Conectar a um host");
            if ui.available_width() >= 680.0 {
                egui::Grid::new("home_grid_wide")
                    .num_columns(2)
                    .spacing([10.0, 8.0])
                    .show(ui, |ui| {
                        self.card_access(ctx, ui);
                        self.card_remote(ctx, ui);
                    });
            } else {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    egui::Grid::new("home_grid_narrow")
                        .num_columns(1)
                        .spacing([0.0, 8.0])
                        .show(ui, |ui| {
                            self.card_access(ctx, ui);
                            self.card_remote(ctx, ui);
                        });
                });
            }
            if let Some(n) = self.notice.clone() {
                ui.colored_label(egui::Color32::from_rgb(230, 150, 40), n);
            }
        });

        egui::TopBottomPanel::bottom("home_footer")
            .exact_height(24.0)
            .frame(egui::Frame::new().outer_margin(egui::vec2(4.0, 0.0)))
            .show(ctx, |ui| {
                let (color, text) = match self.flow.screen.clone() {
                    Screen::Home => (egui::Color32::from_rgb(80, 180, 90), "Pronto para conexões"),
                    Screen::Connecting(_) => {
                        (egui::Color32::from_rgb(230, 150, 40), "Conectando...")
                    }
                    Screen::Auth(_) => (
                        egui::Color32::from_rgb(230, 150, 40),
                        "Aguardando credenciais",
                    ),
                    Screen::Session => (egui::Color32::from_rgb(80, 180, 90), "Sessão ativa"),
                    Screen::Ended(_, ok) => (
                        if ok {
                            egui::Color32::from_rgb(80, 180, 90)
                        } else {
                            egui::Color32::from_rgb(220, 80, 80)
                        },
                        if ok { "Encerrada" } else { "Falha na conexão" },
                    ),
                };
                ui.horizontal(|ui| {
                    ui.painter()
                        .circle_filled(egui::pos2(10.0, 12.0), 4.0, color);
                    ui.label(text);
                });
            });
    }

    /// Card "Seu Acesso" (identidade local, senha temporaria, permissao).
    fn card_access(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        egui::Frame::group(ui.style())
            .inner_margin(egui::vec2(8.0, 6.0))
            .outer_margin(egui::vec2(0.0, 6.0))
            .show(ui, |ui| {
                ui.label("Seu Acesso");
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label("ID: ");
                    match &self.agent_id {
                        Some(id) => {
                            ui.monospace(id);
                            if ui.small_button("Copiar").clicked() {
                                ctx.copy_text(id.clone());
                                self.copied_flash = true;
                            }
                        }
                        None => {
                            ui.colored_label(
                                egui::Color32::from_rgb(230, 150, 40),
                                "aguardando o agente local…",
                            );
                        }
                    }
                });
                ui.add_space(4.0);
                if self.password_applied {
                    ui.colored_label(
                        egui::Color32::from_rgb(80, 180, 90),
                        "Senha ativa: conexoes exigem senha.",
                    );
                } else {
                    ui.colored_label(
                        egui::Color32::from_rgb(230, 150, 40),
                        "Modo portatil: conexoes aceitas sem senha.",
                    );
                }
                ui.label("Senha de acesso");
                ui.add(
                    egui::TextEdit::singleline(&mut self.temp_password)
                        .password(!self.temp_visible),
                );
                ui.add_space(2.0);
                ui.horizontal(|ui| {
                    if ui
                        .small_button(if self.temp_visible {
                            "Ocultar"
                        } else {
                            "Revelar"
                        })
                        .clicked()
                    {
                        self.temp_visible = !self.temp_visible;
                    }
                    if ui.small_button("Copiar").clicked() {
                        ctx.copy_text(self.temp_password.clone());
                        self.copied_flash = true;
                    }
                    if ui.small_button("Gerar Nova").clicked() {
                        self.temp_password = new_temp_password();
                        self.temp_visible = true;
                    }
                });
                ui.horizontal(|ui| {
                    if ui.small_button("Aplicar senha").clicked() {
                        self.apply_agent_password();
                    }
                    if self.password_applied && ui.small_button("Remover senha").clicked() {
                        self.clear_agent_password();
                    }
                });
                ui.add_space(4.0);
                ui.label("Permissao rapida");
                let mut perm_changed = false;
                perm_changed |= ui
                    .radio_value(&mut self.perm_preset, Permissions::FULL, "Controle Total")
                    .changed();
                perm_changed |= ui
                    .radio_value(
                        &mut self.perm_preset,
                        Permissions::VIEW_ONLY,
                        "Apenas Visualização",
                    )
                    .changed();
                perm_changed |= ui
                    .radio_value(
                        &mut self.perm_preset,
                        Permissions::NONE,
                        "Bloquear acesso remoto",
                    )
                    .changed();
                if perm_changed && self.manages_local_agent {
                    self.notice = Some("Permissao aplicada: o agente local foi reiniciado.".into());
                    self.restart_local_agent();
                } else if perm_changed {
                    self.notice =
                        Some("Permissao salva; reinicie o agente/servico para aplicar.".into());
                }
            });
    }

    /// Card "Controlar Máquina Remota" (input de ID + conectar + recentes).
    fn card_remote(&mut self, _ctx: &egui::Context, ui: &mut egui::Ui) {
        egui::Frame::group(ui.style())
            .inner_margin(egui::vec2(8.0, 6.0))
            .outer_margin(egui::vec2(0.0, 6.0))
            .show(ui, |ui| {
                ui.label("Controlar Máquina Remota");
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    let response = ui.text_edit_singleline(&mut self.form.target);
                    let go = response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    if go || ui.button("Conectar").clicked() {
                        self.connect();
                    }
                });
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut self.recents_fav_tab, false, "Recentes");
                    ui.selectable_value(&mut self.recents_fav_tab, true, "Favoritos");
                });
                let entries: Vec<_> = self
                    .recents
                    .entries
                    .iter()
                    .filter(|r| !self.recents_fav_tab || r.favorite)
                    .cloned()
                    .collect();
                let mut chosen: Option<usize> = None;
                egui::ScrollArea::vertical().show(ui, |ui| {
                    if entries.is_empty() {
                        ui.label(if self.recents_fav_tab {
                            "Nenhum favorito ainda."
                        } else {
                            "Nenhuma conexão ainda."
                        });
                    }
                    for (i, r) in entries.iter().enumerate() {
                        let label = if r.label.is_empty() {
                            r.target.clone()
                        } else {
                            format!("{} ({})", r.label, r.target)
                        };
                        if ui
                            .link(label)
                            .on_hover_text(format!("servidor {}", r.server))
                            .clicked()
                        {
                            chosen = Some(i);
                        }
                    }
                });
                if let Some(i) = chosen {
                    self.form.apply_recent(&entries[i]);
                    self.connect();
                }
            });
    }

    fn connecting_ui(&mut self, ctx: &egui::Context, status: &str) {
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(80.0);
                ui.spinner();
                ui.heading("Conectando");
                ui.label(status);
                ui.add_space(12.0);
                if ui.button("Cancelar").clicked() {
                    if let Some(e) = &self.engine {
                        e.cancel();
                    }
                    self.flow.home();
                }
            });
        });
    }

    fn auth_ui(&mut self, ctx: &egui::Context, reason: &str) {
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.heading("Autenticacao no host");
            ui.label(reason);
            ui.add_space(8.0);
            egui::Grid::new("auth").num_columns(2).show(ui, |ui| {
                ui.label("Senha");
                ui.add(egui::TextEdit::singleline(&mut self.auth_password).password(true));
                ui.end_row();
                ui.label("Codigo TOTP");
                ui.add(egui::TextEdit::singleline(&mut self.auth_totp).char_limit(6));
                ui.end_row();
            });
            ui.horizontal(|ui| {
                if ui.button("Enviar").clicked() {
                    let opt = |s: &mut String| {
                        let v = s.trim().to_string();
                        s.clear();
                        (!v.is_empty()).then_some(v)
                    };
                    if let Some(e) = &self.engine {
                        e.send(Command::Auth {
                            password: opt(&mut self.auth_password),
                            totp: opt(&mut self.auth_totp),
                        });
                    }
                    self.flow.auth_sent();
                }
                if ui.button("Cancelar").clicked() {
                    self.disconnect();
                    self.flow.home();
                }
            });
        });
    }

    fn session_ui(&mut self, ctx: &egui::Context) {
        let mut end = false;
        // Barra slim (~30px): info, acoes rapidas, pin e sair. Sem pin, a
        // barra some quando o ponteiro sai do topo (auto-hide).
        let pointer_near_top = ctx
            .input(|i| i.pointer.hover_pos())
            .is_some_and(|p| p.y < 64.0);
        let show_bar = self.bar_pinned || pointer_near_top;
        if show_bar {
            egui::TopBottomPanel::top("status")
                .exact_height(30.0)
                .frame(egui::Frame::new().outer_margin(egui::vec2(4.0, 0.0)))
                .show(ctx, |ui| {
                    let v = &self.flow.view;
                    let wide = ui.available_width() >= 720.0;
                    ui.horizontal(|ui| {
                        ui.strong(v.path.map(|p| p.label()).unwrap_or("-"));
                        ui.separator();
                        ui.label(format!("{}x{}", self.frame_size.0, self.frame_size.1));
                        ui.separator();
                        ui.monospace(&v.peer).on_hover_text(format!(
                            "impressao digital {}\ncaptura: {}\nencoder: {}",
                            v.fingerprint, v.capture, v.encoder
                        ));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let labels = [
                                ("tela", if wide { "Tela" } else { "🖥" }),
                                ("qualidade", if wide { "Qualidade" } else { "⚖" }),
                                ("arquivos", if wide { "Arquivos" } else { "📁" }),
                                ("chat", if wide { "Chat" } else { "💬" }),
                                ("more", if wide { "Mais" } else { "⋯" }),
                            ];
                            for (id, label) in labels {
                                if ui
                                    .small_button(label)
                                    .on_hover_text(format!("Acoes: {label}"))
                                    .clicked()
                                {
                                    self.menu = Some(id.to_string());
                                }
                            }
                            let pin = if self.bar_pinned { "📌" } else { "📍" };
                            if ui
                                .small_button(pin)
                                .on_hover_text(if self.bar_pinned {
                                    "Fixar barra (desligar auto-ocultar)"
                                } else {
                                    "Fixar barra"
                                })
                                .clicked()
                            {
                                self.bar_pinned = !self.bar_pinned;
                            }
                            if ui.small_button("Sair").clicked() {
                                end = true;
                            }
                        });
                    });
                });
        }
        if let Some(menu) = self.menu.clone() {
            let title = if menu == "tela" {
                "Tela"
            } else if menu == "qualidade" {
                "Qualidade"
            } else if menu == "arquivos" {
                "Arquivos"
            } else if menu == "chat" {
                "Chat"
            } else {
                "Mais"
            };
            egui::Window::new(title).show(ctx, |ui| {
                ui.vertical(|ui| {
                    if menu == "tela" {
                        if ui.button("Monitor 1").clicked()
                            && let Some(e) = &self.engine
                        {
                            e.send(Command::SelectMonitor(1));
                        }
                        if ui.button("Monitor 2").clicked()
                            && let Some(e) = &self.engine
                        {
                            e.send(Command::SelectMonitor(2));
                        }
                        if ui.button("Todos").clicked() {
                            self.menu = None;
                        }
                    } else if menu == "qualidade" {
                        if ui.button("Automatica").clicked() {
                            self.menu = None;
                        }
                        if ui.button("Fluida").clicked() {
                            self.menu = None;
                        }
                        if ui.button("Nítida").clicked() {
                            self.menu = None;
                        }
                    } else if menu == "arquivos" {
                        if ui.button("Enviar arquivo").clicked() {
                            self.menu = None;
                        }
                        if ui.button("Baixar pasta").clicked() {
                            self.menu = None;
                        }
                    } else if menu == "chat" {
                        if ui.button("Abrir gaveta").clicked() {
                            self.menu = None;
                        }
                    } else {
                        if ui.small_button("Modo Privacidade").clicked() {
                            if let Some(e) = &self.engine {
                                e.send(Command::Privacy {
                                    enabled: true,
                                    lease_secs: 30,
                                });
                            }
                            self.menu = None;
                        }
                        if ui.small_button("Gravar Sessao (.frec)").clicked() {
                            if let Some(e) = &self.engine {
                                e.send(Command::StartRecording(std::path::PathBuf::from(
                                    "farol-sessao.frec",
                                )));
                            }
                            self.menu = None;
                        }
                    }
                });
            });
        }
        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(egui::Color32::BLACK))
            .show(ctx, |ui| {
                if let Some(f) = &self.flow.view.fallback {
                    ui.colored_label(egui::Color32::from_rgb(230, 150, 40), f.clone());
                }
                for n in &self.flow.view.notices {
                    ui.colored_label(egui::Color32::from_rgb(220, 80, 80), n);
                }
                let avail = ui.available_rect_before_wrap();
                let shown = input_map::fit(
                    Rect::new(avail.min.x, avail.min.y, avail.width(), avail.height()),
                    self.frame_size.0,
                    self.frame_size.1,
                    4.0,
                );
                let resp = ui.allocate_rect(avail, egui::Sense::click_and_drag());
                if resp.clicked() || resp.drag_started() {
                    resp.request_focus();
                }
                if resp.has_focus() {
                    // Tab, setas e Esc vao para o host, nao para o foco da GUI
                    ui.memory_mut(|m| {
                        m.set_focus_lock_filter(
                            resp.id,
                            egui::EventFilter {
                                tab: true,
                                horizontal_arrows: true,
                                vertical_arrows: true,
                                escape: true,
                            },
                        )
                    });
                }
                match &self.texture {
                    Some(t) => {
                        let r = egui::Rect::from_min_size(
                            egui::pos2(shown.x, shown.y),
                            egui::vec2(shown.w, shown.h),
                        );
                        ui.painter().image(
                            t.id(),
                            r,
                            egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                            egui::Color32::WHITE,
                        );
                    }
                    None => {
                        ui.painter().text(
                            avail.center(),
                            egui::Align2::CENTER_CENTER,
                            "aguardando o primeiro quadro...",
                            egui::FontId::proportional(18.0),
                            egui::Color32::GRAY,
                        );
                    }
                }
                let active = resp.hovered() || resp.has_focus();
                let (events, mods) = ctx.input(|i| (i.events.clone(), i.modifiers));
                let out = if active || self.input_active {
                    self.translator
                        .translate(&events, mods, shown, self.frame_size, active)
                } else {
                    Vec::new()
                };
                let mut out = out;
                if self.input_active && !active {
                    out.extend(self.translator.release_all());
                }
                self.input_active = active;
                if let Some(e) = &self.engine {
                    for ev in out {
                        e.send(Command::Input(ev));
                    }
                }
            });
        if end {
            self.disconnect();
        }
        ctx.request_repaint_after(Duration::from_millis(250));
    }

    fn ended_ui(&mut self, ctx: &egui::Context, message: &str, ok: bool) {
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(80.0);
                ui.heading(if ok {
                    "Sessao encerrada"
                } else {
                    "Nao foi possivel conectar"
                });
                if ok {
                    ui.label(message);
                } else {
                    ui.colored_label(egui::Color32::from_rgb(220, 80, 80), message);
                }
                ui.add_space(12.0);
                if ui.button("Voltar").clicked() {
                    self.flow.home();
                }
            });
        });
    }

    /// Modal de configuracoes (4 abas).
    fn settings_ui(&mut self, ctx: &egui::Context) {
        egui::Window::new("Configurações")
            .open(&mut self.settings_open)
            .show(ctx, |ui| {
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    let tabs = [
                        ("Geral", 0),
                        ("Segurança", 1),
                        ("Rede & Servidor", 2),
                        ("Avançado", 3),
                    ];
                    for (label, idx) in tabs {
                        let selected = self.settings_tab == idx;
                        if ui
                            .small_button(if selected { format!("✓ {label}") } else { label.to_string() })
                            .clicked()
                        {
                            self.settings_tab = idx;
                        }
                    }
                });
                egui::ScrollArea::vertical().show(ui, |ui| {
                    match self.settings_tab {
                        0 => {
                            let mut installed = false;
                            let mut starts_with_os = false;
                            ui.add_space(4.0);
                            if ui.button("Instalar Serviço").clicked() {
                                self.notice = Some("Instalação de serviço pendente.".into());
                            }
                            ui.checkbox(&mut installed, "Instalado como serviço");
                            ui.checkbox(&mut starts_with_os, "Iniciar com o sistema");
                            ui.small("Tema (Escuro/Claro) e comportamento ao fechar (bandeja) proximamente.");
                        }
                        1 => {
                            ui.add_space(4.0);
                            ui.add(egui::TextEdit::singleline(&mut self.form.password).password(true));
                            ui.add_space(4.0);
                            ui.add(egui::TextEdit::singleline(&mut self.form.totp).char_limit(6));
                            ui.small("2FA/TOTP e modo de aprovacao (senha, manual ou ambos) no host.");
                        }
                        2 => {
                            ui.add_space(4.0);
                            ui.label("Servidor (ip:porta)");
                            ui.text_edit_singleline(&mut self.form.server);
                            ui.checkbox(&mut self.show_tls, "Mostrar opções avançadas de TLS");
                            if self.show_tls {
                                ui.label("CA do QUIC");
                                ui.text_edit_singleline(&mut self.form.quic_ca);
                                ui.label("Nome no certificado QUIC");
                                ui.text_edit_singleline(&mut self.form.quic_name);
                                ui.label("Endereço WSS (fallback)");
                                ui.text_edit_singleline(&mut self.form.wss);
                                ui.label("CA do WSS");
                                ui.text_edit_singleline(&mut self.form.wss_ca);
                                ui.label("Nome no certificado WSS");
                                ui.text_edit_singleline(&mut self.form.wss_name);
                            }
                            ui.checkbox(&mut self.form.force_wss, "Forcar WSS (rede sem UDP)");
                            ui.checkbox(&mut self.form.no_p2p, "Sem caminho direto (so relay)");
                            ui.checkbox(
                                &mut self.form.insecure,
                                "Inseguro: nao verificar o certificado do servidor (so desenvolvimento)",
                            );
                            if self.form.insecure {
                                ui.colored_label(
                                    egui::Color32::from_rgb(230, 150, 40),
                                    "INSEGURO: a identidade do servidor depende so do TOFU.",
                                );
                            }
                        }
                        3 => {
                            ui.add_space(4.0);
                            egui::ComboBox::from_id_salt("settings_codec")
                                .selected_text(match self.form.codec {
                                    VideoCodec::RawBgra => "BGRA bruto",
                                    _ => "H.264",
                                })
                                .show_ui(ui, |ui| {
                                    ui.selectable_value(&mut self.form.codec, VideoCodec::H264, "H.264");
                                    ui.selectable_value(
                                        &mut self.form.codec,
                                        VideoCodec::RawBgra,
                                        "BGRA bruto",
                                    );
                                });
                            ui.add(egui::Slider::new(&mut self.form.fps, 1..=60));
                            ui.add(egui::DragValue::new(&mut self.form.bitrate_kbps).range(100..=100_000));
                            ui.small("Pasta de gravacoes (.frec) e exportacao de logs.");
                        }
                        _ => {}
                    }
                });
            });
    }

    /// Desenha um quadro da GUI (janela real ou teste fora de tela).
    pub fn draw(&mut self, ctx: &egui::Context) {
        self.pump(ctx);
        match self.flow.screen.clone() {
            Screen::Home => self.home_ui(ctx),
            Screen::Connecting(s) => self.connecting_ui(ctx, &s),
            Screen::Auth(r) => self.auth_ui(ctx, &r),
            Screen::Session => self.session_ui(ctx),
            Screen::Ended(m, ok) => self.ended_ui(ctx, &m, ok),
        }
        if self.settings_open {
            self.settings_ui(ctx);
        }
    }
}

impl GuiApp for ClientApp {
    fn setup(&mut self, ctx: &egui::Context) -> anyhow::Result<()> {
        crate::fonts::install(ctx)?;
        let ctx = ctx.clone();
        self.waker = Arc::new(move || ctx.request_repaint());
        Ok(())
    }

    fn ui(&mut self, ctx: &egui::Context) {
        self.draw(ctx);
    }

    fn on_close(&mut self) {
        self.disconnect();
        self.engine = None;
        self.stop_local_agent();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permissao_rapida_vira_grant_do_agente() {
        assert_eq!(grant_arg(Permissions::FULL), "full");
        assert_eq!(grant_arg(Permissions::VIEW_ONLY), "view");
        assert_eq!(grant_arg(Permissions::NONE), "none");
    }

    #[test]
    fn le_o_id_real_da_identidade_do_agente() {
        let dir = std::env::temp_dir().join(format!("farol-gui-agent-id-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let identity = farol_core::crypto::Identity::generate();
        std::fs::write(
            dir.join("identity.key"),
            identity.to_secret_bytes().as_ref(),
        )
        .unwrap();
        assert_eq!(
            read_agent_id(&dir),
            Some(identity.public_key().device_id().to_string())
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
