//! Telas do controlador: conexao + recentes, autenticacao, sessao e fim.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use farol_core::session_proto::VideoCodec;

use crate::engine::{Command, DecodedImage, Engine, Waker};
use crate::input_map::{self, InputTranslator, Rect};
use crate::recents::Recents;
use crate::shell::GuiApp;
use crate::state::{ConnectForm, Flow, FpsMeter, Screen};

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
}

impl ClientApp {
    /// Nova aplicacao (le recentes; arquivo corrompido vira aviso).
    pub fn new(data_dir: PathBuf, openh264_lib: Option<PathBuf>) -> Self {
        let mut errors = Vec::new();
        let recents = Recents::load(&data_dir).unwrap_or_else(|e| {
            errors.push(format!("{e:#}"));
            Recents::default()
        });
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
        egui::SidePanel::left("recentes")
            .resizable(true)
            .default_width(260.0)
            .show(ctx, |ui| {
                ui.heading("Conexoes");
                ui.small("Favoritos primeiro; senhas nunca sao gravadas.");
                ui.separator();
                let mut pick = None;
                let mut star = None;
                let mut remove = None;
                egui::ScrollArea::vertical().show(ui, |ui| {
                    if self.recents.entries.is_empty() {
                        ui.label("Nenhuma conexao ainda.");
                    }
                    for (i, r) in self.recents.entries.iter().enumerate() {
                        ui.horizontal(|ui| {
                            if ui
                                .small_button(if r.favorite { "*" } else { "o" })
                                .on_hover_text("favorito")
                                .clicked()
                            {
                                star = Some(i);
                            }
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
                                pick = Some(i);
                            }
                            if ui.small_button("x").on_hover_text("remover").clicked() {
                                remove = Some(i);
                            }
                        });
                    }
                });
                let changed = pick.is_some() || star.is_some() || remove.is_some();
                if let Some(i) = pick
                    && let Some(r) = self.recents.entries.get(i).cloned()
                {
                    self.form.apply_recent(&r);
                }
                if let Some(i) = star {
                    self.recents.toggle_favorite(i);
                }
                if let Some(i) = remove {
                    self.recents.remove(i);
                }
                if changed
                    && (star.is_some() || remove.is_some())
                    && let Err(e) = self.recents.save(&self.data_dir)
                {
                    self.errors.push(format!("{e:#}"));
                }
            });
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.heading("Conectar a um host");
            ui.add_space(6.0);
            let mut go = false;
            egui::Grid::new("form")
                .num_columns(2)
                .spacing([12.0, 8.0])
                .show(ui, |ui| {
                    ui.label("Servidor (ip:porta)");
                    ui.text_edit_singleline(&mut self.form.server);
                    ui.end_row();
                    ui.label("ID do host");
                    let r = ui.text_edit_singleline(&mut self.form.target);
                    go |= r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    ui.end_row();
                    ui.label("Senha (se o host pedir)");
                    ui.add(egui::TextEdit::singleline(&mut self.form.password).password(true));
                    ui.end_row();
                    ui.label("Codigo TOTP");
                    ui.add(egui::TextEdit::singleline(&mut self.form.totp).char_limit(6));
                    ui.end_row();
                    ui.label("Codec");
                    egui::ComboBox::from_id_salt("codec")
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
                    ui.end_row();
                    ui.label("Quadros por segundo");
                    ui.add(egui::Slider::new(&mut self.form.fps, 1..=60));
                    ui.end_row();
                    ui.label("Taxa (kbps)");
                    ui.add(egui::DragValue::new(&mut self.form.bitrate_kbps).range(100..=100_000));
                    ui.end_row();
                });
            ui.add_space(6.0);
            ui.checkbox(&mut self.show_tls, "Opcoes de TLS e transporte");
            if self.show_tls {
                egui::Grid::new("tls")
                    .num_columns(2)
                    .spacing([12.0, 6.0])
                    .show(ui, |ui| {
                        ui.label("CA do QUIC (PEM)");
                        ui.text_edit_singleline(&mut self.form.quic_ca);
                        ui.end_row();
                        ui.label("Nome no certificado QUIC");
                        ui.text_edit_singleline(&mut self.form.quic_name);
                        ui.end_row();
                        ui.label("Fallback WSS (host:porta)");
                        ui.text_edit_singleline(&mut self.form.wss);
                        ui.end_row();
                        ui.label("CA do WSS (PEM)");
                        ui.text_edit_singleline(&mut self.form.wss_ca);
                        ui.end_row();
                        ui.label("Nome no certificado WSS");
                        ui.text_edit_singleline(&mut self.form.wss_name);
                        ui.end_row();
                    });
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
            ui.add_space(10.0);
            if ui
                .add(egui::Button::new("Conectar").min_size(egui::vec2(140.0, 32.0)))
                .clicked()
            {
                go = true;
            }
            for e in &self.errors {
                ui.colored_label(egui::Color32::from_rgb(220, 80, 80), e);
            }
            if go {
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
        let fps = self.fps.update(Instant::now(), self.decoded);
        let mut end = false;
        egui::TopBottomPanel::top("status").show(ctx, |ui| {
            ui.horizontal_wrapped(|ui| {
                let v = &self.flow.view;
                ui.strong(v.path.map(|p| p.label()).unwrap_or("-"));
                ui.separator();
                ui.label(format!(
                    "codec {}",
                    match self.frame_codec.or(v.codec) {
                        Some(VideoCodec::H264) => "H.264",
                        Some(VideoCodec::RawBgra) => "BGRA bruto",
                        Some(VideoCodec::Vp9) => "VP9",
                        None => "-",
                    }
                ));
                ui.separator();
                ui.label(format!("{fps:.0} fps"));
                ui.separator();
                ui.label(match v.rtt_ms {
                    Some(ms) => format!("RTT {ms:.0} ms"),
                    None => "RTT -".into(),
                });
                ui.separator();
                ui.label(format!("{}x{}", self.frame_size.0, self.frame_size.1));
                ui.separator();
                ui.monospace(&v.peer).on_hover_text(format!(
                    "impressao digital {}\ncaptura: {}\nencoder: {}",
                    v.fingerprint, v.capture, v.encoder
                ));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Encerrar sessao").clicked() {
                        end = true;
                    }
                });
            });
            if let Some(f) = &self.flow.view.fallback {
                ui.colored_label(egui::Color32::from_rgb(230, 150, 40), f);
            }
            for n in &self.flow.view.notices {
                ui.colored_label(egui::Color32::from_rgb(220, 80, 80), n);
            }
        });
        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(egui::Color32::BLACK))
            .show(ctx, |ui| {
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
    }
}
