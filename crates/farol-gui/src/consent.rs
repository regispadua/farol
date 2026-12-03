//! Dialogo de aceite no host (`farol-gui consent ...`), chamado pelo agente.
//!
//! Recusa e o padrao: fechar a janela, apertar Esc ou deixar o prazo vencer
//! recusa; aceitar exige clicar no botao (Enter nao aceita).

use std::time::{Duration, Instant};

use farol_core::protocol::Permissions;

use crate::shell::GuiApp;

/// Decisao.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Aceitou.
    Accept,
    /// Recusou.
    Reject,
    /// Prazo vencido.
    Timeout,
}

impl Decision {
    /// Texto impresso para o agente.
    pub fn as_str(self) -> &'static str {
        match self {
            Decision::Accept => "accept",
            Decision::Reject => "reject",
            Decision::Timeout => "timeout",
        }
    }

    /// Codigo de saida (0 so para aceite).
    pub fn exit_code(self) -> i32 {
        match self {
            Decision::Accept => 0,
            Decision::Reject => 1,
            Decision::Timeout => 2,
        }
    }

    /// Le `accept|reject|timeout`.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "accept" => Some(Decision::Accept),
            "reject" => Some(Decision::Reject),
            "timeout" => Some(Decision::Timeout),
            _ => None,
        }
    }
}

/// Pedido mostrado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentRequest {
    /// Sessao.
    pub session: String,
    /// ID do dispositivo solicitante.
    pub peer: String,
    /// Impressao digital da chave do solicitante.
    pub fingerprint: String,
    /// Permissoes pedidas.
    pub permissions: Permissions,
    /// Prazo.
    pub timeout: Duration,
}

/// Linhas de permissao: (texto, sensivel).
pub fn permission_lines(p: &Permissions) -> Vec<(&'static str, bool)> {
    let mut v = Vec::new();
    for (on, text, sensitive) in [
        (p.view, "ver a tela", false),
        (p.input, "controlar mouse e teclado", false),
        (p.clipboard, "area de transferencia", false),
        (p.files, "enviar e receber arquivos", false),
        (p.chat, "chat", false),
        (
            p.privacy,
            "modo privacidade (cobre esta tela durante a sessao)",
            true,
        ),
        (
            p.record,
            "gravar a sessao no computador de quem acessa",
            true,
        ),
        (
            p.wake,
            "Wake-on-LAN (acordar outros computadores desta rede)",
            true,
        ),
    ] {
        if on {
            v.push((text, sensitive));
        }
    }
    v
}

/// Rotulo curto do pacote pedido (`full`, `full + privacy`, ...).
pub fn permissions_summary(p: &Permissions) -> String {
    let base = Permissions {
        privacy: false,
        record: false,
        wake: false,
        ..*p
    };
    let mut parts = vec![if base == Permissions::FULL {
        "full".to_string()
    } else {
        base.to_list()
    }];
    for (on, name) in [
        (p.privacy, "privacy"),
        (p.record, "record"),
        (p.wake, "wake"),
    ] {
        if on {
            parts.push(name.into());
        }
    }
    parts.join(" + ")
}

/// Estado do dialogo (sem egui).
#[derive(Debug, Clone)]
pub struct ConsentState {
    started: Instant,
    timeout: Duration,
    decision: Option<Decision>,
}

impl ConsentState {
    /// Comeca a contar agora.
    pub fn new(timeout: Duration, now: Instant) -> Self {
        Self {
            started: now,
            timeout,
            decision: None,
        }
    }

    /// Tempo restante.
    pub fn remaining(&self, now: Instant) -> Duration {
        self.timeout
            .saturating_sub(now.saturating_duration_since(self.started))
    }

    /// Vence o prazo, se for o caso.
    pub fn tick(&mut self, now: Instant) -> Option<Decision> {
        if self.decision.is_none() && self.remaining(now).is_zero() {
            self.decision = Some(Decision::Timeout);
        }
        self.decision
    }

    /// Decide (a primeira decisao vale).
    pub fn decide(&mut self, d: Decision) {
        self.decision.get_or_insert(d);
    }

    /// Decisao tomada.
    pub fn decision(&self) -> Option<Decision> {
        self.decision
    }
}

/// Janela do dialogo.
pub struct ConsentApp {
    /// Pedido.
    pub request: ConsentRequest,
    /// Estado.
    pub state: ConsentState,
}

impl ConsentApp {
    /// Novo dialogo.
    pub fn new(request: ConsentRequest) -> Self {
        let state = ConsentState::new(request.timeout, Instant::now());
        Self { request, state }
    }

    /// Desenha (usado pela janela e pelo teste fora de tela).
    pub fn draw(&mut self, ctx: &egui::Context) {
        let now = Instant::now();
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            self.state.decide(Decision::Reject);
        }
        if self.state.tick(now).is_some() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }
        let remaining = self.state.remaining(now).as_secs() + 1;
        let req = &self.request;
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.add_space(4.0);
            ui.heading("Pedido de acesso remoto");
            ui.label("Um dispositivo quer acessar este computador pelo Farol.");
            ui.add_space(8.0);
            egui::Grid::new("pedido").num_columns(2).show(ui, |ui| {
                ui.label("Dispositivo:");
                ui.monospace(&req.peer);
                ui.end_row();
                ui.label("Impressao digital:");
                ui.monospace(&req.fingerprint);
                ui.end_row();
                ui.label("Permissoes pedidas:");
                ui.monospace(permissions_summary(&req.permissions));
                ui.end_row();
            });
            ui.add_space(6.0);
            for (text, sensitive) in permission_lines(&req.permissions) {
                if sensitive {
                    ui.colored_label(
                        egui::Color32::from_rgb(230, 150, 40),
                        format!("- {text} (sensivel)"),
                    );
                } else {
                    ui.label(format!("- {text}"));
                }
            }
            ui.add_space(6.0);
            ui.small("O host concede no maximo o que o administrador liberou (--grant).");
            ui.small("So aceite se voce reconhece quem esta pedindo.");
            ui.add_space(10.0);
            ui.label(format!("Recusa automatica em {remaining} s."));
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui
                    .add(egui::Button::new("Recusar").min_size(egui::vec2(120.0, 32.0)))
                    .clicked()
                {
                    self.state.decide(Decision::Reject);
                }
                if ui
                    .add(egui::Button::new("Aceitar").min_size(egui::vec2(120.0, 32.0)))
                    .clicked()
                {
                    self.state.decide(Decision::Accept);
                }
            });
        });
        if self.state.decision().is_some() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        ctx.request_repaint_after(Duration::from_millis(250));
    }
}

impl GuiApp for ConsentApp {
    fn setup(&mut self, ctx: &egui::Context) -> anyhow::Result<()> {
        crate::fonts::install(ctx)?;
        Ok(())
    }

    fn ui(&mut self, ctx: &egui::Context) {
        self.draw(ctx);
    }

    fn on_close(&mut self) {
        self.state.decide(Decision::Reject);
    }

    fn wants_close(&self) -> bool {
        self.state.decision().is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prazo_decisao_unica_e_recusa_padrao() {
        let t0 = Instant::now();
        let mut s = ConsentState::new(Duration::from_secs(10), t0);
        assert_eq!(s.tick(t0 + Duration::from_secs(9)), None);
        assert_eq!(
            s.remaining(t0 + Duration::from_secs(4)),
            Duration::from_secs(6)
        );
        assert_eq!(
            s.tick(t0 + Duration::from_secs(10)),
            Some(Decision::Timeout)
        );
        s.decide(Decision::Accept); // tarde demais
        assert_eq!(s.decision(), Some(Decision::Timeout));

        let mut s = ConsentState::new(Duration::from_secs(10), t0);
        s.decide(Decision::Reject);
        s.decide(Decision::Accept);
        assert_eq!(s.decision(), Some(Decision::Reject));
        assert_eq!(Decision::Accept.exit_code(), 0);
        assert_ne!(Decision::Timeout.exit_code(), 0);
        assert_eq!(Decision::parse("accept"), Some(Decision::Accept));
        assert_eq!(Decision::parse("sim"), None);
    }

    #[test]
    fn resumo_e_linhas_de_permissao() {
        assert_eq!(permissions_summary(&Permissions::FULL), "full");
        let all = Permissions::ALL;
        assert_eq!(permissions_summary(&all), "full + privacy + record + wake");
        let lines = permission_lines(&all);
        assert_eq!(lines.len(), 8);
        assert_eq!(lines.iter().filter(|(_, s)| *s).count(), 3);
        assert_eq!(permissions_summary(&Permissions::VIEW_ONLY), "view,chat");
    }
}
