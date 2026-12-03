//! Telas desenhadas fora de tela (sem janela nem GPU): `egui::Context::run`
//! com entrada sintetica, tessellation incluida. Pega panico de layout,
//! fonte ausente e regressao de fluxo. Sem fonte do sistema, o teste so
//! registra e sai (ambiente sem fontes nao roda a GUI de qualquer forma).

use std::time::Duration;

use egui::{Event, Modifiers, PointerButton, Pos2, RawInput, Rect, Vec2};
use farol_core::protocol::Permissions;
use farol_core::session_proto::VideoCodec;
use farol_gui::app::ClientApp;
use farol_gui::consent::{ConsentApp, ConsentRequest, Decision};
use farol_gui::engine::{DecodedImage, PathKind};
use farol_gui::state::Screen;

fn ctx() -> Option<egui::Context> {
    let ctx = egui::Context::default();
    match farol_gui::fonts::install(&ctx) {
        Ok(_) => Some(ctx),
        Err(e) => {
            eprintln!("sem fonte do sistema, teste ignorado: {e:#}");
            None
        }
    }
}

fn input(events: Vec<Event>) -> RawInput {
    RawInput {
        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 800.0))),
        events,
        ..RawInput::default()
    }
}

/// Roda um quadro e tessela (o que a janela real faria antes de pintar).
fn frame(ctx: &egui::Context, events: Vec<Event>, mut ui: impl FnMut(&egui::Context)) -> usize {
    let out = ctx.run(input(events), |c| ui(c));
    ctx.tessellate(out.shapes, out.pixels_per_point).len()
}

#[test]
fn cliente_desenha_inicio_sessao_e_fim_sem_janela() {
    let Some(ctx) = ctx() else { return };
    let dir = std::env::temp_dir().join(format!("farol-gui-offscreen-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut app = ClientApp::new(dir.clone(), None);
    // inicio: dois quadros (o egui mede no primeiro)
    for _ in 0..2 {
        assert!(frame(&ctx, vec![], |c| app.draw(c)) > 0);
    }
    assert_eq!(app.flow.screen, Screen::Home);

    // conectar com formulario invalido mostra erros e nao sai da tela
    app.form.target = "invalido".into();
    app.form.server = "x".into();
    // botao "Conectar": validacao direta pelo estado (o clique depende do layout)
    assert!(app.form.validate(&dir, None).is_err_and(|e| e.len() == 2));

    // sessao com quadro sintetico 640x360 e ponteiro/clique/tecla em cima
    app.flow.start();
    app.flow
        .on_event(farol_gui::engine::EngineEvent::Connected {
            path: PathKind::RelayQuic,
            peer: "HOST-TESTE".into(),
            fingerprint: "AB12".into(),
        });
    assert_eq!(app.flow.screen, Screen::Session);
    let rgba: Vec<u8> = (0..640 * 360).flat_map(|_| [0, 128, 255, 255]).collect();
    app.show_image(
        &ctx,
        DecodedImage {
            width: 640,
            height: 360,
            rgba,
            codec: VideoCodec::H264,
        },
    );
    assert_eq!(app.frame_size(), (640, 360));
    let center = Pos2::new(640.0, 420.0);
    let events = vec![
        Event::PointerMoved(center),
        Event::PointerButton {
            pos: center,
            button: PointerButton::Primary,
            pressed: true,
            modifiers: Modifiers::NONE,
        },
        Event::PointerButton {
            pos: center,
            button: PointerButton::Primary,
            pressed: false,
            modifiers: Modifiers::NONE,
        },
        Event::Key {
            key: egui::Key::A,
            physical_key: Some(egui::Key::A),
            pressed: true,
            repeat: false,
            modifiers: Modifiers::NONE,
        },
    ];
    for evs in [vec![], events, vec![]] {
        assert!(frame(&ctx, evs, |c| app.draw(c)) > 0);
    }
    assert_eq!(app.flow.screen, Screen::Session);

    // fim com erro
    app.flow.on_event(farol_gui::engine::EngineEvent::Ended {
        error: Some("recusado pelo host".into()),
    });
    assert!(frame(&ctx, vec![], |c| app.draw(c)) > 0);
    assert!(matches!(app.flow.screen, Screen::Ended(_, false)));
    let _ = std::fs::remove_dir_all(&dir);
}

fn request(timeout: Duration) -> ConsentRequest {
    ConsentRequest {
        session: "s".into(),
        peer: "K7QX-3M2A-TEST".into(),
        fingerprint: "A1B2-C3D4".into(),
        permissions: Permissions::ALL,
        timeout,
    }
}

#[test]
fn dialogo_de_aceite_esc_recusa_e_prazo_vence() {
    let Some(ctx) = ctx() else { return };
    let mut app = ConsentApp::new(request(Duration::from_secs(30)));
    assert!(frame(&ctx, vec![], |c| app.draw(c)) > 0);
    assert_eq!(app.state.decision(), None);
    // Enter nao aceita
    let enter = Event::Key {
        key: egui::Key::Enter,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: Modifiers::NONE,
    };
    frame(&ctx, vec![enter], |c| app.draw(c));
    assert_eq!(app.state.decision(), None);
    let esc = Event::Key {
        key: egui::Key::Escape,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: Modifiers::NONE,
    };
    frame(&ctx, vec![esc], |c| app.draw(c));
    assert_eq!(app.state.decision(), Some(Decision::Reject));

    let mut app = ConsentApp::new(request(Duration::from_millis(200)));
    frame(&ctx, vec![], |c| app.draw(c));
    std::thread::sleep(Duration::from_millis(300));
    frame(&ctx, vec![], |c| app.draw(c));
    assert_eq!(app.state.decision(), Some(Decision::Timeout));
}

#[test]
fn dialogo_de_aceite_clique_em_aceitar() {
    let Some(ctx) = ctx() else { return };
    let mut app = ConsentApp::new(request(Duration::from_secs(30)));
    // primeiro quadro: acha o botao "Aceitar" pelo texto renderizado
    let out = ctx.run(input(vec![]), |c| app.draw(c));
    let pos = find_text(&out.shapes, "Aceitar").expect("botao Aceitar desenhado");
    for pressed in [true, false] {
        frame(
            &ctx,
            vec![
                Event::PointerMoved(pos),
                Event::PointerButton {
                    pos,
                    button: PointerButton::Primary,
                    pressed,
                    modifiers: Modifiers::NONE,
                },
            ],
            |c| app.draw(c),
        );
    }
    assert_eq!(app.state.decision(), Some(Decision::Accept));
}

fn find_text(shapes: &[egui::epaint::ClippedShape], needle: &str) -> Option<Pos2> {
    shapes.iter().find_map(|s| match &s.shape {
        egui::Shape::Text(t) if t.galley.text() == needle => {
            Some(t.pos + t.galley.rect.center().to_vec2())
        }
        _ => None,
    })
}
