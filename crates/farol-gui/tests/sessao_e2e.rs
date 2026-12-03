//! Integracao da GUI com processos reais (servidor + agente):
//!
//! - motor da GUI (sem janela): conexao, video H.264 decodificado, entrada
//!   chegando ao agente em pixels do quadro, encerramento;
//! - host com senha: a GUI pede credenciais, recusa a errada, aceita a certa;
//! - aceite visual no host: agente sem `--headless`/`--accept-all`/senha
//!   chama `farol-gui consent` (resposta simulada em build de depuracao via
//!   `FAROL_GUI_TEST_CONSENT`), aceite/recusa/prazo/dialogo ausente, auditado.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use std::{fs, thread};

use farol_core::protocol::Permissions;
use farol_core::session_proto::{InputKind, MouseButton, VideoCodec};
use farol_gui::engine::{Command as Cmd, ConnectParams, Engine, EngineEvent, PathKind};

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn root() -> PathBuf {
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.pop();
    p.pop();
    p
}

fn bin(name: &str) -> PathBuf {
    root()
        .join("target")
        .join("debug")
        .join(format!("{name}{}", std::env::consts::EXE_SUFFIX))
}

fn build_all() {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    for name in ["farol-server", "farol-agent", "farol-client", "farol-gui"] {
        let ok = Command::new(&cargo)
            .args(["build", "-p", name])
            .current_dir(root())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("cargo build")
            .success();
        assert!(ok, "build {name}");
    }
}

fn setup(tag: &str) -> PathBuf {
    let base = std::env::temp_dir().join(format!("farol-gui-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    for d in ["s", "a", "c"] {
        fs::create_dir_all(base.join(d)).unwrap();
    }
    base
}

fn port(base: u16) -> String {
    format!("127.0.0.1:{}", base + (std::process::id() % 100) as u16)
}

fn wait_line(path: &Path, prefix: &str) -> String {
    for _ in 0..120 {
        if let Ok(t) = fs::read_to_string(path)
            && let Some(v) = t
                .lines()
                .find_map(|l| l.strip_prefix(prefix).map(|s| s.trim().to_string()))
            && !v.is_empty()
        {
            return v;
        }
        thread::sleep(Duration::from_millis(250));
    }
    panic!(
        "'{prefix}' nao apareceu:\n{}",
        fs::read_to_string(path).unwrap_or_default()
    );
}

fn start_server(base: &Path, addr: &str) -> ChildGuard {
    let c = Command::new(bin("farol-server"))
        .args(["--bind", addr, "--data-dir"])
        .arg(base.join("s"))
        .args(["--log", "warn"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    thread::sleep(Duration::from_secs(2));
    ChildGuard(c)
}

fn start_agent(
    base: &Path,
    addr: &str,
    extra: &[&str],
    envs: &[(&str, &str)],
) -> (ChildGuard, String) {
    let out = base.join("a.out");
    let mut cmd = Command::new(bin("farol-agent"));
    cmd.args(["--register", "--insecure", "--no-p2p", "--server", addr])
        .arg("--data-dir")
        .arg(base.join("a"))
        .args(extra)
        .args(["--log", "warn"])
        .current_dir(base.join("a"))
        .env_remove("FAROL_PASSWORD_HASH")
        .env_remove("FAROL_TOTP_SECRET")
        .env_remove("FAROL_GUI_TEST_CONSENT")
        .stdout(Stdio::from(fs::File::create(&out).unwrap()))
        .stderr(Stdio::null());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let g = ChildGuard(cmd.spawn().unwrap());
    let id = wait_line(&out, "Dispositivo : ");
    wait_line(&out, "registrado: ");
    (g, id)
}

fn params(addr: &str, base: &Path, target: &str) -> ConnectParams {
    ConnectParams {
        server: addr.parse().unwrap(),
        target: target.parse().unwrap(),
        data_dir: base.join("c"),
        quic_ca: None,
        quic_name: None,
        insecure: true,
        wss: None,
        wss_ca: None,
        wss_name: None,
        force_wss: false,
        quic_timeout: Duration::from_secs(3),
        no_p2p: true,
        p2p_timeout: Duration::from_secs(2),
        password: None,
        totp: None,
        codec: VideoCodec::H264,
        fps: 15,
        bitrate_kbps: 4000,
        openh264_lib: None,
        permissions: Permissions::FULL,
        video: true,
        monitor: None,
        wake: None,
    }
}

/// Espera um evento que satisfaca `f` (outros sao descartados).
fn wait_event(e: &Engine, secs: u64, f: impl Fn(&EngineEvent) -> bool) -> EngineEvent {
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        if let Some(ev) = e.recv_timeout(Duration::from_millis(200)) {
            if f(&ev) {
                return ev;
            }
            if let EngineEvent::Ended { .. } = ev {
                panic!("sessao terminou antes: {ev:?}");
            }
        }
    }
    panic!("evento esperado nao chegou");
}

fn wait_frames(e: &Engine, n: u64) -> (u32, u32) {
    let end = Instant::now() + Duration::from_secs(20);
    loop {
        {
            let mut s = e.frames.lock().unwrap();
            if s.decoded >= n {
                let img = s.latest.take();
                if let Some(i) = img {
                    assert_eq!(i.rgba.len(), (i.width * i.height * 4) as usize);
                    return (i.width, i.height);
                }
            }
        }
        assert!(Instant::now() < end, "quadros nao chegaram");
        thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn motor_da_gui_video_entrada_e_encerramento() {
    build_all();
    let base = setup("motor");
    let addr = port(49700);
    let _s = start_server(&base, &addr);
    let (_a, device) = start_agent(&base, &addr, &["--headless", "--accept-all"], &[]);

    let engine = Engine::start(params(&addr, &base, &device), Arc::new(|| {}));
    let ev = wait_event(&engine, 20, |e| matches!(e, EngineEvent::Connected { .. }));
    assert!(matches!(
        ev,
        EngineEvent::Connected {
            path: PathKind::RelayQuic,
            ..
        }
    ));
    let info = wait_event(&engine, 20, |e| matches!(e, EngineEvent::MediaInfo { .. }));
    assert!(matches!(
        info,
        EngineEvent::MediaInfo {
            codec: VideoCodec::H264,
            ..
        }
    ));
    let (w, h) = wait_frames(&engine, 5);
    assert_eq!((w, h), (1280, 720));
    wait_event(&engine, 5, |e| matches!(e, EngineEvent::Rtt(_)));

    // entrada: pixels do quadro (o agente headless so registra)
    for ev in [
        InputKind::MouseMove {
            x: 10,
            y: 10,
            monitor_id: 0,
        },
        InputKind::MouseMove {
            x: 640,
            y: 360,
            monitor_id: 0,
        },
        InputKind::MouseButton {
            button: MouseButton::Left,
            pressed: true,
        },
        InputKind::MouseButton {
            button: MouseButton::Left,
            pressed: false,
        },
        InputKind::Key {
            code: 0x41,
            pressed: true,
        },
        InputKind::Key {
            code: 0x41,
            pressed: false,
        },
    ] {
        engine.send(Cmd::Input(ev));
    }
    let a_out = base.join("a.out");
    let end = Instant::now() + Duration::from_secs(10);
    let lines = loop {
        let t = fs::read_to_string(&a_out).unwrap_or_default();
        let lines: Vec<String> = t
            .lines()
            .filter(|l| l.starts_with("entrada (headless"))
            .map(String::from)
            .collect();
        if lines.iter().any(|l| l.contains("code: 65, pressed: false")) || Instant::now() > end {
            break lines;
        }
        thread::sleep(Duration::from_millis(200));
    };
    assert!(
        lines
            .iter()
            .any(|l| l.contains("MouseMove { x: 640, y: 360")),
        "{lines:#?}"
    );
    // ordem preservada: botao depois do movimento, tecla depois do botao
    let pos = |needle: &str| lines.iter().position(|l| l.contains(needle)).expect(needle);
    assert!(pos("x: 640") < pos("pressed: true"));
    assert!(pos("Left, pressed: false") < pos("code: 65, pressed: true"));

    engine.send(Cmd::Disconnect);
    let end = wait_event(&engine, 10, |e| matches!(e, EngineEvent::Ended { .. }));
    assert_eq!(end, EngineEvent::Ended { error: None });
    drop(engine);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn motor_pede_senha_recusa_errada_e_aceita_certa() {
    build_all();
    let base = setup("senha");
    let addr = port(49710);
    let _s = start_server(&base, &addr);
    let hash = farol_core::access::hash_password("senha-gui-123").unwrap();
    let (_a, device) = start_agent(
        &base,
        &addr,
        &["--headless"],
        &[("FAROL_PASSWORD_HASH", &hash)],
    );
    let engine = Engine::start(params(&addr, &base, &device), Arc::new(|| {}));
    wait_event(&engine, 20, |e| matches!(e, EngineEvent::Connected { .. }));
    let req = wait_event(&engine, 20, |e| {
        matches!(e, EngineEvent::AuthRequired { .. })
    });
    assert!(format!("{req:?}").contains("senha"), "{req:?}");
    engine.send(Cmd::Auth {
        password: Some("errada".into()),
        totp: None,
    });
    wait_event(&engine, 20, |e| {
        matches!(e, EngineEvent::AuthRequired { .. })
    });
    engine.send(Cmd::Auth {
        password: Some("senha-gui-123".into()),
        totp: None,
    });
    let ok = wait_event(&engine, 20, |e| {
        matches!(e, EngineEvent::AccessGranted { .. })
    });
    assert!(matches!(ok, EngineEvent::AccessGranted { permissions } if permissions.view));
    wait_frames(&engine, 2);
    drop(engine);
    let _ = fs::remove_dir_all(&base);
}

fn audit_outcomes(base: &Path) -> Vec<String> {
    thread::sleep(Duration::from_millis(500));
    let text = fs::read_to_string(base.join("a").join("audit.jsonl")).unwrap_or_default();
    farol_core::access::parse_audit_log(&text).expect("trilha integra");
    text.lines()
        .filter_map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).ok()?;
            (v["event"]["kind"] == "consent_prompt")
                .then(|| v["event"]["outcome"].as_str().unwrap_or("").to_string())
        })
        .collect()
}

fn cli(addr: &str, base: &Path, device: &str) -> (bool, String) {
    let out = Command::new(bin("farol-client"))
        .args(["--server", addr, "--insecure", "--no-p2p", "--data-dir"])
        .arg(base.join("c"))
        .args(["--connect", device, "--chat", "ola", "--log", "warn"])
        .env_remove("FAROL_ACCESS_PASSWORD")
        .env_remove("FAROL_ACCESS_TOTP")
        .output()
        .unwrap();
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

/// Sem `--headless`: o agente pergunta ao usuario local pelo `farol-gui`.
/// O cliente so usa chat (nada de captura ou injecao no desktop real).
#[test]
fn aceite_visual_no_host_aceita_recusa_prazo_e_ausente() {
    build_all();
    let gui = bin("farol-gui");
    let gui = gui.to_str().unwrap();
    let cases: [(&str, &[&str], bool, &str); 4] = [
        ("accept", &[], true, "accept"),
        ("reject", &[], false, "reject"),
        ("wait", &["--consent-timeout-secs", "5"], false, "timeout"),
        (
            "accept",
            &["--consent-ui", "nao-existe-farol-gui"],
            false,
            "unavailable",
        ),
    ];
    for (i, (answer, extra, accepted, outcome)) in cases.into_iter().enumerate() {
        let base = setup(&format!("aceite{i}"));
        let addr = port(49720 + i as u16 * 2);
        let _s = start_server(&base, &addr);
        let mut args = vec!["--consent-ui", gui];
        if extra.first() == Some(&"--consent-ui") {
            args = extra.to_vec();
        } else {
            args.extend_from_slice(extra);
        }
        let (_a, device) = start_agent(&base, &addr, &args, &[("FAROL_GUI_TEST_CONSENT", answer)]);
        let t0 = Instant::now();
        let (ok, out) = cli(&addr, &base, &device);
        assert_eq!(ok, accepted, "{answer}: {out}");
        if accepted {
            assert!(out.contains("sessao pronta"), "{out}");
        } else {
            assert!(out.contains("Denied"), "{out}");
        }
        if answer == "wait" {
            // prazo 5 s + 5 s de folga do agente, antes dos 30 s do servidor
            assert!(t0.elapsed() < Duration::from_secs(25), "{:?}", t0.elapsed());
        }
        let outcomes = audit_outcomes(&base);
        assert_eq!(outcomes.len(), 1, "{outcomes:?}");
        assert!(outcomes[0].starts_with(outcome), "{outcomes:?}");
        let a_out = fs::read_to_string(base.join("a.out")).unwrap_or_default();
        assert!(
            a_out.contains("aceite: perguntando ao usuario local"),
            "{a_out}"
        );
        let _ = fs::remove_dir_all(&base);
    }
}
