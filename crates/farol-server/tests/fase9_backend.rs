//! E2E do refinamento de backend (Fase 6 do roadmap / rodada 9):
//!
//! - transporte binario de video (protocolo v3) pelo relay QUIC, pelo QUIC
//!   direto P2P e pelo fallback WSS;
//! - modo privacidade (headless: estado simulado) com prazo, desligamento e
//!   auditoria;
//! - gravacao local selada (cadeia SHA-256 + Ed25519), verificacao,
//!   exportacao H.264 e deteccao de adulteracao;
//! - Wake-on-LAN pelo agente (receptor UDP local), politica de destino do host
//!   e envio local pelo controlador;
//! - tudo negado (e auditado) quando o `--grant` do host nao inclui a acao.

use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use std::{fs, thread};

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn workspace_root() -> PathBuf {
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.pop();
    p.pop();
    p
}

fn bin(name: &str) -> String {
    let mut p = workspace_root();
    p.push("target");
    p.push("debug");
    p.push(format!("{name}{}", std::env::consts::EXE_SUFFIX));
    p.to_string_lossy().into_owned()
}

fn build_all() {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    for name in ["farol-server", "farol-agent", "farol-client"] {
        let status = Command::new(&cargo)
            .args(["build", "-p", name])
            .current_dir(workspace_root())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("cargo build");
        assert!(status.success(), "build {name} failed");
    }
}

fn wait_for_line(out_path: &Path, prefix: &str) -> String {
    for _ in 0..80 {
        if let Ok(out) = fs::read_to_string(out_path)
            && let Some(v) = out
                .lines()
                .find_map(|l| l.strip_prefix(prefix).map(|s| s.trim().to_string()))
            && !v.is_empty()
        {
            return v;
        }
        thread::sleep(Duration::from_millis(250));
    }
    panic!(
        "'{prefix}' nao apareceu em {}:\n{}",
        out_path.display(),
        fs::read_to_string(out_path).unwrap_or_default()
    );
}

fn setup(tag: &str) -> PathBuf {
    let base = std::env::temp_dir().join(format!("farol-fase9-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    for d in ["s", "a", "c"] {
        fs::create_dir_all(base.join(d)).unwrap();
    }
    base
}

fn port(base: u16) -> String {
    format!("127.0.0.1:{}", base + (std::process::id() % 100) as u16)
}

fn start_server(base: &Path, addr: &str, wss: Option<&str>) -> ChildGuard {
    let out = fs::File::create(base.join("s.out")).unwrap();
    let mut cmd = Command::new(bin("farol-server"));
    cmd.args(["--bind", addr, "--data-dir"])
        .arg(base.join("s"))
        .args(["--log", "warn"]);
    if let Some(w) = wss {
        cmd.args(["--wss-bind", w]);
    }
    let server = cmd
        .stdout(Stdio::from(out))
        .stderr(Stdio::null())
        .spawn()
        .expect("server spawn");
    thread::sleep(Duration::from_secs(2));
    ChildGuard(server)
}

/// Sobe o agente headless (`--accept-all`, `--insecure`) e devolve (guarda, ID).
fn start_agent(base: &Path, addr: &str, extra: &[&str]) -> (ChildGuard, String) {
    let a_out = base.join("a.out");
    let a_file = fs::File::create(&a_out).unwrap();
    let child = Command::new(bin("farol-agent"))
        .args([
            "--register",
            "--insecure",
            "--accept-all",
            "--headless",
            "--server",
            addr,
        ])
        .arg("--data-dir")
        .arg(base.join("a"))
        .args(extra)
        .args(["--log", "warn"])
        .current_dir(base.join("a"))
        .env_remove("FAROL_PASSWORD_HASH")
        .env_remove("FAROL_TOTP_SECRET")
        .env_remove("FAROL_OPENH264_LIB")
        .env_remove("FAROL_WSS")
        .stdout(Stdio::from(a_file))
        .stderr(Stdio::null())
        .spawn()
        .expect("agent spawn");
    let guard = ChildGuard(child);
    let device = wait_for_line(&a_out, "Dispositivo : ");
    wait_for_line(&a_out, "registrado: ");
    (guard, device)
}

fn client(addr: &str, data_dir: &Path, args: &[&str]) -> (bool, String) {
    let out = Command::new(bin("farol-client"))
        .args(["--server", addr, "--insecure", "--data-dir"])
        .arg(data_dir)
        .args(args)
        .args(["--log", "warn"])
        .env_remove("FAROL_ACCESS_PASSWORD")
        .env_remove("FAROL_ACCESS_TOTP")
        .env_remove("FAROL_OPENH264_LIB")
        .env_remove("FAROL_WSS")
        .output()
        .expect("client run");
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), all)
}

/// Eventos da trilha de auditoria do agente (`kind` + linha inteira).
fn audit(base: &Path) -> Vec<(String, String)> {
    thread::sleep(Duration::from_millis(500));
    let text = fs::read_to_string(base.join("a").join("audit.jsonl")).unwrap_or_default();
    // a cadeia continua integra com os eventos novos
    farol_core::access::parse_audit_log(&text).expect("trilha integra");
    text.lines()
        .map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).unwrap();
            let kind = v["event"]["kind"]
                .as_str()
                .or_else(|| v["kind"].as_str())
                .unwrap_or_default()
                .to_string();
            (kind, l.to_string())
        })
        .collect()
}

fn count_frames(all: &str) -> usize {
    all.lines()
        .filter(|l| l.starts_with("quadro recebido"))
        .count()
}

/// Video H.264/bruto no formato binario v3 pelos tres caminhos.
#[test]
fn video_binario_pelo_relay_p2p_e_wss_e2e() {
    build_all();
    let base = setup("bin");
    let addr = port(49100);
    let wss = port(49200);
    let _server = start_server(&base, &addr, Some(&wss));
    let (_agent, device) = start_agent(&base, &addr, &[]);
    let (ok, reg) = client(&addr, &base.join("c"), &["--register"]);
    assert!(ok, "{reg}");

    // relay do servidor (QUIC)
    let (ok, all) = client(
        &addr,
        &base.join("c"),
        &[
            "--connect",
            &device,
            "--no-p2p",
            "--test-screen",
            "--codec",
            "h264",
            "--frames",
            "5",
        ],
    );
    assert!(ok, "{all}");
    assert!(all.contains("caminho: relay"), "{all}");
    assert_eq!(count_frames(&all), 5, "{all}");
    assert!(
        all.contains("video: 5 quadro(s) recebido(s), 5 decodificado(s), 0 erro(s)"),
        "{all}"
    );

    // QUIC direto P2P, BGRA bruto (fragmentos de 60 KiB)
    let (ok, all) = client(
        &addr,
        &base.join("c"),
        &[
            "--connect",
            &device,
            "--test-screen",
            "--codec",
            "raw",
            "--frames",
            "2",
        ],
    );
    assert!(ok, "{all}");
    assert!(all.contains("caminho: direto p2p"), "{all}");
    assert_eq!(count_frames(&all), 2, "{all}");
    assert!(all.contains("codec=RawBgra"), "{all}");

    // fallback WSS: UDP do servidor "bloqueado" para o cliente
    let blackhole = UdpSocket::bind("127.0.0.1:0").unwrap();
    let blocked = blackhole.local_addr().unwrap().to_string();
    let (ok, all) = client(
        &blocked,
        &base.join("c"),
        &[
            "--wss",
            &wss,
            "--quic-timeout-ms",
            "1500",
            "--connect",
            &device,
            "--test-screen",
            "--codec",
            "h264",
            "--frames",
            "3",
        ],
    );
    assert!(ok, "{all}");
    assert!(all.contains("transporte: wss fallback"), "{all}");
    assert_eq!(count_frames(&all), 3, "{all}");
    assert!(
        all.contains("video: 3 quadro(s) recebido(s), 3 decodificado(s), 0 erro(s)"),
        "{all}"
    );
    drop(blackhole);
    let _ = fs::remove_dir_all(&base);
}

/// Modo privacidade: liga/desliga, prazo vencido avisado e auditado.
#[test]
fn privacidade_headless_prazo_e_auditoria_e2e() {
    build_all();
    let base = setup("priv");
    let addr = port(49300);
    let _server = start_server(&base, &addr, None);
    let (_agent, device) = start_agent(&base, &addr, &["--grant", "full,privacy"]);
    let (ok, reg) = client(&addr, &base.join("c"), &["--register"]);
    assert!(ok, "{reg}");

    // liga e desliga explicitamente no fim da sessao
    let (ok, all) = client(
        &addr,
        &base.join("c"),
        &[
            "--connect",
            &device,
            "--no-p2p",
            "--privacy",
            "--chat",
            "oi",
        ],
    );
    assert!(ok, "{all}");
    assert!(
        all.contains("privacidade: ativo=true tela_oculta=false entrada_bloqueada=false"),
        "{all}"
    );
    assert!(all.contains("simulado"), "{all}");
    assert!(all.contains("privacidade: ativo=false"), "{all}");
    assert!(all.contains("(desligado)"), "{all}");

    // prazo de 2 s vence com a sessao aberta: o host libera e avisa
    let (ok, all) = client(
        &addr,
        &base.join("c"),
        &[
            "--connect",
            &device,
            "--no-p2p",
            "--privacy",
            "--privacy-lease",
            "2",
            "--privacy-hold-secs",
            "8",
        ],
    );
    assert!(ok, "{all}");
    assert!(all.contains("expira_em="), "{all}");
    assert!(all.contains("(prazo vencido)"), "{all}");

    let events = audit(&base);
    let privacy: Vec<_> = events
        .iter()
        .filter(|(k, _)| k == "privacy_changed")
        .map(|(_, l)| l.as_str())
        .collect();
    assert!(privacy.len() >= 4, "{privacy:#?}");
    assert!(
        privacy.iter().any(|l| l.contains("prazo vencido")),
        "{privacy:#?}"
    );
    assert!(
        privacy
            .iter()
            .any(|l| l.contains("\"enabled\":true") && l.contains("pedido=true")),
        "{privacy:#?}"
    );
    let _ = fs::remove_dir_all(&base);
}

/// Gravacao local selada, verificada, exportada; adulteracao detectada.
#[test]
fn gravacao_selada_verificada_e_exportada_e2e() {
    build_all();
    let base = setup("rec");
    let addr = port(49400);
    let _server = start_server(&base, &addr, None);
    let (_agent, device) = start_agent(&base, &addr, &["--grant", "full,record"]);
    let (ok, reg) = client(&addr, &base.join("c"), &["--register"]);
    assert!(ok, "{reg}");

    let rec = base.join("sessao.frec");
    let (ok, all) = client(
        &addr,
        &base.join("c"),
        &[
            "--connect",
            &device,
            "--no-p2p",
            "--test-screen",
            "--codec",
            "h264",
            "--frames",
            "4",
            "--record",
            rec.to_str().unwrap(),
        ],
    );
    assert!(ok, "{all}");
    assert!(all.contains("gravacao: host avisado"), "{all}");
    assert!(all.contains("gravacao: 4 quadro(s)"), "{all}");
    assert!(all.contains("selada"), "{all}");

    // verificacao pela CLI + exportacao Annex B
    let h264 = base.join("sessao.h264");
    let (ok, out) = client(
        &addr,
        &base.join("c"),
        &[
            "--verify-recording",
            rec.to_str().unwrap(),
            "--export-h264",
            h264.to_str().unwrap(),
        ],
    );
    assert!(ok, "{out}");
    assert!(out.contains("selo Ed25519 valido"), "{out}");
    assert!(out.contains(&format!("host       : {device}")), "{out}");
    assert!(out.contains("quadros    : 4"), "{out}");
    assert!(out.contains("exportado: 4 quadro(s) H.264"), "{out}");
    let stream = fs::read(&h264).unwrap();
    assert!(
        stream.starts_with(&[0, 0, 0, 1]) || stream.starts_with(&[0, 0, 1]),
        "Annex B"
    );

    // verificacao na biblioteca: metadados e midia registrada
    let v = farol_core::recording::verify(fs::File::open(&rec).unwrap()).unwrap();
    assert!(v.sealed);
    assert_eq!(v.frames.len(), 4);
    assert!(v.frames[0].keyframe);
    assert_eq!(v.header.host, device);
    assert_eq!(v.media_info.len(), 1);
    assert!(v.media_info[0].contains("fonte sintetica"));

    // um byte adulterado no meio quebra a cadeia
    let mut bytes = fs::read(&rec).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x01;
    let bad = base.join("adulterada.frec");
    fs::write(&bad, &bytes).unwrap();
    let (ok, out) = client(
        &addr,
        &base.join("c"),
        &["--verify-recording", bad.to_str().unwrap()],
    );
    assert!(!ok, "{out}");
    assert!(out.contains("invalida ou adulterada"), "{out}");

    // nao sobrescreve gravacao existente
    let (ok, out) = client(
        &addr,
        &base.join("c"),
        &[
            "--connect",
            &device,
            "--no-p2p",
            "--test-screen",
            "--frames",
            "1",
            "--record",
            rec.to_str().unwrap(),
        ],
    );
    assert!(!ok, "{out}");

    let events = audit(&base);
    let recs: Vec<_> = events
        .iter()
        .filter(|(k, _)| k == "recording_changed")
        .map(|(_, l)| l.as_str())
        .collect();
    assert!(
        recs.iter().any(|l| l.contains("\"active\":true")),
        "{recs:#?}"
    );
    assert!(
        recs.iter().any(|l| l.contains("\"active\":false")),
        "{recs:#?}"
    );
    let _ = fs::remove_dir_all(&base);
}

fn recv_magic(rx: &UdpSocket, mac: &str) -> bool {
    let mac: farol_core::wol::MacAddr = mac.parse().unwrap();
    let mut buf = [0u8; 256];
    match rx.recv_from(&mut buf) {
        Ok((n, _)) => n == 102 && farol_core::wol::is_magic_packet_for(&buf[..n], mac),
        Err(_) => false,
    }
}

/// Wake-on-LAN: agenda, envio pelo agente (via), politica do host e envio local.
#[test]
fn wake_on_lan_via_agente_e_local_e2e() {
    build_all();
    let base = setup("wol");
    let addr = port(49500);
    let _server = start_server(&base, &addr, None);
    let (_agent, device) = start_agent(&base, &addr, &["--grant", "full,wake"]);
    let (ok, reg) = client(&addr, &base.join("c"), &["--register"]);
    assert!(ok, "{reg}");

    // "placa de rede" do host a acordar: receptor UDP local
    let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
    rx.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let target = rx.local_addr().unwrap().to_string();

    let (ok, out) = client(
        &addr,
        &base.join("c"),
        &[
            "--wol-add",
            "pc-sala",
            "--wol-mac",
            "02-11-22-33-44-55",
            "--wol-target",
            &target,
            "--wol-via",
            &device,
        ],
    );
    assert!(ok, "{out}");
    let (ok, out) = client(&addr, &base.join("c"), &["--wol-list"]);
    assert!(ok, "{out}");
    assert!(out.contains("pc-sala\t02:11:22:33:44:55"), "{out}");
    assert!(out.contains(&format!("via {device}")), "{out}");

    // pelo agente cadastrado em `via`
    let (ok, out) = client(&addr, &base.join("c"), &["--wake", "pc-sala", "--no-p2p"]);
    assert!(ok, "{out}");
    assert!(
        out.contains("wol: pc-sala (02:11:22:33:44:55) acordado pelo agente"),
        "{out}"
    );
    assert!(
        recv_magic(&rx, "02:11:22:33:44:55"),
        "magic packet nao chegou"
    );

    // destino publico: recusado pela politica do host
    let (ok, out) = client(
        &addr,
        &base.join("c"),
        &[
            "--wake",
            "02:11:22:33:44:66",
            "--wol-target",
            "8.8.8.8:9",
            "--connect",
            &device,
            "--no-p2p",
        ],
    );
    assert!(!ok, "{out}");
    assert!(out.contains("recusado pela politica do host"), "{out}");

    // envio local pelo proprio controlador (sem agente)
    let (ok, out) = client(
        &addr,
        &base.join("c"),
        &["--wake", "02:11:22:33:44:77", "--wol-target", &target],
    );
    assert!(ok, "{out}");
    assert!(out.contains("enviado localmente"), "{out}");
    assert!(
        recv_magic(&rx, "02:11:22:33:44:77"),
        "envio local nao chegou"
    );

    let events = audit(&base);
    let wakes: Vec<_> = events
        .iter()
        .filter(|(k, _)| k == "wake_requested")
        .map(|(_, l)| l.as_str())
        .collect();
    assert_eq!(wakes.len(), 2, "{wakes:#?}");
    assert!(
        wakes
            .iter()
            .any(|l| l.contains("\"sent\":true") && l.contains("02:11:22:33:44:55")),
        "{wakes:#?}"
    );
    assert!(
        wakes
            .iter()
            .any(|l| l.contains("\"sent\":false") && l.contains("8.8.8.8:9")),
        "{wakes:#?}"
    );
    let _ = fs::remove_dir_all(&base);
}

/// Sem `privacy`/`record`/`wake` no `--grant` (padrao `full`): tudo negado e
/// auditado; nenhum arquivo de gravacao criado.
#[test]
fn fase6_negado_sem_grant_e2e() {
    build_all();
    let base = setup("deny");
    let addr = port(49600);
    let _server = start_server(&base, &addr, None);
    let (_agent, device) = start_agent(&base, &addr, &[]);
    let (ok, reg) = client(&addr, &base.join("c"), &["--register"]);
    assert!(ok, "{reg}");

    let (ok, out) = client(
        &addr,
        &base.join("c"),
        &["--connect", &device, "--no-p2p", "--privacy"],
    );
    assert!(!ok, "{out}");
    assert!(out.contains("permissao negada pelo host: privacy"), "{out}");

    let rec = base.join("negada.frec");
    let (ok, out) = client(
        &addr,
        &base.join("c"),
        &[
            "--connect",
            &device,
            "--no-p2p",
            "--test-screen",
            "--frames",
            "1",
            "--record",
            rec.to_str().unwrap(),
        ],
    );
    assert!(!ok, "{out}");
    assert!(out.contains("permissao negada pelo host: record"), "{out}");
    assert!(!rec.exists(), "gravacao criada sem permissao");

    let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
    rx.set_read_timeout(Some(Duration::from_millis(800)))
        .unwrap();
    let target = rx.local_addr().unwrap().to_string();
    let (ok, out) = client(
        &addr,
        &base.join("c"),
        &[
            "--wake",
            "02:11:22:33:44:55",
            "--wol-target",
            &target,
            "--connect",
            &device,
            "--no-p2p",
        ],
    );
    assert!(!ok, "{out}");
    assert!(out.contains("permissao negada pelo host: wake"), "{out}");
    assert!(
        !recv_magic(&rx, "02:11:22:33:44:55"),
        "pacote enviado sem permissao"
    );

    let events = audit(&base);
    let denied: Vec<_> = events
        .iter()
        .filter(|(k, _)| k == "permission_denied")
        .map(|(_, l)| l.as_str())
        .collect();
    for action in ["privacy", "record", "wake"] {
        assert!(
            denied
                .iter()
                .any(|l| l.contains(&format!("\"action\":\"{action}\""))),
            "{action}: {denied:#?}"
        );
    }
    assert!(!events.iter().any(|(k, _)| k == "privacy_changed"));
    assert!(!events.iter().any(|(k, _)| k == "recording_changed"));
    assert!(!events.iter().any(|(k, _)| k == "wake_requested"));
    let _ = fs::remove_dir_all(&base);
}
