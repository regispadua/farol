//! E2E da Fase 8: captura nativa + codec H.264 dentro da sessao cifrada.
//!
//! - Agente headless (fonte sintetica explicita) -> H.264 (OpenH264) ->
//!   fragmentos `VideoChunk` -> cifra E2E -> relay do servidor ou QUIC direto ->
//!   cliente remonta, decodifica e grava o ultimo quadro em BMP.
//! - Fallbacks honestos: `raw`, VP9 pedido (cai para H.264 e avisa) e OpenH264
//!   indisponivel (cai para BGRA bruto e avisa).
//! - Windows: captura real (DXGI, ou GDI se o DXGI nao abrir), sem `--headless`.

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
    let base = std::env::temp_dir().join(format!("farol-fase8-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    for d in ["s", "a", "c"] {
        fs::create_dir_all(base.join(d)).unwrap();
    }
    base
}

fn port(base: u16) -> String {
    format!("127.0.0.1:{}", base + (std::process::id() % 100) as u16)
}

fn start_server(base: &Path, addr: &str) -> ChildGuard {
    let out = fs::File::create(base.join("s.out")).unwrap();
    let server = Command::new(bin("farol-server"))
        .args(["--bind", addr, "--data-dir"])
        .arg(base.join("s"))
        .args(["--log", "warn"])
        .stdout(Stdio::from(out))
        .stderr(Stdio::null())
        .spawn()
        .expect("server spawn");
    thread::sleep(Duration::from_secs(2));
    ChildGuard(server)
}

/// Sobe o agente (`--accept-all`, `--insecure`) e devolve (guarda, ID).
fn start_agent(base: &Path, addr: &str, extra: &[&str]) -> (ChildGuard, String) {
    let a_out = base.join("a.out");
    let a_file = fs::File::create(&a_out).unwrap();
    let child = Command::new(bin("farol-agent"))
        .args(["--register", "--insecure", "--accept-all", "--server", addr])
        .arg("--data-dir")
        .arg(base.join("a"))
        .args(extra)
        .args(["--log", "warn"])
        .current_dir(base.join("a"))
        .env_remove("FAROL_PASSWORD_HASH")
        .env_remove("FAROL_TOTP_SECRET")
        .env_remove("FAROL_OPENH264_LIB")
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
        .output()
        .expect("client run");
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), all)
}

fn agent_out(base: &Path) -> String {
    thread::sleep(Duration::from_secs(1));
    fs::read_to_string(base.join("a.out")).unwrap_or_default()
}

fn frame_lines(all: &str) -> Vec<&str> {
    all.lines()
        .filter(|l| l.starts_with("quadro recebido"))
        .collect()
}

/// H.264 de ponta a ponta pelo relay do servidor (sem P2P): N quadros, o
/// primeiro IDR, todos decodificados, menor que o BGRA bruto, BMP gravado.
#[test]
fn video_h264_pelo_relay_cifrado_e2e() {
    build_all();
    let base = setup("h264");
    let addr = port(48900);
    let _server = start_server(&base, &addr);
    let (_agent, device) = start_agent(&base, &addr, &["--headless"]);
    let (ok, reg) = client(&addr, &base.join("c"), &["--register"]);
    assert!(ok, "{reg}");

    let bmp = base.join("ultimo.bmp");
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
            "--save-frame",
            bmp.to_str().unwrap(),
        ],
    );
    assert!(ok, "{all}");
    assert!(all.contains("caminho: relay"), "{all}");
    assert!(
        all.contains("midia: captura: fonte sintetica 1280x720 (sem tela real)"),
        "{all}"
    );
    assert!(all.contains("midia: codec: H.264 via OpenH264"), "{all}");
    assert!(!all.contains("midia: fallback"), "{all}");
    let frames = frame_lines(&all);
    assert_eq!(frames.len(), 5, "{all}");
    assert!(frames[0].contains("keyframe=true"), "{all}");
    for f in &frames {
        assert!(f.contains("1280x720 codec=H264"), "{f}");
        assert!(f.contains("decodificado=1280x720"), "{f}");
    }
    assert!(
        all.contains("video: 5 quadro(s) recebido(s), 5 decodificado(s), 0 erro(s)"),
        "{all}"
    );
    let ratio: f64 = all
        .lines()
        .find_map(|l| {
            l.trim_end()
                .rsplit('(')
                .next()?
                .strip_suffix("x menor que BGRA bruto)")?
                .parse()
                .ok()
        })
        .expect("razao de compressao");
    assert!(ratio > 10.0, "H.264 deveria comprimir bem: {ratio}");
    let meta = fs::metadata(&bmp).expect("BMP gravado");
    assert_eq!(meta.len(), 54 + 1280 * 720 * 4);

    let agent = agent_out(&base);
    assert!(agent.contains("quadros enviados=5"), "{agent}");
    let _ = fs::remove_dir_all(&base);
}

/// Bruto pedido explicitamente e VP9 pedido (nao integrado): o host avisa e
/// entrega H.264, rotulado como H.264 (sem rotulo falso). Caminho direto P2P.
#[test]
fn video_bruto_e_vp9_com_fallback_honesto_e2e() {
    build_all();
    let base = setup("fallback");
    let addr = port(48910);
    let _server = start_server(&base, &addr);
    let (_agent, device) = start_agent(&base, &addr, &["--headless"]);
    let (ok, reg) = client(&addr, &base.join("c"), &["--register"]);
    assert!(ok, "{reg}");

    let (ok, all) = client(
        &addr,
        &base.join("c"),
        &["--connect", &device, "--test-screen", "--codec", "raw"],
    );
    assert!(ok, "{all}");
    assert!(all.contains("midia: codec: BGRA bruto"), "{all}");
    let frames = frame_lines(&all);
    assert_eq!(frames.len(), 1, "{all}");
    assert!(frames[0].contains("codec=RawBgra"), "{all}");
    assert!(!frames[0].contains("erro"), "{all}");

    let (ok, all) = client(
        &addr,
        &base.join("c"),
        &[
            "--connect",
            &device,
            "--test-screen",
            "--codec",
            "vp9",
            "--frames",
            "2",
        ],
    );
    assert!(ok, "{all}");
    assert!(
        all.contains("midia: fallback: VP9 (libvpx) nao integrado nesta build; usando H.264"),
        "{all}"
    );
    let frames = frame_lines(&all);
    assert_eq!(frames.len(), 2, "{all}");
    assert!(frames.iter().all(|f| f.contains("codec=H264")), "{all}");
    assert!(!all.contains("codec=Vp9"), "{all}");
    let _ = fs::remove_dir_all(&base);
}

/// OpenH264 indisponivel no host (binario apontado nao existe): cai para BGRA
/// bruto, avisa o motivo e o cliente continua recebendo imagem.
#[test]
fn video_sem_openh264_cai_para_bruto_e2e() {
    build_all();
    let base = setup("sem-h264");
    let addr = port(48920);
    let _server = start_server(&base, &addr);
    let missing = base.join("nao-existe-openh264.dll");
    let (_agent, device) = start_agent(
        &base,
        &addr,
        &["--headless", "--openh264-lib", missing.to_str().unwrap()],
    );
    let (ok, reg) = client(&addr, &base.join("c"), &["--register"]);
    assert!(ok, "{reg}");
    let (ok, all) = client(
        &addr,
        &base.join("c"),
        &["--connect", &device, "--test-screen", "--codec", "h264"],
    );
    assert!(ok, "{all}");
    assert!(all.contains("midia: fallback: H.264 indisponivel"), "{all}");
    let frames = frame_lines(&all);
    assert_eq!(frames.len(), 1, "{all}");
    assert!(frames[0].contains("codec=RawBgra"), "{all}");
    assert!(all.contains("1 decodificado(s), 0 erro(s)"), "{all}");
    let _ = fs::remove_dir_all(&base);
}

/// Captura real no Windows (sem `--headless`): DXGI quando disponivel, senao
/// GDI; nunca a fonte sintetica quando ha desktop. Imprime o backend usado.
#[cfg(windows)]
#[test]
fn captura_real_windows_h264_e2e() {
    build_all();
    let base = setup("real");
    let addr = port(48930);
    let _server = start_server(&base, &addr);
    let (_agent, device) = start_agent(&base, &addr, &[]);
    let (ok, reg) = client(&addr, &base.join("c"), &["--register"]);
    assert!(ok, "{reg}");
    let (ok, all) = client(
        &addr,
        &base.join("c"),
        &["--connect", &device, "--test-screen", "--frames", "3"],
    );
    assert!(ok, "{all}");
    let capture = all
        .lines()
        .find(|l| l.starts_with("midia: captura: "))
        .expect("linha de captura")
        .to_string();
    eprintln!("{capture}");
    if capture.contains("sintetica") {
        // so aceitavel sem desktop interativo (ex.: runner de CI como servico):
        // os dois backends reais precisam ter falhado e sido informados
        assert!(
            all.contains("backend indisponivel no host: dxgi")
                && all.contains("backend indisponivel no host: gdi"),
            "fonte sintetica sem falha registrada de dxgi e gdi:\n{all}"
        );
        eprintln!("sem desktop interativo: captura real nao exercitada neste ambiente");
    } else {
        assert!(
            capture.contains("DXGI Desktop Duplication") || capture.contains("GDI BitBlt"),
            "{all}"
        );
    }
    let frames = frame_lines(&all);
    assert_eq!(frames.len(), 3, "{all}");
    assert!(frames.iter().all(|f| f.contains("codec=H264")), "{all}");
    assert!(all.contains("3 decodificado(s), 0 erro(s)"), "{all}");
    let _ = fs::remove_dir_all(&base);
}
