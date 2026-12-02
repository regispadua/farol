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

fn ensure_built(name: &str) {
    // `cargo test` compila test binaries em target/debug/build, mas nao garante
    // que `target/debug/<name>.exe` usado pelos testes esteja atualizado.
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let status = std::process::Command::new(cargo)
        .args(["build", "-p", name])
        .current_dir(workspace_root())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .expect("cargo build");
    assert!(status.success(), "build {name} failed");
}

fn wait_for_device(out_path: &Path) -> String {
    for _ in 0..80 {
        if let Ok(out) = fs::read_to_string(out_path)
            && let Some(device) = out.lines().find_map(|l| {
                l.strip_prefix("Dispositivo : ")
                    .map(|s| s.trim().to_string())
            })
        {
            return device;
        }
        thread::sleep(Duration::from_millis(250));
    }
    panic!("device id nao apareceu em {}", out_path.display());
}

fn wait_for_notice_key(out_path: &Path) -> String {
    for _ in 0..80 {
        if let Ok(out) = fs::read_to_string(out_path)
            && let Some(line) = out.lines().find(|l| l.starts_with("NoticeKey"))
            && let Some((_, hex)) = line.split_once(':')
            && !hex.trim().is_empty()
        {
            return hex.trim().to_string();
        }
        thread::sleep(Duration::from_millis(250));
    }
    panic!("notice key nao apareceu em {}", out_path.display());
}

/// Transferencia de arquivo ponta a ponta: `FileOffer` -> `FileChunk`s ->
/// `FileAck` -> gravacao sanitizada + SHA-256 no destino (`farol-downloads`).
#[test]
fn fase3_transferencia_arquivo_e2e() {
    ensure_built("farol-server");
    ensure_built("farol-agent");
    ensure_built("farol-client");
    let base = std::env::temp_dir().join(format!("farol-fase3-file-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(base.join("s")).unwrap();
    fs::create_dir_all(base.join("a")).unwrap();
    fs::create_dir_all(base.join("c")).unwrap();

    let port = 47960 + (std::process::id() % 100) as u16;
    let addr = format!("127.0.0.1:{port}");

    let server = Command::new(bin("farol-server"))
        .args(["--bind", &addr, "--data-dir"])
        .arg(base.join("s"))
        .args(["--log", "warn"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("server spawn");
    let _server = ChildGuard(server);
    thread::sleep(Duration::from_secs(2));

    let a_out = base.join("a.out");
    let a_file = fs::File::create(&a_out).unwrap();
    let agent = Command::new(bin("farol-agent"))
        .args([
            "--register",
            "--insecure",
            "--accept-all",
            "--headless",
            "--server",
            &addr,
            "--data-dir",
        ])
        .arg(base.join("a"))
        .args(["--log", "warn"])
        // isola `farol-downloads` neste teste (nao reaproveita arquivos de rodadas anteriores)
        .current_dir(base.join("a"))
        .stdout(Stdio::from(a_file))
        .stderr(Stdio::null())
        .spawn()
        .expect("agent spawn");
    let _agent = ChildGuard(agent);
    let device = wait_for_device(&a_out);
    thread::sleep(Duration::from_secs(1));

    let fonte = base.join("fonte.bin");
    let data: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
    fs::write(&fonte, &data).unwrap();

    let client = Command::new(bin("farol-client"))
        .args([
            "--connect",
            &device,
            "--insecure",
            "--server",
            &addr,
            "--data-dir",
        ])
        .arg(base.join("c"))
        .args(["--send-file"])
        .arg(&fonte)
        .args(["--log", "warn"])
        .output()
        .expect("client run");

    let stdout = String::from_utf8_lossy(&client.stdout);
    let stderr = String::from_utf8_lossy(&client.stderr);
    assert!(
        client.status.success(),
        "client failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("arquivo enviado + FileAck verificado"),
        "stdout:\n{stdout}"
    );

    // Destino: gravação sanitizada + validação integral de SHA-256.
    thread::sleep(Duration::from_millis(500));
    let dl_dir = base.join("a").join("farol-downloads");
    assert!(dl_dir.is_dir(), "agente nao criou {}", dl_dir.display());
    let mut found = 0usize;
    for entry in fs::read_dir(&dl_dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let content = fs::read(&path).unwrap();
        if content == data {
            found += 1;
        }
    }
    assert_eq!(found, 1, "esperado 1 arquivo em farol-downloads");

    let _ = fs::remove_dir_all(&base);
}

/// Chat, quadro de avisos assinado e update com anti-rollback: fluxo E2E
/// controller -> servidor/agent -> host com `--test-screen`.
#[test]
fn fase3_4_chat_notice_update_e2e() {
    ensure_built("farol-server");
    ensure_built("farol-agent");
    ensure_built("farol-client");
    let base = std::env::temp_dir().join(format!("farol-fase3-chat-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(base.join("s")).unwrap();
    fs::create_dir_all(base.join("a")).unwrap();
    fs::create_dir_all(base.join("c")).unwrap();

    let port = 47970 + (std::process::id() % 100) as u16;
    let addr = format!("127.0.0.1:{port}");

    let server = Command::new(bin("farol-server"))
        .args(["--bind", &addr, "--data-dir"])
        .arg(base.join("s"))
        .args(["--log", "warn"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("server spawn");
    let _server = ChildGuard(server);
    thread::sleep(Duration::from_secs(2));

    let a_out = base.join("a.out");
    let a_file = fs::File::create(&a_out).unwrap();
    let agent = Command::new(bin("farol-agent"))
        .args([
            "--register",
            "--insecure",
            "--accept-all",
            "--headless",
            "--server",
            &addr,
            "--data-dir",
        ])
        .arg(base.join("a"))
        .args(["--log", "warn"])
        .stdout(Stdio::from(a_file))
        .stderr(Stdio::null())
        .spawn()
        .expect("agent spawn");
    let _agent = ChildGuard(agent);
    let device = wait_for_device(&a_out);
    let notice_key = wait_for_notice_key(&a_out);
    thread::sleep(Duration::from_secs(1));

    let client = Command::new(bin("farol-client"))
        .args([
            "--connect",
            &device,
            "--insecure",
            "--server",
            &addr,
            "--data-dir",
        ])
        .arg(base.join("c"))
        .args(["--test-screen", "--chat"])
        .arg("ola fase3")
        .args(["--clipboard"])
        .arg("texto clipboard fase3")
        .arg("--notice-key")
        .arg(&notice_key)
        .args(["--log", "warn"])
        .output()
        .expect("client run");

    let stdout = String::from_utf8_lossy(&client.stdout);
    let stderr = String::from_utf8_lossy(&client.stderr);
    assert!(
        client.status.success(),
        "client failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(stdout.contains("sessao pronta"), "stdout:\n{stdout}");
    assert!(stdout.contains("quadro recebido"), "stdout:\n{stdout}");
    assert!(stdout.contains("aviso assinado ok"), "stdout:\n{stdout}");
    assert!(
        stdout.contains("update assinado verificado; anti-rollback ok"),
        "stdout:\n{stdout}"
    );
    assert!(stdout.contains("audio recebido"), "stdout:\n{stdout}");

    thread::sleep(Duration::from_secs(2));
    let agent_out = fs::read_to_string(&a_out).unwrap_or_default();
    assert!(agent_out.contains("chat: "), "agent stdout:\n{agent_out}");
    assert!(
        agent_out.contains("ola fase3"),
        "agent stdout:\n{agent_out}"
    );
    assert!(
        agent_out.contains("clipboard recebido"),
        "agent stdout:\n{agent_out}"
    );

    let _ = fs::remove_dir_all(&base);
}
