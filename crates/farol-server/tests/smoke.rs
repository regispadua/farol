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

fn workspace_root() -> std::path::PathBuf {
    let mut p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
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
    // `cargo test` compila test binaries em target/debug/build, mas não garante
    // que `target/debug/<name>.exe` usado pelo smoke esteja atualizado.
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

#[test]
fn connect_and_relay_smoke() {
    ensure_built("farol-server");
    ensure_built("farol-agent");
    ensure_built("farol-client");
    let base = std::env::temp_dir().join(format!("farol-smoke-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(base.join("s")).unwrap();
    fs::create_dir_all(base.join("a")).unwrap();
    fs::create_dir_all(base.join("c")).unwrap();

    let port = 47920 + (std::process::id() % 100) as u16;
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
    thread::sleep(Duration::from_secs(3));

    let out = fs::read_to_string(&a_out).unwrap_or_default();
    let device = out
        .lines()
        .find_map(|l| {
            l.strip_prefix("Dispositivo : ")
                .map(|s| s.trim().to_string())
        })
        .expect("device id in agent output");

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
        .args(["--send", "ola-smoke", "--log", "warn"])
        .output()
        .expect("client run");

    let stdout = String::from_utf8_lossy(&client.stdout);
    let stderr = String::from_utf8_lossy(&client.stderr);
    assert!(
        client.status.success(),
        "client failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(stdout.contains("sessao pronta"), "stdout:\n{stdout}");
    assert!(stdout.contains("echo:ola-smoke"), "stdout:\n{stdout}");

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn test_screen_smoke_headless() {
    ensure_built("farol-server");
    ensure_built("farol-agent");
    ensure_built("farol-client");
    let base = std::env::temp_dir().join(format!("farol-screen-smoke-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(base.join("s")).unwrap();
    fs::create_dir_all(base.join("a")).unwrap();
    fs::create_dir_all(base.join("c")).unwrap();

    let port = 47930 + (std::process::id() % 100) as u16;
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
    thread::sleep(Duration::from_secs(3));

    let out = fs::read_to_string(&a_out).unwrap_or_default();
    let device = out
        .lines()
        .find_map(|l| {
            l.strip_prefix("Dispositivo : ")
                .map(|s| s.trim().to_string())
        })
        .expect("device id in agent output");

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
        .args(["--test-screen", "--log", "warn"])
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

    let _ = fs::remove_dir_all(&base);
}
