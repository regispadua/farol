//! E2E da Fase 4 (acesso governado): servidor + agente + cliente reais.
//!
//! Cobre acesso nao assistido com senha Argon2id + TOTP, teto de permissoes
//! por sessao, lista de dispositivos permitidos, bloqueio por tentativas e a
//! trilha de auditoria encadeada por SHA-256.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::Duration;
use std::{fs, thread};

use farol_core::access::{AuditEvent, AuditRecord};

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
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let status = Command::new(cargo)
        .args(["build", "-p", name])
        .current_dir(workspace_root())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("cargo build");
    assert!(status.success(), "build {name} failed");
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
    panic!("'{prefix}' nao apareceu em {}", out_path.display());
}

fn start_server(base: &Path, addr: &str) -> ChildGuard {
    let server = Command::new(bin("farol-server"))
        .args(["--bind", addr, "--data-dir"])
        .arg(base.join("s"))
        .args(["--log", "warn"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("server spawn");
    thread::sleep(Duration::from_secs(2));
    ChildGuard(server)
}

/// Cria a identidade do cliente e devolve o ID de dispositivo.
fn register_client(addr: &str, data_dir: &Path) -> String {
    let out = Command::new(bin("farol-client"))
        .args(["--register", "--insecure", "--server", addr, "--data-dir"])
        .arg(data_dir)
        .args(["--log", "warn"])
        .output()
        .expect("client register");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "register falhou: {stdout}");
    stdout
        .lines()
        .find_map(|l| l.strip_prefix("registrado: ").map(|s| s.trim().to_string()))
        .unwrap_or_else(|| panic!("sem ID no register: {stdout}"))
}

fn start_agent(base: &Path, addr: &str, extra: &[&str], envs: &[(&str, &str)]) -> ChildGuard {
    let a_out = base.join("a.out");
    let a_file = fs::File::create(&a_out).unwrap();
    let mut cmd = Command::new(bin("farol-agent"));
    cmd.args(["--register", "--insecure", "--headless", "--server", addr])
        .arg("--data-dir")
        .arg(base.join("a"))
        .arg("--audit-log")
        .arg(base.join("audit.jsonl"))
        .args(extra)
        .args(["--log", "warn"])
        .env_remove("FAROL_PASSWORD_HASH")
        .env_remove("FAROL_TOTP_SECRET")
        .stdout(Stdio::from(a_file))
        .stderr(Stdio::null());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    ChildGuard(cmd.spawn().expect("agent spawn"))
}

fn run_client(
    addr: &str,
    data_dir: &Path,
    device: &str,
    extra: &[&str],
    envs: &[(&str, &str)],
) -> Output {
    let mut cmd = Command::new(bin("farol-client"));
    cmd.args([
        "--connect",
        device,
        "--insecure",
        "--server",
        addr,
        "--data-dir",
    ])
    .arg(data_dir)
    .args(extra)
    .args(["--log", "warn"])
    .env_remove("FAROL_ACCESS_PASSWORD")
    .env_remove("FAROL_ACCESS_TOTP");
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output().expect("client run")
}

fn read_audit(base: &Path) -> Vec<AuditRecord> {
    let text = fs::read_to_string(base.join("audit.jsonl")).expect("audit.jsonl existe");
    farol_core::access::parse_audit_log(&text).expect("cadeia de auditoria integra")
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn setup(tag: &str) -> PathBuf {
    let base = std::env::temp_dir().join(format!("farol-fase4-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    for d in ["s", "a", "c", "c2"] {
        fs::create_dir_all(base.join(d)).unwrap();
    }
    base
}

/// Acesso nao assistido: sem `--accept-all`, senha Argon2id + TOTP no tunel E2E,
/// allowlist com o cliente e teto `view,chat` (clipboard deve ser negado e auditado).
#[test]
fn fase4_acesso_nao_assistido_senha_totp_permissoes_e2e() {
    ensure_built("farol-server");
    ensure_built("farol-agent");
    ensure_built("farol-client");
    let base = setup("ok");
    let addr = format!("127.0.0.1:{}", 48300 + (std::process::id() % 100) as u16);
    let _server = start_server(&base, &addr);

    let client_id = register_client(&addr, &base.join("c"));
    let password = "senha-nao-assistida-fase4";
    let hash = farol_core::access::hash_password(password).unwrap();
    let secret = farol_core::access::new_totp_secret().unwrap();

    let _agent = start_agent(
        &base,
        &addr,
        &["--allow-device", &client_id, "--grant", "view,chat"],
        &[
            ("FAROL_PASSWORD_HASH", &hash),
            ("FAROL_TOTP_SECRET", &secret),
        ],
    );
    let a_out = base.join("a.out");
    let device = wait_for_line(&a_out, "Dispositivo : ");
    let notice_key = wait_for_line(&a_out, "NoticeKey   : ");
    thread::sleep(Duration::from_secs(1));

    let code = farol_core::access::totp_code(&secret, now_secs()).unwrap();
    let client = run_client(
        &addr,
        &base.join("c"),
        &device,
        &[
            "--test-screen",
            "--chat",
            "ola fase4",
            "--clipboard",
            "nao deve passar",
            "--notice-key",
            &notice_key,
        ],
        &[
            ("FAROL_ACCESS_PASSWORD", password),
            ("FAROL_ACCESS_TOTP", &code),
        ],
    );
    let stdout = String::from_utf8_lossy(&client.stdout);
    let stderr = String::from_utf8_lossy(&client.stderr);
    assert!(
        client.status.success(),
        "client failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(stdout.contains("acesso concedido"), "stdout:\n{stdout}");
    assert!(stdout.contains("quadro recebido"), "stdout:\n{stdout}");
    assert!(stdout.contains("aviso assinado ok"), "stdout:\n{stdout}");

    thread::sleep(Duration::from_secs(2));
    let agent_out = fs::read_to_string(&a_out).unwrap_or_default();
    assert!(
        agent_out.contains("acesso concedido"),
        "agent:\n{agent_out}"
    );
    assert!(agent_out.contains("ola fase4"), "agent:\n{agent_out}");
    assert!(
        !agent_out.contains("clipboard recebido"),
        "clipboard fora do teto nao pode ser processado:\n{agent_out}"
    );
    assert!(
        agent_out.contains("permissao negada") && agent_out.contains("clipboard"),
        "agent:\n{agent_out}"
    );
    assert!(
        !agent_out.contains(password) && !agent_out.contains(&code),
        "credenciais nao podem aparecer no log do agente"
    );

    let audit = read_audit(&base);
    assert!(
        audit.iter().any(|r| matches!(
            &r.event,
            AuditEvent::ConnectionAccepted { permissions, requires_auth: true, peer, .. }
                if permissions.view && permissions.chat && !permissions.clipboard
                    && !permissions.files && !permissions.input && *peer == client_id
        )),
        "{audit:#?}"
    );
    assert!(
        audit
            .iter()
            .any(|r| matches!(&r.event, AuditEvent::AuthSucceeded { .. })),
        "{audit:#?}"
    );
    assert!(
        audit.iter().any(|r| matches!(
            &r.event,
            AuditEvent::PermissionDenied { action, .. } if action == "clipboard"
        )),
        "{audit:#?}"
    );
    let raw = fs::read_to_string(base.join("audit.jsonl")).unwrap();
    assert!(!raw.contains(password), "senha nunca vai para a auditoria");

    let _ = fs::remove_dir_all(&base);
}

/// Senha errada bloqueia a sessao (`--max-auth-attempts 1`), dispositivo fora
/// da allowlist e recusado, e mensagem sem autenticacao e descartada; tudo
/// auditado em cadeia integra.
#[test]
fn fase4_senha_errada_allowlist_e_sem_auth_e2e() {
    ensure_built("farol-server");
    ensure_built("farol-agent");
    ensure_built("farol-client");
    let base = setup("deny");
    let addr = format!("127.0.0.1:{}", 48310 + (std::process::id() % 100) as u16);
    let _server = start_server(&base, &addr);

    let client_id = register_client(&addr, &base.join("c"));
    let hash = farol_core::access::hash_password("certa").unwrap();
    let _agent = start_agent(
        &base,
        &addr,
        &["--allow-device", &client_id, "--max-auth-attempts", "1"],
        &[("FAROL_PASSWORD_HASH", &hash)],
    );
    let a_out = base.join("a.out");
    let device = wait_for_line(&a_out, "Dispositivo : ");
    thread::sleep(Duration::from_secs(1));

    // 1) senha errada -> bloqueio
    let wrong = run_client(
        &addr,
        &base.join("c"),
        &device,
        &["--test-screen"],
        &[("FAROL_ACCESS_PASSWORD", "errada")],
    );
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&wrong.stdout),
        String::from_utf8_lossy(&wrong.stderr)
    );
    assert!(
        !wrong.status.success(),
        "senha errada deveria falhar:\n{all}"
    );
    assert!(all.contains("acesso negado pelo host"), "{all}");
    assert!(all.contains("tentativas esgotadas"), "{all}");
    assert!(!all.contains("quadro recebido"), "{all}");

    // 2) dispositivo fora da allowlist -> ConnectReject Unauthorized
    let _ = register_client(&addr, &base.join("c2"));
    let outsider = run_client(
        &addr,
        &base.join("c2"),
        &device,
        &[],
        &[("FAROL_ACCESS_PASSWORD", "certa")],
    );
    let all2 = format!(
        "{}{}",
        String::from_utf8_lossy(&outsider.stdout),
        String::from_utf8_lossy(&outsider.stderr)
    );
    assert!(!outsider.status.success(), "{all2}");
    assert!(all2.contains("Unauthorized"), "{all2}");

    // 3) sem credenciais: sessao abre, mas chat e descartado e auditado
    let noauth = run_client(
        &addr,
        &base.join("c"),
        &device,
        &["--chat", "sem senha"],
        &[],
    );
    assert!(
        noauth.status.success(),
        "{}",
        String::from_utf8_lossy(&noauth.stderr)
    );

    thread::sleep(Duration::from_secs(2));
    let agent_out = fs::read_to_string(&a_out).unwrap_or_default();
    assert!(
        !agent_out.contains("sem senha"),
        "chat sem autenticacao nao pode ser processado:\n{agent_out}"
    );

    let audit = read_audit(&base);
    assert!(
        audit.iter().any(|r| matches!(
            &r.event,
            AuditEvent::AuthFailed { locked_out: true, peer, .. } if *peer == client_id
        )),
        "{audit:#?}"
    );
    assert!(
        audit.iter().any(|r| matches!(
            &r.event,
            AuditEvent::ConnectionRejected { reason, .. } if reason.contains("lista de permitidos")
        )),
        "{audit:#?}"
    );
    assert!(
        audit.iter().any(|r| matches!(
            &r.event,
            AuditEvent::PermissionDenied { action, .. } if action.contains("nao autenticado")
        )),
        "{audit:#?}"
    );
    assert!(
        !audit
            .iter()
            .any(|r| matches!(&r.event, AuditEvent::AuthSucceeded { .. })),
        "{audit:#?}"
    );

    let _ = fs::remove_dir_all(&base);
}
