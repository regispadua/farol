//! E2E do cofre de credenciais e do bloqueio persistente por dispositivo.
//!
//! - Cofre: `farol-agent --vault-set-password`/`--vault-new-totp` gravam o hash
//!   Argon2id e o segredo TOTP; o agente sobe sem argumentos/variaveis de
//!   credencial e exige senha + TOTP lidos do cofre. Backend `file` (CI/headless)
//!   em todas as plataformas; DPAPI real no Windows.
//! - Bloqueio: falhas de autenticacao somam entre sessoes e reinicios do agente
//!   (`lockouts.json`); reconectar nao zera o contador.

use std::io::Write;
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

fn build_all() {
    ensure_built("farol-server");
    ensure_built("farol-agent");
    ensure_built("farol-client");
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

/// Espera o agente registrar no servidor; devolve o ID do dispositivo.
fn wait_ready(out_path: &Path) -> String {
    let device = wait_for_line(out_path, "Dispositivo : ");
    wait_for_line(out_path, "registrado: ");
    device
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

/// Executa um comando `--vault-*` do agente (sem rede) e devolve a saida.
fn vault_cmd(base: &Path, backend: &str, extra: &[&str], stdin: Option<&str>) -> Output {
    let mut cmd = Command::new(bin("farol-agent"));
    cmd.arg("--data-dir")
        .arg(base.join("a"))
        .args(["--vault", backend])
        .args(extra)
        .args(["--log", "warn"])
        .env_remove("FAROL_PASSWORD_HASH")
        .env_remove("FAROL_TOTP_SECRET")
        .env_remove("FAROL_VAULT")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("agent vault spawn");
    {
        let mut pipe = child.stdin.take().unwrap();
        if let Some(text) = stdin {
            pipe.write_all(text.as_bytes()).unwrap();
        }
    }
    let out = child.wait_with_output().expect("agent vault wait");
    assert!(
        out.status.success(),
        "vault {extra:?} falhou:\n{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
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
        .env_remove("FAROL_VAULT")
        .stdout(Stdio::from(a_file))
        .stderr(Stdio::null());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    ChildGuard(cmd.spawn().expect("agent spawn"))
}

fn run_client(addr: &str, data_dir: &Path, device: &str, envs: &[(&str, &str)]) -> (bool, String) {
    let mut cmd = Command::new(bin("farol-client"));
    cmd.args([
        "--connect",
        device,
        "--insecure",
        "--server",
        addr,
        "--test-screen",
        "--data-dir",
    ])
    .arg(data_dir)
    .args(["--log", "warn"])
    .env_remove("FAROL_ACCESS_PASSWORD")
    .env_remove("FAROL_ACCESS_TOTP");
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("client run");
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), all)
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
    let base = std::env::temp_dir().join(format!("farol-cofre-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    for d in ["s", "a", "c", "c2"] {
        fs::create_dir_all(base.join(d)).unwrap();
    }
    base
}

fn port(base: u16) -> String {
    format!("127.0.0.1:{}", base + (std::process::id() % 100) as u16)
}

/// Fluxo completo do cofre: grava senha (stdin) e TOTP, confere status, sobe o
/// agente sem credenciais em argumento/ambiente e autentica senha + TOTP.
/// Devolve o diretorio base (para checagens especificas do backend).
fn vault_flow(tag: &str, backend: &str, port_base: u16) -> PathBuf {
    build_all();
    let base = setup(tag);
    let password = "senha-do-cofre-farol";

    let set = vault_cmd(
        &base,
        backend,
        &["--vault-set-password"],
        Some(&format!("{password}\n")),
    );
    let set_out = String::from_utf8_lossy(&set.stdout);
    assert!(
        set_out.contains("hash Argon2id da senha gravado"),
        "{set_out}"
    );
    assert!(!set_out.contains(password), "senha nunca e exibida");

    let totp = vault_cmd(&base, backend, &["--vault-new-totp"], None);
    let totp_out = String::from_utf8_lossy(&totp.stdout).into_owned();
    let secret = totp_out
        .lines()
        .find_map(|l| l.strip_prefix("segredo: ").map(|s| s.trim().to_string()))
        .unwrap_or_else(|| panic!("sem segredo TOTP: {totp_out}"));
    assert!(totp_out.contains("otpauth://totp/"), "{totp_out}");

    let status = vault_cmd(&base, backend, &["--vault-status"], None);
    let status_out = String::from_utf8_lossy(&status.stdout);
    assert!(status_out.contains("senha=true totp=true"), "{status_out}");
    assert!(
        !status_out.contains(&secret) && !status_out.contains("$argon2id$"),
        "status nao revela valores: {status_out}"
    );

    // senha curta e recusada (nada gravado por cima)
    let short = Command::new(bin("farol-agent"))
        .arg("--data-dir")
        .arg(base.join("a"))
        .args(["--vault", backend, "--vault-set-password", "--log", "warn"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .and_then(|mut c| {
            c.stdin.take().unwrap().write_all(b"curta\n")?;
            c.wait()
        })
        .unwrap();
    assert!(!short.success(), "senha curta deveria ser recusada");

    let addr = port(port_base);
    let _server = start_server(&base, &addr);
    let client_id = register_client(&addr, &base.join("c"));
    let _agent = start_agent(
        &base,
        &addr,
        &["--vault", backend, "--allow-device", &client_id],
        &[],
    );
    let a_out = base.join("a.out");
    let device = wait_ready(&a_out);
    let creds = wait_for_line(&a_out, "Credenciais : ");
    assert!(
        creds.starts_with("cofre ") && creds.contains("senha=true totp=true"),
        "{creds}"
    );
    thread::sleep(Duration::from_secs(1));

    // so senha (sem TOTP) nao basta: politica veio do cofre com TOTP
    let (ok, all) = run_client(
        &addr,
        &base.join("c"),
        &device,
        &[("FAROL_ACCESS_PASSWORD", password)],
    );
    assert!(!ok && all.contains("acesso negado pelo host"), "{all}");

    let code = farol_core::access::totp_code(&secret, now_secs()).unwrap();
    let (ok, all) = run_client(
        &addr,
        &base.join("c"),
        &device,
        &[
            ("FAROL_ACCESS_PASSWORD", password),
            ("FAROL_ACCESS_TOTP", &code),
        ],
    );
    assert!(ok, "{all}");
    assert!(all.contains("acesso concedido"), "{all}");

    thread::sleep(Duration::from_secs(1));
    let agent_out = fs::read_to_string(&a_out).unwrap_or_default();
    assert!(
        !agent_out.contains(&secret) && !agent_out.contains(password),
        "credenciais do cofre nao aparecem no log:\n{agent_out}"
    );
    let audit = read_audit(&base);
    assert!(
        audit
            .iter()
            .any(|r| matches!(&r.event, AuditEvent::AuthSucceeded { .. })),
        "{audit:#?}"
    );

    // limpeza do cofre
    let clear = vault_cmd(&base, backend, &["--vault-clear", "--vault-status"], None);
    let clear_out = String::from_utf8_lossy(&clear.stdout);
    assert!(clear_out.contains("senha=false totp=false"), "{clear_out}");
    base
}

/// Backend `file`: o fallback explicito para CI/headless (sem cifra, 0600).
#[test]
fn cofre_file_guarda_hash_e_totp_e_autentica_e2e() {
    let base = vault_flow("file", "file", 48700);
    let _ = fs::remove_dir_all(&base);
}

/// Backend DPAPI real: blobs no disco nao contem o hash nem o segredo em claro.
#[cfg(windows)]
#[test]
fn cofre_dpapi_guarda_hash_e_totp_e_autentica_e2e() {
    build_all();
    let base = setup("dpapi-blob");
    vault_cmd(
        &base,
        "dpapi",
        &["--vault-set-password"],
        Some("senha-blob-dpapi\n"),
    );
    let totp = vault_cmd(&base, "dpapi", &["--vault-new-totp"], None);
    let secret = String::from_utf8_lossy(&totp.stdout)
        .lines()
        .find_map(|l| l.strip_prefix("segredo: ").map(|s| s.trim().to_string()))
        .unwrap();
    let hash_blob = fs::read(base.join("a").join("vault").join("password-hash.dpapi")).unwrap();
    let totp_blob = fs::read(base.join("a").join("vault").join("totp-secret.dpapi")).unwrap();
    let contains = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).any(|w| w == needle);
    assert!(
        !contains(&hash_blob, b"$argon2id$"),
        "hash em claro no blob"
    );
    assert!(
        !contains(&totp_blob, secret.as_bytes()),
        "TOTP em claro no blob"
    );
    let _ = fs::remove_dir_all(&base);

    let base = vault_flow("dpapi", "dpapi", 48710);
    let _ = fs::remove_dir_all(&base);
}

/// Cofre pedido explicitamente e invalido: o agente falha fechado.
#[test]
fn cofre_backend_invalido_falha_fechado() {
    ensure_built("farol-agent");
    let base = setup("invalido");
    let out = Command::new(bin("farol-agent"))
        .arg("--data-dir")
        .arg(base.join("a"))
        .args(["--vault", "nao-existe", "--vault-status", "--log", "warn"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let _ = fs::remove_dir_all(&base);
}

/// Falhas somam entre sessoes; ao atingir o limite o dispositivo fica bloqueado
/// mesmo com a senha certa, inclusive apos reiniciar o agente. Outro
/// dispositivo permitido nao e afetado.
#[test]
fn bloqueio_persiste_entre_sessoes_e_reinicio_e2e() {
    build_all();
    let base = setup("lock");
    let addr = port(48720);
    let _server = start_server(&base, &addr);
    let client_id = register_client(&addr, &base.join("c"));
    let other_id = register_client(&addr, &base.join("c2"));
    let password = "senha-certa-bloqueio";
    let hash = farol_core::access::hash_password(password).unwrap();
    let agent_args = [
        "--allow-device",
        client_id.as_str(),
        "--allow-device",
        other_id.as_str(),
        "--max-auth-attempts",
        "1",
        "--lockout-threshold",
        "2",
        "--lockout-secs",
        "120",
    ];
    let envs = [("FAROL_PASSWORD_HASH", hash.as_str())];

    let agent = start_agent(&base, &addr, &agent_args, &envs);
    let a_out = base.join("a.out");
    let device = wait_ready(&a_out);
    thread::sleep(Duration::from_secs(1));

    // 1a falha: sessao encerrada (limite por sessao), dispositivo ainda livre
    let (ok, all) = run_client(
        &addr,
        &base.join("c"),
        &device,
        &[("FAROL_ACCESS_PASSWORD", "errada-1")],
    );
    assert!(!ok && all.contains("tentativas esgotadas"), "{all}");
    assert!(!all.contains("dispositivo bloqueado"), "{all}");

    // 2a falha em NOVA sessao (reconexao): soma e bloqueia o dispositivo
    let (ok, all) = run_client(
        &addr,
        &base.join("c"),
        &device,
        &[("FAROL_ACCESS_PASSWORD", "errada-2")],
    );
    assert!(
        !ok && all.contains("dispositivo bloqueado temporariamente"),
        "{all}"
    );

    // senha certa agora e recusada ja no ConnectOffer
    let (ok, all) = run_client(
        &addr,
        &base.join("c"),
        &device,
        &[("FAROL_ACCESS_PASSWORD", password)],
    );
    assert!(!ok && all.contains("Locked"), "{all}");

    // outro dispositivo permitido segue entrando
    let (ok, all) = run_client(
        &addr,
        &base.join("c2"),
        &device,
        &[("FAROL_ACCESS_PASSWORD", password)],
    );
    assert!(ok && all.contains("acesso concedido"), "{all}");

    // reinicia o agente: bloqueio vem de lockouts.json
    drop(agent);
    thread::sleep(Duration::from_secs(1));
    let lockouts = fs::read_to_string(base.join("a").join("lockouts.json")).unwrap();
    assert!(lockouts.contains(&client_id), "{lockouts}");
    let _agent = start_agent(&base, &addr, &agent_args, &envs);
    let device2 = wait_ready(&a_out);
    assert_eq!(device, device2);
    thread::sleep(Duration::from_secs(2));
    let (ok, all) = run_client(
        &addr,
        &base.join("c"),
        &device,
        &[("FAROL_ACCESS_PASSWORD", password)],
    );
    assert!(
        !ok && all.contains("Locked"),
        "bloqueio deveria sobreviver ao reinicio:\n{all}"
    );

    let audit = read_audit(&base);
    assert!(
        audit.iter().any(|r| matches!(
            &r.event,
            AuditEvent::DeviceLocked { peer, lockouts: 1, until } if *peer == client_id && *until > now_secs()
        )),
        "{audit:#?}"
    );
    assert!(
        audit.iter().filter(|r| matches!(
            &r.event,
            AuditEvent::ConnectionRejected { peer, reason, .. } if *peer == client_id && reason.contains("bloqueado")
        )).count() >= 2,
        "{audit:#?}"
    );
    let _ = fs::remove_dir_all(&base);
}

/// O bloqueio expira: depois do prazo a senha certa volta a funcionar e o
/// sucesso zera o contador de falhas do dispositivo.
#[test]
fn bloqueio_expira_e_sucesso_zera_contador_e2e() {
    build_all();
    let base = setup("expira");
    let addr = port(48730);
    let _server = start_server(&base, &addr);
    let client_id = register_client(&addr, &base.join("c"));
    let password = "senha-certa-expira";
    let hash = farol_core::access::hash_password(password).unwrap();
    let _agent = start_agent(
        &base,
        &addr,
        &[
            "--allow-device",
            &client_id,
            "--max-auth-attempts",
            "1",
            "--lockout-threshold",
            "1",
            "--lockout-secs",
            "3",
        ],
        &[("FAROL_PASSWORD_HASH", &hash)],
    );
    let a_out = base.join("a.out");
    let device = wait_ready(&a_out);
    thread::sleep(Duration::from_secs(1));

    let (ok, all) = run_client(
        &addr,
        &base.join("c"),
        &device,
        &[("FAROL_ACCESS_PASSWORD", "errada")],
    );
    assert!(
        !ok && all.contains("dispositivo bloqueado temporariamente"),
        "{all}"
    );
    let (ok, all) = run_client(
        &addr,
        &base.join("c"),
        &device,
        &[("FAROL_ACCESS_PASSWORD", password)],
    );
    assert!(!ok && all.contains("Locked"), "{all}");

    thread::sleep(Duration::from_secs(4));
    let (ok, all) = run_client(
        &addr,
        &base.join("c"),
        &device,
        &[("FAROL_ACCESS_PASSWORD", password)],
    );
    assert!(
        ok && all.contains("acesso concedido"),
        "bloqueio deveria ter expirado:\n{all}"
    );

    thread::sleep(Duration::from_secs(1));
    let lockouts = fs::read_to_string(base.join("a").join("lockouts.json")).unwrap();
    let parsed: farol_core::access::DeviceLockouts = serde_json::from_str(&lockouts).unwrap();
    let rec = parsed.devices.get(&client_id).cloned().unwrap_or_default();
    assert_eq!(rec.failures, 0, "{lockouts}");
    assert_eq!(rec.locked_until, 0, "{lockouts}");
    let _ = fs::remove_dir_all(&base);
}
