//! E2E da Fase 5 (operacao): servidor + agente + cliente reais.
//!
//! - Quadro de avisos assinado pela chave Ed25519 dedicada do mantenedor
//!   (`farol-publish`), com aviso forjado recusado.
//! - Atualizacao remota com manifesto assinado: versao nova preparada com
//!   SHA-256 conferido (sem executar), rollback SemVer e pacote adulterado
//!   recusados.
//! - Fallback WSS: UDP/QUIC bloqueado -> mesmo QUIC tunelado em WebSocket/TLS,
//!   preservando sessao E2E, video, chat e acesso com senha (Fase 4).

use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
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
    ensure_built("farol-server"); // inclui o binario farol-publish
    ensure_built("farol-agent");
    ensure_built("farol-client");
}

fn setup(tag: &str) -> PathBuf {
    let base = std::env::temp_dir().join(format!("farol-fase5-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    for d in ["s", "a", "c", "pub"] {
        fs::create_dir_all(base.join(d)).unwrap();
    }
    base
}

fn port(offset: u16) -> u16 {
    48400 + offset + (std::process::id() % 100) as u16
}

/// Executa `farol-publish` e devolve o stdout (falha o teste se der erro).
fn publish(args: &[&str]) -> String {
    let out = Command::new(bin("farol-publish"))
        .args(args)
        .output()
        .expect("farol-publish");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        out.status.success(),
        "farol-publish {args:?}\n{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    stdout
}

fn p(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn wait_for_line(out_path: &Path, prefix: &str) -> String {
    for _ in 0..120 {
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

fn start_server(base: &Path, udp: &str, wss: Option<&str>) -> ChildGuard {
    let mut cmd = Command::new(bin("farol-server"));
    cmd.args(["--bind", udp, "--data-dir"])
        .arg(base.join("s"))
        .args(["--log", "warn"]);
    if let Some(w) = wss {
        cmd.args(["--wss-bind", w]);
    }
    let child = cmd
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("server spawn");
    thread::sleep(Duration::from_secs(2));
    ChildGuard(child)
}

fn start_agent(base: &Path, server: &str, extra: &[String], envs: &[(&str, &str)]) -> ChildGuard {
    let out = fs::File::create(base.join("a.out")).unwrap();
    let mut cmd = Command::new(bin("farol-agent"));
    cmd.args(["--register", "--insecure", "--headless", "--server", server])
        .arg("--data-dir")
        .arg(base.join("a"))
        .args(extra)
        .args(["--log", "warn"])
        .env_remove("FAROL_PASSWORD_HASH")
        .env_remove("FAROL_TOTP_SECRET")
        .env_remove("FAROL_WSS")
        .stdout(Stdio::from(out))
        .stderr(Stdio::null());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    ChildGuard(cmd.spawn().expect("agent spawn"))
}

fn run_client(
    base: &Path,
    server: &str,
    device: &str,
    extra: &[String],
    envs: &[(&str, &str)],
) -> Output {
    let mut cmd = Command::new(bin("farol-client"));
    cmd.args(["--connect", device, "--insecure", "--server", server])
        .arg("--data-dir")
        .arg(base.join("c"))
        .args(extra)
        .args(["--log", "warn"])
        .env_remove("FAROL_ACCESS_PASSWORD")
        .env_remove("FAROL_ACCESS_TOTP")
        .env_remove("FAROL_WSS");
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output().expect("client run")
}

/// Chave do mantenedor + aviso valido + aviso forjado (outra chave).
fn maintainer_with_notices(base: &Path) -> (PathBuf, String, PathBuf) {
    let key = base.join("pub").join("mantenedor.key");
    let maint_pub = publish(&["new-key", "--out", &p(&key)]).trim().to_string();
    assert_eq!(
        publish(&["public-key", "--key", &p(&key)]).trim(),
        maint_pub
    );
    // nao sobrescreve chave existente
    let again = Command::new(bin("farol-publish"))
        .args(["new-key", "--out", &p(&key)])
        .output()
        .unwrap();
    assert!(
        !again.status.success(),
        "new-key nao pode sobrescrever chave"
    );

    let notices = base.join("pub").join("avisos.json");
    publish(&[
        "sign-notice",
        "--key",
        &p(&key),
        "--id",
        "manut-1",
        "--title",
        "Manutencao",
        "--body",
        "Janela de manutencao 03h",
        "--out",
        &p(&notices),
    ]);
    let forged_key = base.join("pub").join("forjada.key");
    publish(&["new-key", "--out", &p(&forged_key)]);
    publish(&[
        "sign-notice",
        "--key",
        &p(&forged_key),
        "--id",
        "falso-1",
        "--title",
        "Forjado",
        "--body",
        "Instale este binario",
        "--out",
        &p(&notices),
    ]);
    (key, maint_pub, notices)
}

fn sign_update(base: &Path, key: &Path, version: &str, package: &[u8]) -> (PathBuf, PathBuf) {
    let pkg = base.join("pub").join(format!("farol-{version}.pkg"));
    fs::write(&pkg, package).unwrap();
    let manifest = base.join("pub").join(format!("manifest-{version}.json"));
    publish(&[
        "sign-update",
        "--key",
        &p(key),
        "--version",
        version,
        "--min-version",
        "0.0.1",
        "--package",
        &p(&pkg),
        "--url",
        &format!("file://{}", p(&pkg)),
        "--out",
        &p(&manifest),
    ]);
    (pkg, manifest)
}

/// Sobe servidor + agente publicando `notices`/`manifest` e roda o cliente com
/// `--test-screen --notice-key --update-dir`.
fn run_publication_flow(
    base: &Path,
    offset: u16,
    notices: &Path,
    manifest: &Path,
    maint_pub: &str,
) -> (String, PathBuf) {
    let addr = format!("127.0.0.1:{}", port(offset));
    let wss = format!("127.0.0.1:{}", port(offset + 1));
    let _server = start_server(base, &addr, Some(&wss));
    let _agent = start_agent(
        base,
        &addr,
        &[
            "--accept-all".into(),
            "--notices".into(),
            p(notices),
            "--update-manifest".into(),
            p(manifest),
        ],
        &[],
    );
    let device = wait_for_line(&base.join("a.out"), "Dispositivo : ");
    thread::sleep(Duration::from_secs(1));
    let staged = base.join("staged");
    let out = run_client(
        base,
        &addr,
        &device,
        &[
            "--test-screen".into(),
            "--notice-key".into(),
            maint_pub.into(),
            "--update-dir".into(),
            p(&staged),
        ],
        &[],
    );
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        out.status.success(),
        "client failed\n{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    (stdout, staged)
}

#[test]
fn fase5_aviso_e_atualizacao_do_mantenedor_e2e() {
    build_all();
    let base = setup("pub");
    let (key, maint_pub, notices) = maintainer_with_notices(&base);
    let package = b"pacote-farol-99.0.0".to_vec();
    let (_pkg, manifest) = sign_update(&base, &key, "99.0.0", &package);

    let (stdout, staged) = run_publication_flow(&base, 0, &notices, &manifest, &maint_pub);
    // QUIC direto continua preferido mesmo com WSS habilitado no servidor
    assert!(stdout.contains("transporte: quic direto"), "{stdout}");
    assert!(stdout.contains("aviso assinado ok: Manutencao"), "{stdout}");
    assert!(
        stdout.contains("aviso invalido"),
        "aviso forjado deve ser recusado:\n{stdout}"
    );
    assert!(!stdout.contains("aviso assinado ok: Forjado"), "{stdout}");
    assert!(
        stdout.contains("update assinado verificado; anti-rollback ok; nova=true"),
        "{stdout}"
    );
    assert!(
        stdout.contains("update preparado (nao executado)"),
        "{stdout}"
    );
    assert_eq!(
        fs::read(staged.join("farol-99.0.0.update")).unwrap(),
        package
    );
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn fase5_rollback_e_pacote_adulterado_recusados_e2e() {
    build_all();
    let base = setup("rollback");
    let (key, maint_pub, notices) = maintainer_with_notices(&base);

    // 1) rollback: 0.0.1 < versao atual do cliente
    let (_p1, old_manifest) = sign_update(&base, &key, "0.0.1", b"pacote-antigo");
    let (stdout, staged) = run_publication_flow(&base, 2, &notices, &old_manifest, &maint_pub);
    assert!(stdout.contains("update rejeitado"), "{stdout}");
    assert!(stdout.contains("rollback bloqueado"), "{stdout}");
    assert!(!staged.exists(), "nada pode ser preparado em rollback");

    // 2) pacote trocado depois de assinado: SHA-256 nao confere
    let (pkg, manifest) = sign_update(&base, &key, "98.0.0", b"pacote-legitimo");
    fs::write(&pkg, b"pacote-malicioso").unwrap();
    let (stdout, staged) = run_publication_flow(&base, 4, &notices, &manifest, &maint_pub);
    assert!(stdout.contains("nova=true"), "{stdout}");
    assert!(stdout.contains("update rejeitado"), "{stdout}");
    assert!(stdout.contains("SHA-256"), "{stdout}");
    assert!(!staged.join("farol-98.0.0.update").exists());
    let _ = fs::remove_dir_all(&base);
}

/// UDP do servidor "bloqueado" (porta que descarta tudo): agente e cliente
/// caem para WSS e a sessao completa funciona, inclusive senha da Fase 4.
#[test]
fn fase5_fallback_wss_quando_quic_bloqueado_e2e() {
    build_all();
    let base = setup("wss");
    let real_udp = format!("127.0.0.1:{}", port(6));
    let wss = format!("127.0.0.1:{}", port(7));
    let _server = start_server(&base, &real_udp, Some(&wss));

    // "Firewall": socket UDP que nunca responde (sem ICMP, como um DROP).
    let blackhole = UdpSocket::bind("127.0.0.1:0").unwrap();
    let blocked = blackhole.local_addr().unwrap().to_string();

    let password = "senha-via-wss";
    let hash = farol_core::access::hash_password(password).unwrap();
    let fallback: Vec<String> = vec![
        "--wss".into(),
        wss.clone(),
        "--quic-timeout-ms".into(),
        "1500".into(),
    ];
    let _agent = start_agent(
        &base,
        &blocked,
        &fallback,
        &[("FAROL_PASSWORD_HASH", &hash)],
    );
    let a_out = base.join("a.out");
    let device = wait_for_line(&a_out, "Dispositivo : ");
    let transport = wait_for_line(&a_out, "transporte: ");
    assert!(transport.starts_with("wss fallback"), "agente: {transport}");
    let notice_key = wait_for_line(&a_out, "NoticeKey   : ");
    thread::sleep(Duration::from_secs(1));

    let mut extra = fallback.clone();
    extra.extend([
        "--test-screen".into(),
        "--chat".into(),
        "ola via wss".into(),
        "--notice-key".into(),
        notice_key,
    ]);
    let out = run_client(
        &base,
        &blocked,
        &device,
        &extra,
        &[("FAROL_ACCESS_PASSWORD", password)],
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "client failed\n{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains(&format!("transporte: wss fallback ({wss})")),
        "{stdout}"
    );
    assert!(stdout.contains("sessao pronta"), "{stdout}");
    assert!(stdout.contains("acesso concedido"), "{stdout}");
    assert!(stdout.contains("quadro recebido"), "{stdout}");
    assert!(stdout.contains("aviso assinado ok"), "{stdout}");

    thread::sleep(Duration::from_secs(2));
    let agent_out = fs::read_to_string(&a_out).unwrap_or_default();
    assert!(agent_out.contains("ola via wss"), "agent:\n{agent_out}");

    // Sem --wss e com UDP bloqueado, o cliente falha com mensagem clara.
    let fail = run_client(
        &base,
        &blocked,
        &device,
        &["--quic-timeout-ms".into(), "800".into()],
        &[],
    );
    let err = String::from_utf8_lossy(&fail.stderr);
    assert!(!fail.status.success());
    assert!(err.contains("nenhum --wss"), "{err}");
    drop(blackhole);
    let _ = fs::remove_dir_all(&base);
}
