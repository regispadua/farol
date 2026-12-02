//! E2E operacional (pendencias de operacao): servidor + agente + cliente reais.
//!
//! - Manifesto (no agente) e pacote (no cliente) obtidos por HTTPS com CA fixa.
//! - WSS com certificado PEM real e TLS verificado (CA + nome) no agente e no
//!   cliente; CA errada recusada.

use std::io::{Read, Write};
use std::net::{TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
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

fn setup(tag: &str) -> PathBuf {
    let base = std::env::temp_dir().join(format!("farol-op-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    for d in ["s", "a", "c", "www", "pki"] {
        fs::create_dir_all(base.join(d)).unwrap();
    }
    base
}

fn port(offset: u16) -> u16 {
    48600 + offset + (std::process::id() % 100) as u16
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

/// CA privada + certificado para `127.0.0.1` e `farol.test`, gravados em PEM.
struct Pki {
    ca: PathBuf,
    cert: PathBuf,
    key: PathBuf,
    cert_der: rustls::pki_types::CertificateDer<'static>,
    key_der: rustls::pki_types::PrivateKeyDer<'static>,
}

fn pki(dir: &Path, tag: &str) -> Pki {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf = rcgen::CertificateParams::new(vec!["127.0.0.1".into(), "farol.test".into()])
        .unwrap()
        .signed_by(&leaf_key, &ca, &ca_key)
        .unwrap();
    let out = Pki {
        ca: dir.join(format!("{tag}-ca.pem")),
        cert: dir.join(format!("{tag}-cert.pem")),
        key: dir.join(format!("{tag}-key.pem")),
        cert_der: leaf.der().clone(),
        key_der: rustls::pki_types::PrivatePkcs8KeyDer::from(leaf_key.serialize_der()).into(),
    };
    fs::write(&out.ca, ca.pem()).unwrap();
    fs::write(&out.cert, leaf.pem()).unwrap();
    fs::write(&out.key, leaf_key.serialize_pem()).unwrap();
    out
}

/// Servidor HTTPS minimo que serve arquivos de `root`.
fn https_serve(pk: &Pki, root: PathBuf) -> String {
    rustls::crypto::ring::default_provider()
        .install_default()
        .ok();
    let cfg = Arc::new(
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![pk.cert_der.clone()], pk.key_der.clone_key())
            .unwrap(),
    );
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    thread::spawn(move || {
        for sock in l.incoming().flatten() {
            let Ok(conn) = rustls::ServerConnection::new(cfg.clone()) else {
                continue;
            };
            let mut tls = rustls::StreamOwned::new(conn, sock);
            let mut req = Vec::new();
            let mut b = [0u8; 1];
            while !req.ends_with(b"\r\n\r\n") {
                if tls.read(&mut b).unwrap_or(0) == 0 {
                    break;
                }
                req.push(b[0]);
            }
            let line = String::from_utf8_lossy(&req).into_owned();
            let path = line
                .split_whitespace()
                .nth(1)
                .unwrap_or("/")
                .trim_start_matches('/')
                .to_string();
            let (status, body) = match fs::read(root.join(&path)) {
                Ok(body) => ("200 OK", body),
                Err(_) => ("404 Not Found", Vec::new()),
            };
            let head = format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = tls.write_all(head.as_bytes());
            let _ = tls.write_all(&body);
            tls.conn.send_close_notify();
            let _ = tls.flush();
        }
    });
    format!("https://{addr}")
}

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

fn start_server(base: &Path, udp: &str, extra: &[String]) -> ChildGuard {
    let child = Command::new(bin("farol-server"))
        .args(["--bind", udp, "--data-dir"])
        .arg(base.join("s"))
        .args(extra)
        .args(["--log", "warn"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("server spawn");
    thread::sleep(Duration::from_secs(2));
    ChildGuard(child)
}

fn start_agent(base: &Path, server: &str, extra: &[String]) -> ChildGuard {
    let out = fs::File::create(base.join("a.out")).unwrap();
    let child = Command::new(bin("farol-agent"))
        .args(["--register", "--insecure", "--headless", "--accept-all"])
        .args(["--server", server, "--data-dir"])
        .arg(base.join("a"))
        .args(extra)
        .args(["--log", "warn"])
        .env_remove("FAROL_PASSWORD_HASH")
        .env_remove("FAROL_TOTP_SECRET")
        .env_remove("FAROL_WSS")
        .env_remove("FAROL_WSS_CA")
        .stdout(Stdio::from(out))
        .stderr(Stdio::null())
        .spawn()
        .expect("agent spawn");
    ChildGuard(child)
}

fn run_client(base: &Path, server: &str, device: &str, extra: &[String]) -> Output {
    Command::new(bin("farol-client"))
        .args([
            "--connect",
            device,
            "--insecure",
            "--server",
            server,
            "--data-dir",
        ])
        .arg(base.join("c"))
        .args(extra)
        .args(["--log", "warn"])
        .env_remove("FAROL_ACCESS_PASSWORD")
        .env_remove("FAROL_ACCESS_TOTP")
        .env_remove("FAROL_WSS")
        .env_remove("FAROL_WSS_CA")
        .output()
        .expect("client run")
}

/// Agente obtem o manifesto por HTTPS; cliente baixa o pacote por HTTPS,
/// confere SHA-256 e prepara sem executar.
#[test]
fn op_manifesto_e_pacote_via_https_e2e() {
    build_all();
    let base = setup("https");
    let pk = pki(&base.join("pki"), "https");
    let www = base.join("www");
    let site = https_serve(&pk, www.clone());

    let key = base.join("pki").join("mantenedor.key");
    let maint_pub = publish(&["new-key", "--out", &p(&key)]).trim().to_string();
    let package = b"pacote-https-97.0.0".to_vec();
    let pkg = www.join("farol-97.0.0.pkg");
    fs::write(&pkg, &package).unwrap();
    publish(&[
        "sign-update",
        "--key",
        &p(&key),
        "--version",
        "97.0.0",
        "--min-version",
        "0.0.1",
        "--package",
        &p(&pkg),
        "--url",
        &format!("{site}/farol-97.0.0.pkg"),
        "--out",
        &p(&www.join("manifest.json")),
    ]);

    let addr = format!("127.0.0.1:{}", port(0));
    let _server = start_server(&base, &addr, &[]);
    let _agent = start_agent(
        &base,
        &addr,
        &[
            "--update-manifest".into(),
            format!("{site}/manifest.json"),
            "--update-ca".into(),
            p(&pk.ca),
        ],
    );
    let a_out = base.join("a.out");
    let device = wait_for_line(&a_out, "Dispositivo : ");
    let from = wait_for_line(&a_out, "Atualizacao : ");
    assert!(
        from.contains("97.0.0") && from.contains("https://"),
        "{from}"
    );
    thread::sleep(Duration::from_secs(1));

    let staged = base.join("staged");
    let out = run_client(
        &base,
        &addr,
        &device,
        &[
            "--test-screen".into(),
            "--notice-key".into(),
            maint_pub,
            "--update-dir".into(),
            p(&staged),
            "--update-ca".into(),
            p(&pk.ca),
        ],
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("nova=true"), "{stdout}");
    assert!(
        stdout.contains("update preparado (nao executado): versao=97.0.0"),
        "{stdout}"
    );
    assert_eq!(
        fs::read(staged.join("farol-97.0.0.update")).unwrap(),
        package
    );
    let _ = fs::remove_dir_all(&base);
}

/// WSS com certificado PEM real; agente e cliente verificam CA + nome.
#[test]
fn op_wss_tls_verificado_e2e() {
    build_all();
    let base = setup("wsstls");
    let pk = pki(&base.join("pki"), "wss");
    let udp = format!("127.0.0.1:{}", port(2));
    let wss = format!("127.0.0.1:{}", port(3));
    let _server = start_server(
        &base,
        &udp,
        &[
            "--wss-bind".into(),
            wss.clone(),
            "--wss-cert".into(),
            p(&pk.cert),
            "--wss-key".into(),
            p(&pk.key),
        ],
    );
    let blackhole = UdpSocket::bind("127.0.0.1:0").unwrap();
    let blocked = blackhole.local_addr().unwrap().to_string();
    let verified: Vec<String> = vec![
        "--wss".into(),
        wss.clone(),
        "--wss-ca".into(),
        p(&pk.ca),
        "--wss-name".into(),
        "farol.test".into(),
        "--quic-timeout-ms".into(),
        "1500".into(),
    ];
    let _agent = start_agent(&base, &blocked, &verified);
    let a_out = base.join("a.out");
    let device = wait_for_line(&a_out, "Dispositivo : ");
    assert!(wait_for_line(&a_out, "transporte: ").starts_with("wss fallback"));
    thread::sleep(Duration::from_secs(1));

    let mut extra = verified.clone();
    extra.push("--test-screen".into());
    let out = run_client(&base, &blocked, &device, &extra);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains(&format!("transporte: wss fallback ({wss})")),
        "{stdout}"
    );
    assert!(stdout.contains("quadro recebido"), "{stdout}");

    // CA errada: TLS do WSS recusado
    let other = pki(&base.join("pki"), "outra");
    let wrong: Vec<String> = vec![
        "--wss".into(),
        wss.clone(),
        "--wss-ca".into(),
        p(&other.ca),
        "--wss-name".into(),
        "farol.test".into(),
        "--force-wss".into(),
    ];
    let bad = run_client(&base, &blocked, &device, &wrong);
    let err = String::from_utf8_lossy(&bad.stderr);
    assert!(!bad.status.success());
    assert!(err.contains("TLS do WSS"), "{err}");
    drop(blackhole);
    let _ = fs::remove_dir_all(&base);
}
