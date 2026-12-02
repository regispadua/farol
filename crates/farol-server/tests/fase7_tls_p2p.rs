//! E2E da Fase 7: TLS verificado no QUIC e caminho direto P2P.
//!
//! - TLS: servidor com certificado de CA propria (`--quic-cert/--quic-key`);
//!   agente e cliente sem `--insecure`, com `--quic-ca` (+ `--quic-name`).
//!   CA errada, nome divergente e ausencia de CA sao recusados.
//! - P2P: hole punching coordenado pelo ponto de encontro do servidor; sessao
//!   (tela + chat) trafega pelo QUIC direto. Sem o host participar, o cliente
//!   cai para o relay no prazo; sem ponto de encontro, candidatos locais.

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
    let base = std::env::temp_dir().join(format!("farol-fase7-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    for d in ["s", "a", "c"] {
        fs::create_dir_all(base.join(d)).unwrap();
    }
    base
}

fn port(base: u16) -> String {
    format!("127.0.0.1:{}", base + (std::process::id() % 100) as u16)
}

struct Pki {
    ca: PathBuf,
    cert: PathBuf,
    key: PathBuf,
}

/// CA propria + certificado do servidor para `127.0.0.1` e `farol.test`.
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
    };
    fs::write(&out.ca, ca.pem()).unwrap();
    fs::write(&out.cert, leaf.pem()).unwrap();
    fs::write(&out.key, leaf_key.serialize_pem()).unwrap();
    out
}

fn start_server(base: &Path, addr: &str, extra: &[&str]) -> ChildGuard {
    let out = fs::File::create(base.join("s.out")).unwrap();
    let server = Command::new(bin("farol-server"))
        .args(["--bind", addr, "--data-dir"])
        .arg(base.join("s"))
        .args(extra)
        .args(["--log", "warn"])
        .stdout(Stdio::from(out))
        .stderr(Stdio::null())
        .spawn()
        .expect("server spawn");
    thread::sleep(Duration::from_secs(2));
    ChildGuard(server)
}

/// Sobe o agente (`--accept-all`, headless) e devolve (guarda, ID).
fn start_agent(base: &Path, addr: &str, extra: &[&str]) -> (ChildGuard, String) {
    let a_out = base.join("a.out");
    let a_file = fs::File::create(&a_out).unwrap();
    let child = Command::new(bin("farol-agent"))
        .args(["--register", "--headless", "--accept-all", "--server", addr])
        .arg("--data-dir")
        .arg(base.join("a"))
        .args(extra)
        .args(["--log", "warn"])
        .current_dir(base.join("a"))
        .env_remove("FAROL_PASSWORD_HASH")
        .env_remove("FAROL_TOTP_SECRET")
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
        .args(["--server", addr, "--data-dir"])
        .arg(data_dir)
        .args(args)
        .args(["--log", "warn"])
        .env_remove("FAROL_ACCESS_PASSWORD")
        .env_remove("FAROL_ACCESS_TOTP")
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

/// Agente e cliente sem `--insecure`: certificado do servidor validado pela
/// CA propria (por IP no agente, por nome no cliente) e sessao completa.
#[test]
fn quic_tls_verificado_com_ca_propria_e2e() {
    build_all();
    let base = setup("tls-ok");
    let pk = pki(&base, "srv");
    let addr = port(48800);
    let _server = start_server(
        &base,
        &addr,
        &[
            "--quic-cert",
            pk.cert.to_str().unwrap(),
            "--quic-key",
            pk.key.to_str().unwrap(),
        ],
    );
    let s_out = fs::read_to_string(base.join("s.out")).unwrap_or_default();
    assert!(s_out.contains("QUIC TLS: certificado"), "{s_out}");

    let ca = pk.ca.to_str().unwrap();
    let (_agent, device) = start_agent(&base, &addr, &["--quic-ca", ca]);
    let (ok, reg) = client(
        &addr,
        &base.join("c"),
        &["--register", "--quic-ca", ca, "--quic-name", "farol.test"],
    );
    assert!(ok, "{reg}");
    assert!(
        reg.contains("QUIC TLS: verificado (CA de --quic-ca, nome farol.test)"),
        "{reg}"
    );

    let (ok, all) = client(
        &addr,
        &base.join("c"),
        &[
            "--connect",
            &device,
            "--quic-ca",
            ca,
            "--quic-name",
            "farol.test",
            "--test-screen",
            "--chat",
            "ola tls verificado",
        ],
    );
    assert!(ok, "{all}");
    assert!(all.contains("quadro recebido"), "{all}");
    let agent = agent_out(&base);
    assert!(
        agent.contains("QUIC TLS: verificado (CA de --quic-ca, nome 127.0.0.1)"),
        "{agent}"
    );
    assert!(agent.contains("ola tls verificado"), "{agent}");
    let _ = fs::remove_dir_all(&base);
}

/// CA errada, nome divergente e ausencia de CA (raizes do sistema nao
/// conhecem a CA propria) sao recusados no handshake; `--insecure` continua
/// existindo so como modo explicito de desenvolvimento.
#[test]
fn quic_tls_recusa_ca_errada_nome_divergente_e_sem_ca_e2e() {
    build_all();
    let base = setup("tls-deny");
    let pk = pki(&base, "srv");
    let other = pki(&base, "outra");
    let addr = port(48810);
    let _server = start_server(
        &base,
        &addr,
        &[
            "--quic-cert",
            pk.cert.to_str().unwrap(),
            "--quic-key",
            pk.key.to_str().unwrap(),
        ],
    );
    let ping = |extra: &[&str]| {
        let mut args = vec!["--ping", "--quic-timeout-ms", "1500"];
        args.extend_from_slice(extra);
        client(&addr, &base.join("c"), &args)
    };

    let (ok, all) = ping(&["--quic-ca", pk.ca.to_str().unwrap()]);
    assert!(ok && all.contains("pong"), "CA certa deve passar:\n{all}");

    let (ok, all) = ping(&["--quic-ca", other.ca.to_str().unwrap()]);
    assert!(!ok, "CA errada deve falhar:\n{all}");
    assert!(all.to_lowercase().contains("cert"), "{all}");

    let (ok, all) = ping(&[
        "--quic-ca",
        pk.ca.to_str().unwrap(),
        "--quic-name",
        "outro.nome",
    ]);
    assert!(!ok, "nome divergente deve falhar:\n{all}");

    let (ok, all) = ping(&[]);
    assert!(!ok, "sem CA e sem --insecure deve falhar:\n{all}");
    assert!(
        all.contains("raizes do sistema") || all.contains("CA do sistema"),
        "{all}"
    );

    let (ok, all) = ping(&["--insecure"]);
    assert!(ok && all.contains("INSEGURO"), "{all}");
    let _ = fs::remove_dir_all(&base);
}

/// Hole punching coordenado: o servidor observa os enderecos UDP do P2P, os
/// dois lados abrem o QUIC direto e tela + chat trafegam por ele.
#[test]
fn p2p_hole_punching_coordenado_e2e() {
    build_all();
    let base = setup("p2p");
    let addr = port(48820);
    let _server = start_server(&base, &addr, &[]);
    let s_out = fs::read_to_string(base.join("s.out")).unwrap_or_default();
    assert!(s_out.contains("Encontro P2P: "), "{s_out}");
    let (_agent, device) = start_agent(&base, &addr, &["--insecure"]);
    let (ok, reg) = client(&addr, &base.join("c"), &["--register", "--insecure"]);
    assert!(ok, "{reg}");

    let (ok, all) = client(
        &addr,
        &base.join("c"),
        &[
            "--connect",
            &device,
            "--insecure",
            "--test-screen",
            "--chat",
            "ola pelo p2p",
        ],
    );
    assert!(ok, "{all}");
    assert!(
        all.contains("p2p: endereco publico observado pelo servidor"),
        "{all}"
    );
    assert!(all.contains("caminho: direto p2p"), "{all}");
    assert!(all.contains("quadro recebido"), "{all}");

    let agent = agent_out(&base);
    assert!(agent.contains("p2p: conexao direta"), "{agent}");
    assert!(agent.contains("p2p: stream recebido"), "{agent}");
    assert!(agent.contains("ola pelo p2p"), "{agent}");
    let _ = fs::remove_dir_all(&base);
}

/// Host sem P2P (`--no-p2p`): o cliente tenta, nao recebe resposta no prazo e
/// cai para o relay sem perder a sessao.
#[test]
fn p2p_cai_para_relay_quando_host_nao_participa_e2e() {
    build_all();
    let base = setup("p2p-relay");
    let addr = port(48830);
    let _server = start_server(&base, &addr, &[]);
    let (_agent, device) = start_agent(&base, &addr, &["--insecure", "--no-p2p"]);
    let (ok, reg) = client(&addr, &base.join("c"), &["--register", "--insecure"]);
    assert!(ok, "{reg}");

    let started = std::time::Instant::now();
    let (ok, all) = client(
        &addr,
        &base.join("c"),
        &[
            "--connect",
            &device,
            "--insecure",
            "--p2p-timeout-ms",
            "700",
            "--test-screen",
            "--chat",
            "ola pelo relay",
        ],
    );
    assert!(ok, "{all}");
    assert!(all.contains("p2p: indisponivel"), "{all}");
    assert!(all.contains("caminho: relay"), "{all}");
    assert!(all.contains("quadro recebido"), "{all}");
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "fallback deve respeitar o prazo"
    );

    let agent = agent_out(&base);
    assert!(!agent.contains("p2p: conexao direta"), "{agent}");
    assert!(agent.contains("ola pelo relay"), "{agent}");
    let _ = fs::remove_dir_all(&base);
}

/// Servidor sem ponto de encontro (`--no-punch`): na mesma rede os candidatos
/// locais bastam; e `--no-p2p` no cliente forca o relay.
#[test]
fn p2p_sem_encontro_usa_candidatos_locais_e_no_p2p_forca_relay_e2e() {
    build_all();
    let base = setup("p2p-lan");
    let addr = port(48840);
    let _server = start_server(&base, &addr, &["--no-punch"]);
    let s_out = fs::read_to_string(base.join("s.out")).unwrap_or_default();
    assert!(s_out.contains("Encontro P2P: desligado"), "{s_out}");
    let (_agent, device) = start_agent(&base, &addr, &["--insecure"]);
    let (ok, reg) = client(&addr, &base.join("c"), &["--register", "--insecure"]);
    assert!(ok, "{reg}");

    let (ok, all) = client(
        &addr,
        &base.join("c"),
        &["--connect", &device, "--insecure", "--test-screen"],
    );
    assert!(ok, "{all}");
    assert!(all.contains("caminho: direto p2p"), "{all}");
    assert!(!all.contains("endereco publico observado"), "{all}");

    let (ok, all) = client(
        &addr,
        &base.join("c"),
        &[
            "--connect",
            &device,
            "--insecure",
            "--no-p2p",
            "--test-screen",
        ],
    );
    assert!(ok, "{all}");
    assert!(all.contains("caminho: relay"), "{all}");
    assert!(all.contains("quadro recebido"), "{all}");
    let _ = fs::remove_dir_all(&base);
}
