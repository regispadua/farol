//! Integracao do binario `farol-update`: fetch por HTTPS com CA fixa, apply
//! com teste de saude, reversao automatica, rollback manual e piso persistente.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use farol_core::crypto::{Identity, SignatureBytes};
use farol_core::session_proto::UpdateManifest;

const EXE: &str = env!("CARGO_BIN_EXE_farol-update");

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("farol-update-cli-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn write_manifest(dir: &Path, maint: &Identity, version: &str, data: &[u8], url: &str) -> PathBuf {
    let mut m = UpdateManifest {
        version: version.into(),
        min_version: "0.0.1".into(),
        sha256: farol_core::ops::sha256_bytes(data),
        url: url.into(),
        signature: SignatureBytes::from_bytes([0u8; 64]),
    };
    farol_core::ops::sign_update_manifest(maint, &mut m);
    let p = dir.join(format!("manifest-{version}.json"));
    std::fs::write(&p, serde_json::to_vec(&m).unwrap()).unwrap();
    p
}

fn run(args: &[&str]) -> (bool, String) {
    let out = Command::new(EXE).args(args).output().expect("farol-update");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), text)
}

fn s(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

/// Binario executavel de verdade (o proprio farol-update) com um sufixo que
/// diferencia as versoes; o sufixo nao impede a execucao (overlay).
fn runnable(tag: &[u8]) -> Vec<u8> {
    let mut b = std::fs::read(EXE).unwrap();
    b.extend_from_slice(tag);
    b
}

#[test]
fn apply_saude_rollback_e_piso() {
    let d = tmp("apply");
    let maint = Identity::generate();
    let key = maint.public_key().to_string();
    let target = d.join(format!("app{}", std::env::consts::EXE_SUFFIX));
    let original = runnable(b"FAROL-ORIGINAL-0.1.0");
    std::fs::write(&target, &original).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let state = d.join("state");

    // 1) pacote executavel 2.0.0 com teste de saude --version
    let novo = runnable(b"FAROL-NOVO-2.0.0");
    let pkg = d.join("novo.pkg");
    std::fs::write(&pkg, &novo).unwrap();
    let m2 = write_manifest(&d, &maint, "2.0.0", &novo, "");
    let apply_args = |m: &Path, p: &Path| -> Vec<String> {
        vec![
            "apply".into(),
            "--manifest".into(),
            s(m),
            "--package".into(),
            s(p),
            "--key".into(),
            key.clone(),
            "--current-version".into(),
            "0.1.0".into(),
            "--target".into(),
            s(&target),
            "--state-dir".into(),
            s(&state),
            "--health-arg=--version".into(),
        ]
    };
    let a = apply_args(&m2, &pkg);
    let (ok, out) = run(&a.iter().map(String::as_str).collect::<Vec<_>>());
    assert!(ok, "{out}");
    assert!(out.contains("aplicado: 0.1.0 -> 2.0.0"), "{out}");
    assert_eq!(std::fs::read(&target).unwrap(), novo);

    let (ok, out) = run(&["status", "--state-dir", &s(&state)]);
    assert!(
        ok && out.contains("\"applied\"") && out.contains("\"2.0.0\""),
        "{out}"
    );

    // mesma versao: recusada
    let (ok, out) = run(&a.iter().map(String::as_str).collect::<Vec<_>>());
    assert!(!ok && out.contains("ja aplicada"), "{out}");

    // 2) rollback manual
    let (ok, out) = run(&["rollback", "--state-dir", &s(&state)]);
    assert!(ok && out.contains("revertido: 2.0.0 -> 0.1.0"), "{out}");
    assert_eq!(std::fs::read(&target).unwrap(), original);

    // 3) piso persistente: 1.0.0 < 2.0.0 ja aplicado, mesmo declarando 0.1.0
    let v1 = runnable(b"FAROL-1.0.0");
    let p1 = d.join("v1.pkg");
    std::fs::write(&p1, &v1).unwrap();
    let m1 = write_manifest(&d, &maint, "1.0.0", &v1, "");
    let a1 = apply_args(&m1, &p1);
    let (ok, out) = run(&a1.iter().map(String::as_str).collect::<Vec<_>>());
    assert!(!ok && out.contains("rollback"), "{out}");
    assert_eq!(std::fs::read(&target).unwrap(), original);

    // 4) pacote que nao executa: teste de saude falha e reverte sozinho
    let lixo = b"isto nao e um executavel".to_vec();
    let p3 = d.join("lixo.pkg");
    std::fs::write(&p3, &lixo).unwrap();
    let m3 = write_manifest(&d, &maint, "3.0.0", &lixo, "");
    let a3 = apply_args(&m3, &p3);
    let (ok, out) = run(&a3.iter().map(String::as_str).collect::<Vec<_>>());
    assert!(!ok, "{out}");
    assert!(
        out.contains("teste de saude falhou") && out.contains("revertido"),
        "{out}"
    );
    assert_eq!(
        std::fs::read(&target).unwrap(),
        original,
        "binario original restaurado"
    );

    // 5) chave errada: nada muda
    let outro = Identity::generate();
    let m_forjado = write_manifest(&d, &outro, "4.0.0", &novo, "");
    let a4 = apply_args(&m_forjado, &pkg);
    let (ok, out) = run(&a4.iter().map(String::as_str).collect::<Vec<_>>());
    assert!(!ok, "{out}");
    assert_eq!(std::fs::read(&target).unwrap(), original);
    let _ = std::fs::remove_dir_all(&d);
}

struct Pki {
    ca_pem: String,
    cert: rustls::pki_types::CertificateDer<'static>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
}

fn pki() -> Pki {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()])
        .unwrap()
        .signed_by(&leaf_key, &ca, &ca_key)
        .unwrap();
    Pki {
        ca_pem: ca.pem(),
        cert: leaf.der().clone(),
        key: rustls::pki_types::PrivatePkcs8KeyDer::from(leaf_key.serialize_der()).into(),
    }
}

/// Servidor HTTPS minimo que serve arquivos de `root`.
fn https_serve(p: &Pki, root: PathBuf) -> String {
    rustls::crypto::ring::default_provider()
        .install_default()
        .ok();
    let cfg = Arc::new(
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![p.cert.clone()], p.key.clone_key())
            .unwrap(),
    );
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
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
                .trim_start_matches('/');
            let (status, body) = match std::fs::read(root.join(path)) {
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

#[test]
fn fetch_https_com_ca_fixa() {
    let d = tmp("fetch");
    let www = d.join("www");
    std::fs::create_dir_all(&www).unwrap();
    let p = pki();
    let base = https_serve(&p, www.clone());
    let ca = d.join("ca.pem");
    std::fs::write(&ca, &p.ca_pem).unwrap();
    let maint = Identity::generate();
    let pkg = b"pacote-via-https-5.0.0".to_vec();
    std::fs::write(www.join("farol-5.0.0.pkg"), &pkg).unwrap();
    let m = write_manifest(
        &www,
        &maint,
        "5.0.0",
        &pkg,
        &format!("{base}/farol-5.0.0.pkg"),
    );
    let manifest_url = format!("{base}/{}", m.file_name().unwrap().to_string_lossy());
    let staged = d.join("staged");
    let key = maint.public_key().to_string();

    let (ok, out) = run(&[
        "fetch",
        "--manifest",
        &manifest_url,
        "--key",
        &key,
        "--current-version",
        "0.1.0",
        "--dir",
        &s(&staged),
        "--ca",
        &s(&ca),
    ]);
    assert!(ok, "{out}");
    assert!(
        out.contains("preparado (nao executado): versao=5.0.0"),
        "{out}"
    );
    assert_eq!(
        std::fs::read(staged.join("farol-5.0.0.update")).unwrap(),
        pkg
    );

    // sem a CA privada, as raizes do SO recusam o certificado
    let (ok, out) = run(&[
        "fetch",
        "--manifest",
        &manifest_url,
        "--key",
        &key,
        "--current-version",
        "0.1.0",
        "--dir",
        &s(&d.join("staged2")),
    ]);
    assert!(!ok, "{out}");

    // http:// sem opt-in recusado antes de conectar
    let (ok, out) = run(&[
        "fetch",
        "--manifest",
        "http://127.0.0.1:9/m.json",
        "--key",
        &key,
        "--current-version",
        "0.1.0",
        "--dir",
        &s(&staged),
    ]);
    assert!(!ok && out.contains("http:// recusado"), "{out}");
    let _ = std::fs::remove_dir_all(&d);
}
