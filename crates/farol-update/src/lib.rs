#![forbid(unsafe_code)]
#![warn(missing_docs)]
//! Atualizacao remota do Farol (Fase 5/6, operacao).
//!
//! - [`fetch`]: obtem bytes de `https://`, `http://` (so com opt-in), `file://`
//!   ou caminho local, com limite de tamanho e raizes TLS do sistema ou CA fixa.
//! - [`stage`]: verifica assinatura, anti-rollback, versao minima e SHA-256 e
//!   grava o pacote em um diretorio de preparo. Nao executa nada.
//! - [`apply`]: troca o binario alvo com backup, teste de saude opcional e
//!   reversao automatica se o teste falhar. Registra o estado para que nenhum
//!   manifesto mais antigo seja aceito depois (anti-rollback persistente).
//! - [`rollback`]: acao local explicita do administrador que restaura o backup.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use farol_core::crypto::PublicKey;
use farol_core::session_proto::UpdateManifest;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use serde::{Deserialize, Serialize};

/// Limite padrao de download (256 MiB).
pub const DEFAULT_MAX_BYTES: u64 = 256 * 1024 * 1024;
/// Limite de um manifesto JSON (64 KiB).
pub const MAX_MANIFEST_BYTES: u64 = 64 * 1024;
/// Arquivo de estado dentro de `state_dir`.
pub const STATE_FILE: &str = "update-state.json";

/// Como obter conteudo remoto.
#[derive(Debug, Clone)]
pub struct FetchOptions {
    /// Permite `http://` (sem TLS). A integridade continua garantida pelo
    /// SHA-256 assinado, mas o conteudo trafega em claro. Padrao: nao.
    pub allow_http: bool,
    /// CAs fixas (PEM). Se vazio, usa as raizes confiaveis do SO.
    pub ca_roots: Vec<CertificateDer<'static>>,
    /// Tamanho maximo aceito.
    pub max_bytes: u64,
    /// Tempo maximo total da requisicao.
    pub timeout: Duration,
}

impl Default for FetchOptions {
    fn default() -> Self {
        Self {
            allow_http: false,
            ca_roots: Vec::new(),
            max_bytes: DEFAULT_MAX_BYTES,
            timeout: Duration::from_secs(120),
        }
    }
}

/// Le certificados de CA de um arquivo PEM.
pub fn load_ca_pem(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let certs = CertificateDer::pem_file_iter(path)
        .with_context(|| format!("falha ao ler {}", path.display()))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("PEM invalido em {}", path.display()))?;
    if certs.is_empty() {
        bail!("nenhum certificado em {}", path.display());
    }
    Ok(certs)
}

fn local_path(url: &str) -> Option<&str> {
    match url.strip_prefix("file://") {
        // file:///C:/x -> C:/x no Windows; file:///opt/x -> /opt/x no Unix
        Some(rest) if cfg!(windows) && rest.len() > 3 && rest.as_bytes()[2] == b':' => {
            Some(&rest[1..])
        }
        Some(rest) => Some(rest),
        None if url.contains("://") => None,
        None => Some(url),
    }
}

/// Obtem bytes de `url` respeitando [`FetchOptions`].
pub fn fetch(url: &str, opts: &FetchOptions) -> Result<Vec<u8>> {
    if let Some(path) = local_path(url) {
        let len = std::fs::metadata(path)
            .with_context(|| format!("falha ao ler {path}"))?
            .len();
        if len > opts.max_bytes {
            bail!("{path} tem {len} bytes; limite {}", opts.max_bytes);
        }
        return std::fs::read(path).with_context(|| format!("falha ao ler {path}"));
    }
    if url.starts_with("http://") {
        if !opts.allow_http {
            bail!("http:// recusado (sem TLS); use https:// ou habilite explicitamente");
        }
    } else if !url.starts_with("https://") {
        bail!("esquema nao suportado: {url}");
    }

    // CA fixa (pin) quando informada; senao, raizes confiaveis do SO.
    let ders: Vec<CertificateDer<'static>> = if opts.ca_roots.is_empty() {
        let loaded = rustls_native_certs::load_native_certs();
        if loaded.certs.is_empty() {
            bail!(
                "nenhuma CA do sistema carregada ({} erros); informe uma CA (PEM)",
                loaded.errors.len()
            );
        }
        loaded.certs
    } else {
        opts.ca_roots.clone()
    };
    let certs: Vec<ureq::tls::Certificate<'static>> = ders
        .iter()
        .map(|c| ureq::tls::Certificate::from_der(c.as_ref()).to_owned())
        .collect();
    let roots = ureq::tls::RootCerts::Specific(Arc::new(certs));
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .root_certs(roots)
        .build();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .tls_config(tls)
        .https_only(!opts.allow_http)
        .timeout_global(Some(opts.timeout))
        .max_redirects(3)
        .build()
        .into();
    let mut resp = agent
        .get(url)
        .call()
        .with_context(|| format!("download falhou: {url}"))?;
    resp.body_mut()
        .with_config()
        .limit(opts.max_bytes)
        .read_to_vec()
        .with_context(|| {
            format!(
                "falha ao ler corpo de {url} (limite {} bytes)",
                opts.max_bytes
            )
        })
}

/// Obtem e decodifica um manifesto JSON (a assinatura e verificada por quem usa).
pub fn fetch_manifest(url: &str, opts: &FetchOptions) -> Result<UpdateManifest> {
    let small = FetchOptions {
        max_bytes: opts.max_bytes.min(MAX_MANIFEST_BYTES),
        ..opts.clone()
    };
    let bytes = fetch(url, &small)?;
    serde_json::from_slice(&bytes).context("manifesto JSON invalido")
}

fn sanitize_version(v: &str) -> String {
    v.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
        .collect()
}

/// Verifica o manifesto e o pacote e grava `farol-<versao>.update` em `dir`.
/// Recusa versao que nao seja mais nova. Nunca executa o pacote.
pub fn stage(
    manifest: &UpdateManifest,
    maintainer: &PublicKey,
    current_version: &str,
    dir: &Path,
    opts: &FetchOptions,
) -> Result<PathBuf> {
    if !farol_core::ops::verify_update_manifest(manifest, current_version, maintainer)? {
        bail!(
            "versao {} nao e mais nova que {current_version}",
            manifest.version
        );
    }
    let data = fetch(&manifest.url, opts)?;
    farol_core::ops::verify_update_package(manifest, &data, current_version, maintainer)?;
    std::fs::create_dir_all(dir).with_context(|| format!("falha ao criar {}", dir.display()))?;
    let name = format!("farol-{}.update", sanitize_version(&manifest.version));
    let final_path = dir.join(&name);
    let part = dir.join(format!("{name}.part"));
    std::fs::write(&part, &data).with_context(|| format!("falha ao gravar {}", part.display()))?;
    std::fs::rename(&part, &final_path)?;
    Ok(final_path)
}

/// Situacao da ultima atualizacao.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateStatus {
    /// Nova versao instalada.
    Applied,
    /// Backup restaurado.
    RolledBack,
}

/// Estado persistido em `state_dir/update-state.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateState {
    /// Situacao.
    pub status: UpdateStatus,
    /// Versao antes da atualizacao.
    pub previous_version: String,
    /// Versao aplicada.
    pub new_version: String,
    /// Maior versao ja aplicada (piso do anti-rollback de manifestos).
    pub highest_version: String,
    /// Binario alvo.
    pub target: PathBuf,
    /// Copia do binario anterior.
    pub backup: PathBuf,
    /// SHA-256 (hex) do binario anterior.
    pub previous_sha256: String,
    /// SHA-256 (hex) do binario novo.
    pub new_sha256: String,
    /// Horario Unix da ultima mudanca.
    pub changed_at: u64,
}

/// Le o estado, se existir.
pub fn read_state(state_dir: &Path) -> Result<Option<UpdateState>> {
    let path = state_dir.join(STATE_FILE);
    match std::fs::read_to_string(&path) {
        Ok(text) => Ok(Some(
            serde_json::from_str(&text).with_context(|| format!("{} invalido", path.display()))?,
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("falha ao ler {}", path.display())),
    }
}

fn write_state(state_dir: &Path, state: &UpdateState) -> Result<()> {
    let path = state_dir.join(STATE_FILE);
    let tmp = state_dir.join(format!("{STATE_FILE}.part"));
    std::fs::write(&tmp, serde_json::to_vec_pretty(state)?)?;
    std::fs::rename(&tmp, &path)?;
    Ok(())
}

fn semver_max<'a>(a: &'a str, b: &'a str) -> &'a str {
    let key = |v: &str| -> (u64, u64, u64) {
        let v = v.strip_prefix('v').unwrap_or(v);
        let mut it = v.split(['.', '-']);
        let mut n = || it.next().and_then(|x| x.parse().ok()).unwrap_or(0);
        (n(), n(), n())
    };
    if key(b) > key(a) { b } else { a }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn hex_sha(data: &[u8]) -> String {
    farol_core::access::hex_lower(&farol_core::ops::sha256_bytes(data))
}

/// Grava `data` em `target` trocando o arquivo de forma segura.
///
/// Windows nao deixa sobrescrever um executavel em uso, mas deixa renomea-lo:
/// o antigo vira `<alvo>.old` e o novo entra no lugar. O conteudo novo vai
/// para um temporario com `sync_all` antes de qualquer rename, e uma troca
/// interrompida (alvo ausente, `.old` presente) e desfeita na proxima chamada.
fn replace_file(target: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write;

    let dir = target.parent().unwrap_or(Path::new("."));
    let file = target
        .file_name()
        .context("alvo sem nome de arquivo")?
        .to_string_lossy()
        .into_owned();
    let tmp = dir.join(format!(".{file}.farol-new"));
    let old = dir.join(format!("{file}.old"));

    // Recupera uma troca interrompida: se o alvo desapareceu mas o antigo
    // existe, devolve o antigo antes de tentar instalar o novo.
    if !target.exists() && old.exists() {
        std::fs::rename(&old, target)
            .with_context(|| format!("falha ao restaurar {}", target.display()))?;
    }
    let _ = std::fs::remove_file(&tmp);

    {
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&tmp)
            .with_context(|| format!("falha ao gravar {}", tmp.display()))?;
        f.write_all(data)
            .with_context(|| format!("falha ao gravar {}", tmp.display()))?;
        f.sync_all()
            .with_context(|| format!("falha ao sincronizar {}", tmp.display()))?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(target)
            .map(|m| m.permissions().mode())
            .unwrap_or(0o755);
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode | 0o100))?;
        std::fs::rename(&tmp, target)?;
        // durabilidade do rename no diretorio
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = std::fs::remove_file(&old);
        if target.exists() {
            std::fs::rename(target, &old)
                .with_context(|| format!("falha ao mover {}", target.display()))?;
        }
        if let Err(err) = std::fs::rename(&tmp, target) {
            let _ = std::fs::rename(&old, target);
            return Err(err).with_context(|| format!("falha ao instalar {}", target.display()));
        }
        // em uso? fica para a proxima execucao
        let _ = std::fs::remove_file(&old);
    }
    Ok(())
}

/// Pedido de aplicacao.
#[derive(Debug, Clone)]
pub struct ApplyRequest<'a> {
    /// Manifesto assinado.
    pub manifest: &'a UpdateManifest,
    /// Pacote ja obtido (ex.: por [`stage`]).
    pub package: &'a Path,
    /// Chave publica do mantenedor.
    pub maintainer: &'a PublicKey,
    /// Versao instalada declarada pelo chamador.
    pub current_version: &'a str,
    /// Binario a substituir.
    pub target: &'a Path,
    /// Diretorio de estado e backups.
    pub state_dir: &'a Path,
    /// Argumentos do teste de saude (ex.: `["--version"]`). `None` = sem teste.
    pub health_args: Option<Vec<String>>,
    /// Tempo maximo do teste de saude.
    pub health_timeout: Duration,
}

/// Aplica a atualizacao. Em falha do teste de saude restaura o backup e
/// devolve erro.
pub fn apply(req: &ApplyRequest<'_>) -> Result<UpdateState> {
    let previous_state = read_state(req.state_dir)?;
    // anti-rollback persistente: o piso e a maior versao ja aplicada
    let floor = match &previous_state {
        Some(s) => semver_max(req.current_version, &s.highest_version).to_string(),
        None => req.current_version.to_string(),
    };
    // versao de fato instalada agora (para rotular o backup)
    let installed = match &previous_state {
        Some(s) if s.status == UpdateStatus::Applied => s.new_version.clone(),
        Some(s) => s.previous_version.clone(),
        None => req.current_version.to_string(),
    };
    let data = std::fs::read(req.package)
        .with_context(|| format!("falha ao ler pacote {}", req.package.display()))?;
    let newer =
        farol_core::ops::verify_update_package(req.manifest, &data, &floor, req.maintainer)?;
    if !newer {
        bail!("versao {} ja aplicada (piso {floor})", req.manifest.version);
    }

    let original = std::fs::read(req.target)
        .with_context(|| format!("falha ao ler alvo {}", req.target.display()))?;
    let backup_dir = req.state_dir.join("backup");
    std::fs::create_dir_all(&backup_dir)?;
    let file = req
        .target
        .file_name()
        .context("alvo sem nome")?
        .to_string_lossy()
        .into_owned();
    let backup = backup_dir.join(format!("{file}.{}.bak", sanitize_version(&installed)));
    std::fs::write(&backup, &original)?;
    if std::fs::read(&backup)? != original {
        bail!("backup corrompido em {}", backup.display());
    }

    replace_file(req.target, &data)?;
    let state = UpdateState {
        status: UpdateStatus::Applied,
        previous_version: installed,
        new_version: req.manifest.version.clone(),
        highest_version: semver_max(&floor, &req.manifest.version).to_string(),
        target: req.target.to_path_buf(),
        backup,
        previous_sha256: hex_sha(&original),
        new_sha256: hex_sha(&data),
        changed_at: now_secs(),
    };
    write_state(req.state_dir, &state)?;

    if let Some(args) = &req.health_args
        && let Err(err) = health_check(req.target, args, req.health_timeout)
    {
        let rolled = rollback(req.state_dir)
            .with_context(|| format!("teste de saude falhou ({err:#}) E a reversao falhou"))?;
        bail!(
            "teste de saude falhou ({err:#}); revertido para {}",
            rolled.previous_version
        );
    }
    Ok(state)
}

fn health_check(target: &Path, args: &[String], timeout: Duration) -> Result<()> {
    let mut child = std::process::Command::new(target)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .with_context(|| format!("nao foi possivel executar {}", target.display()))?;
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            if status.success() {
                return Ok(());
            }
            bail!("saiu com {status}");
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            bail!("sem resposta em {timeout:?}");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Restaura o backup da ultima atualizacao aplicada. Acao local explicita;
/// nao reduz o piso do anti-rollback de manifestos.
pub fn rollback(state_dir: &Path) -> Result<UpdateState> {
    let mut state = read_state(state_dir)?.context("nenhuma atualizacao registrada")?;
    if state.status != UpdateStatus::Applied {
        bail!("ultima atualizacao ja foi revertida");
    }
    let backup = std::fs::read(&state.backup)
        .with_context(|| format!("falha ao ler backup {}", state.backup.display()))?;
    if hex_sha(&backup) != state.previous_sha256 {
        bail!(
            "backup {} nao confere com o SHA-256 registrado",
            state.backup.display()
        );
    }
    replace_file(&state.target, &backup)?;
    state.status = UpdateStatus::RolledBack;
    state.changed_at = now_secs();
    write_state(state_dir, &state)?;
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use farol_core::crypto::{Identity, SignatureBytes};
    use std::io::{Read, Write};
    use std::net::TcpListener;

    fn provider() {
        rustls::crypto::ring::default_provider()
            .install_default()
            .ok();
    }

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("farol-update-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn manifest(maint: &Identity, version: &str, data: &[u8], url: String) -> UpdateManifest {
        let mut m = UpdateManifest {
            version: version.into(),
            min_version: "0.0.1".into(),
            sha256: farol_core::ops::sha256_bytes(data),
            url,
            signature: SignatureBytes::from_bytes([0u8; 64]),
        };
        farol_core::ops::sign_update_manifest(maint, &mut m);
        m
    }

    fn read_request(stream: &mut impl Read) -> String {
        let mut buf = Vec::new();
        let mut byte = [0u8; 1];
        while !buf.ends_with(b"\r\n\r\n") {
            if stream.read(&mut byte).unwrap_or(0) == 0 {
                break;
            }
            buf.push(byte[0]);
        }
        let req = String::from_utf8_lossy(&buf).into_owned();
        req.split_whitespace().nth(1).unwrap_or("/").to_string()
    }

    fn respond(stream: &mut impl Write, body: &[u8]) {
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(head.as_bytes());
        let _ = stream.write_all(body);
        let _ = stream.flush();
    }

    /// Servidor HTTP simples (uma conexao por requisicao).
    fn http_server(body: Vec<u8>) -> String {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let mut s = s;
                read_request(&mut s);
                respond(&mut s, &body);
            }
        });
        format!("http://{addr}/pacote")
    }

    struct TestPki {
        ca: CertificateDer<'static>,
        cert: CertificateDer<'static>,
        key: rustls::pki_types::PrivateKeyDer<'static>,
    }

    fn pki(san: &str) -> TestPki {
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf = rcgen::CertificateParams::new(vec![san.to_string()])
            .unwrap()
            .signed_by(&leaf_key, &ca, &ca_key)
            .unwrap();
        TestPki {
            ca: ca.der().clone(),
            cert: leaf.der().clone(),
            key: rustls::pki_types::PrivatePkcs8KeyDer::from(leaf_key.serialize_der()).into(),
        }
    }

    /// Servidor HTTPS simples com certificado emitido pela CA de teste.
    fn https_server(p: &TestPki, body: Vec<u8>) -> String {
        provider();
        let cfg = Arc::new(
            rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![p.cert.clone()], p.key.clone_key())
                .unwrap(),
        );
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let Ok(conn) = rustls::ServerConnection::new(cfg.clone()) else {
                    continue;
                };
                let mut tls = rustls::StreamOwned::new(conn, s);
                read_request(&mut tls);
                respond(&mut tls, &body);
                tls.conn.send_close_notify();
                let _ = tls.flush();
            }
        });
        format!("https://{addr}/pacote")
    }

    #[test]
    fn file_e_caminho_local_e_limite() {
        let d = tmp("file");
        let f = d.join("p.bin");
        std::fs::write(&f, b"abc").unwrap();
        let opts = FetchOptions::default();
        assert_eq!(fetch(&f.to_string_lossy(), &opts).unwrap(), b"abc");
        assert_eq!(
            fetch(&format!("file://{}", f.display()), &opts).unwrap(),
            b"abc"
        );
        let small = FetchOptions {
            max_bytes: 2,
            ..FetchOptions::default()
        };
        assert!(fetch(&f.to_string_lossy(), &small).is_err());
        assert!(fetch("ftp://x/y", &opts).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn http_exige_opt_in() {
        provider();
        let url = http_server(b"via-http".to_vec());
        let err = fetch(&url, &FetchOptions::default()).unwrap_err();
        assert!(format!("{err:#}").contains("http:// recusado"), "{err:#}");
        let opts = FetchOptions {
            allow_http: true,
            ..FetchOptions::default()
        };
        assert_eq!(fetch(&url, &opts).unwrap(), b"via-http");
    }

    #[test]
    fn https_com_ca_fixa_e_recusa_ca_errada() {
        let p = pki("127.0.0.1");
        let url = https_server(&p, b"via-https".to_vec());
        let ok = FetchOptions {
            ca_roots: vec![p.ca.clone()],
            ..FetchOptions::default()
        };
        assert_eq!(fetch(&url, &ok).unwrap(), b"via-https");
        // sem CA fixa: raizes do SO nao confiam na CA privada de teste
        assert!(fetch(&url, &FetchOptions::default()).is_err());
        // outra CA: certificado nao confiavel
        let other = pki("127.0.0.1");
        let bad = FetchOptions {
            ca_roots: vec![other.ca.clone()],
            ..FetchOptions::default()
        };
        assert!(fetch(&url, &bad).is_err());
        // limite de tamanho tambem vale para HTTPS
        let tiny = FetchOptions {
            ca_roots: vec![p.ca.clone()],
            max_bytes: 3,
            ..FetchOptions::default()
        };
        assert!(fetch(&url, &tiny).is_err());
    }

    #[test]
    fn stage_via_https_e_recusa_adulterado() {
        let maint = Identity::generate();
        let p = pki("127.0.0.1");
        let pkg = b"pacote-https-9.9.9".to_vec();
        let url = https_server(&p, pkg.clone());
        let opts = FetchOptions {
            ca_roots: vec![p.ca.clone()],
            ..FetchOptions::default()
        };
        let d = tmp("stage");
        let m = manifest(&maint, "9.9.9", &pkg, url.clone());
        let staged = stage(&m, &maint.public_key(), "0.1.0", &d, &opts).unwrap();
        assert_eq!(std::fs::read(&staged).unwrap(), pkg);

        let m_bad = manifest(&maint, "9.9.9", b"outro-conteudo", url);
        let err = stage(&m_bad, &maint.public_key(), "0.1.0", &d, &opts).unwrap_err();
        assert!(format!("{err:#}").contains("SHA-256"), "{err:#}");
        // nao mais nova
        assert!(stage(&m, &maint.public_key(), "9.9.9", &d, &opts).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn troca_interrompida_e_recuperada() {
        let d = tmp("swap");
        let target = d.join("app.bin");
        let old = d.join("app.bin.old");
        // Simula queda depois de mover o alvo para `.old` e antes de instalar.
        std::fs::write(&old, b"antigo").unwrap();
        replace_file(&target, b"novo").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"novo");
        assert!(!old.exists(), "`.old` deveria sumir apos a troca");

        // Resto de temporario de uma tentativa anterior nao atrapalha.
        std::fs::write(d.join(".app.bin.farol-new"), b"lixo").unwrap();
        replace_file(&target, b"mais novo").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"mais novo");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn apply_rollback_e_piso_persistente_sem_executar() {
        let maint = Identity::generate();
        let d = tmp("apply");
        let target = d.join("app.bin");
        std::fs::write(&target, b"versao-0.1.0").unwrap();
        let pkg = d.join("p.bin");
        std::fs::write(&pkg, b"versao-2.0.0").unwrap();
        let state_dir = d.join("state");
        let m = manifest(&maint, "2.0.0", b"versao-2.0.0", String::new());
        let pk = maint.public_key();
        let req = ApplyRequest {
            manifest: &m,
            package: &pkg,
            maintainer: &pk,
            current_version: "0.1.0",
            target: &target,
            state_dir: &state_dir,
            health_args: None,
            health_timeout: Duration::from_secs(5),
        };
        let st = apply(&req).unwrap();
        assert_eq!(st.status, UpdateStatus::Applied);
        assert_eq!(std::fs::read(&target).unwrap(), b"versao-2.0.0");
        // mesma versao de novo: recusada
        assert!(apply(&req).is_err());

        let rb = rollback(&state_dir).unwrap();
        assert_eq!(rb.status, UpdateStatus::RolledBack);
        assert_eq!(std::fs::read(&target).unwrap(), b"versao-0.1.0");
        assert!(rollback(&state_dir).is_err(), "nao reverte duas vezes");

        // piso persistente: mesmo declarando 0.1.0, 1.5.0 < 2.0.0 ja aplicado
        std::fs::write(&pkg, b"versao-1.5.0").unwrap();
        let m15 = manifest(&maint, "1.5.0", b"versao-1.5.0", String::new());
        let err = apply(&ApplyRequest {
            manifest: &m15,
            ..req.clone()
        })
        .unwrap_err();
        assert!(format!("{err:#}").contains("rollback"), "{err:#}");
        assert_eq!(std::fs::read(&target).unwrap(), b"versao-0.1.0");

        // backup adulterado impede reversao
        std::fs::write(&pkg, b"versao-3.0.0").unwrap();
        let m3 = manifest(&maint, "3.0.0", b"versao-3.0.0", String::new());
        let st3 = apply(&ApplyRequest {
            manifest: &m3,
            ..req.clone()
        })
        .unwrap();
        assert_eq!(st3.previous_version, "0.1.0", "rotulo = versao instalada");
        assert_eq!(st3.highest_version, "3.0.0");
        std::fs::write(&st3.backup, b"adulterado").unwrap();
        assert!(rollback(&state_dir).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn semver_max_compara_numericamente() {
        assert_eq!(semver_max("0.10.0", "0.9.9"), "0.10.0");
        assert_eq!(semver_max("1.0.0", "v2.0.0-rc1"), "v2.0.0-rc1");
    }
}
