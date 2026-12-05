//! Agente residente do Farol.

mod access_ctx;
mod consent;
mod identity_store;
#[cfg(target_os = "linux")]
#[allow(dead_code)]
mod linux_media;
#[allow(dead_code)]
mod media;
mod privacy;
mod share;
mod video;
#[cfg(target_os = "windows")]
#[allow(dead_code)]
mod windows_media;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::Parser;
use farol_core::framing::{LEN_PREFIX, decode_frame, encode_frame, read_len_prefix};
use farol_core::protocol::{Envelope, Message, auth_signing_payload, hello_ack_signing_payload};
use tracing_subscriber::EnvFilter;

/// Servico residente que hospeda a sessao remota no Farol.
#[derive(Debug, Parser)]
#[command(version, about = "Agente residente do Farol")]
struct Args {
    /// Diretorio de dados (identidade e configuracoes).
    #[arg(long, env = "FAROL_DATA_DIR")]
    data_dir: Option<PathBuf>,

    /// Registra este dispositivo no servidor e aguarda conexoes.
    #[arg(long)]
    register: bool,

    /// Endereco do servidor de sinalizacao.
    #[arg(long, default_value = "127.0.0.1:47800", env = "FAROL_SERVER")]
    server: SocketAddr,

    /// Modo de desenvolvimento/TOFU legado: NAO verifica o certificado TLS
    /// do QUIC (a autenticidade do servidor vem so do HelloAck assinado).
    #[arg(long)]
    insecure: bool,

    /// CA (PEM) do certificado QUIC do servidor. Sem ela (e sem
    /// `--insecure`), o certificado e validado contra as raizes do sistema.
    #[arg(long, env = "FAROL_QUIC_CA")]
    quic_ca: Option<PathBuf>,

    /// Nome (SAN DNS ou IP) esperado no certificado QUIC. Padrao: IP de `--server`.
    #[arg(long, env = "FAROL_QUIC_NAME")]
    quic_name: Option<String>,

    /// Nao participa de caminho direto P2P (so relay do servidor).
    #[arg(long)]
    no_p2p: bool,

    /// Backend de captura: auto (Windows: dxgi -> gdi -> sintetica; Linux:
    /// wlr -> x11 -> sintetica), dxgi, gdi, wlr, x11 ou sintetica.
    #[arg(long, default_value = "auto")]
    capture: farol_capture::Backend,

    /// Monitor capturado (indice).
    #[arg(long, default_value_t = 0)]
    monitor: u32,

    /// Pasta cujos arquivos o controlador pode listar e baixar (permissao
    /// `files`). Sem ela, nenhum arquivo do host e oferecido.
    #[arg(long)]
    share_dir: Option<PathBuf>,

    /// Binario OpenH264 da Cisco (cobre a licenca de patentes do H.264); sem
    /// ele usa o OpenH264 compilado do codigo-fonte.
    #[arg(long, env = "FAROL_OPENH264_LIB")]
    openh264_lib: Option<PathBuf>,

    /// Prazo da fase de sondas do hole punching (ms).
    #[arg(long, default_value_t = 2000)]
    p2p_timeout_ms: u64,

    /// Fallback WSS (`host`, `host:porta`; sem porta usa 443) quando QUIC/UDP
    /// estiver bloqueado.
    #[arg(long, env = "FAROL_WSS")]
    wss: Option<String>,

    /// CA (PEM) do certificado WSS do servidor. Com ela o TLS do WSS e
    /// verificado e `--insecure` deixa de ser necessario para o WSS.
    #[arg(long, env = "FAROL_WSS_CA")]
    wss_ca: Option<PathBuf>,

    /// Nome (SAN) esperado no certificado WSS. Padrao: host de `--wss`.
    #[arg(long)]
    wss_name: Option<String>,

    /// Usa WSS direto, sem tentar QUIC antes.
    #[arg(long)]
    force_wss: bool,

    /// Tempo maximo da tentativa QUIC direta antes do fallback (ms).
    #[arg(long, default_value_t = 3000)]
    quic_timeout_ms: u64,

    /// Arquivo JSON com avisos ja assinados pelo mantenedor (`farol-publish`).
    #[arg(long)]
    notices: Option<PathBuf>,

    /// Manifesto de atualizacao assinado (`farol-publish`): caminho, `file://`,
    /// `https://` ou `http://` (este so com `--allow-http-update`).
    #[arg(long)]
    update_manifest: Option<String>,

    /// CA (PEM) fixa para obter o manifesto por HTTPS; sem ela, raizes do SO.
    #[arg(long)]
    update_ca: Option<PathBuf>,

    /// Permite obter o manifesto por http:// (a assinatura continua obrigatoria).
    #[arg(long)]
    allow_http_update: bool,

    /// Aceita todas as ofertas de conexao (fase 1D, sem prompt).
    #[arg(long)]
    accept_all: bool,

    /// Modo simples local: registra no servidor e aceita ofertas sem prompt,
    /// com certificado auto-assinado (para primeiro uso rapido no mesmo maquina).
    /// Implica --register, --accept-all e --insecure.
    #[arg(long)]
    quickstart: bool,

    /// Usa backend headless (sem tela real) para testes/smoke.
    #[arg(long)]
    headless: bool,

    /// Programa do dialogo de aceite (`farol-gui`). Padrao: `farol-gui` ao
    /// lado deste executavel. Usado so sem `--headless`, sem `--accept-all` e
    /// sem senha de acesso nao assistido; sem dialogo, a oferta e recusada.
    #[arg(long)]
    consent_ui: Option<PathBuf>,

    /// Prazo (s) para o usuario do host aceitar; depois, recusa automatica.
    #[arg(long, default_value_t = consent::DEFAULT_TIMEOUT_SECS,
          value_parser = clap::value_parser!(u64).range(5..=consent::MAX_TIMEOUT_SECS))]
    consent_timeout_secs: u64,

    /// No modo privacidade, tenta bloquear teclado/mouse locais (Windows,
    /// `BlockInput`; exige processo elevado; Ctrl+Alt+Del sempre libera).
    #[arg(long)]
    privacy_block_input: bool,

    /// Hash PHC Argon2id da senha de acesso nao assistido (gere com
    /// `--hash-password`). Com ele, ofertas sao aceitas sem prompt, mas a
    /// sessao so libera algo apos senha (e TOTP, se configurado) no tunel E2E.
    #[arg(long, env = "FAROL_PASSWORD_HASH")]
    password_hash: Option<String>,

    /// Segredo TOTP base32 (segundo fator; gere com `--new-totp-secret`).
    #[arg(long, env = "FAROL_TOTP_SECRET", hide_env_values = true)]
    totp_secret: Option<String>,

    /// ID de dispositivo permitido (repita para varios). Sem nenhum, qualquer
    /// dispositivo pode tentar (sujeito a senha/TOTP).
    #[arg(long = "allow-device")]
    allow_device: Vec<String>,

    /// Teto de permissoes por sessao: lista de view,input,clipboard,files,chat,
    /// privacy,record,wake ou `full` (sem privacy/record/wake), `all`, `none`.
    #[arg(long, default_value = "full")]
    grant: String,

    /// Tentativas de autenticacao antes de bloquear a sessao.
    #[arg(long, default_value_t = farol_core::access::DEFAULT_MAX_AUTH_ATTEMPTS)]
    max_auth_attempts: u32,

    /// Falhas de autenticacao do mesmo dispositivo (somando sessoes e
    /// reinicios) que disparam bloqueio temporario. 0 desliga.
    #[arg(long, default_value_t = 5)]
    lockout_threshold: u32,

    /// Duracao do primeiro bloqueio (s); dobra a cada novo bloqueio.
    #[arg(long, default_value_t = 300)]
    lockout_secs: u64,

    /// Teto da duracao do bloqueio (s).
    #[arg(long, default_value_t = 3600)]
    lockout_max_secs: u64,

    /// Cofre de credenciais: auto (DPAPI no Windows, Secret Service no Linux),
    /// dpapi, secret-service ou file (sem cifra; apenas CI/headless).
    /// Sem `--password-hash`/`--totp-secret`, as credenciais vem daqui.
    #[arg(long, env = "FAROL_VAULT")]
    vault: Option<String>,

    /// Le a senha da entrada padrao, grava o hash Argon2id no cofre e sai.
    #[arg(long)]
    vault_set_password: bool,

    /// Gera segredo TOTP, grava no cofre, mostra a URI otpauth uma vez e sai.
    #[arg(long)]
    vault_new_totp: bool,

    /// Mostra quais credenciais existem no cofre (sem revelar valores) e sai.
    #[arg(long)]
    vault_status: bool,

    /// Remove as credenciais do cofre e sai.
    #[arg(long)]
    vault_clear: bool,

    /// Arquivo da trilha de auditoria (JSON Lines encadeado por SHA-256).
    /// Padrao: `<data-dir>/audit.jsonl`.
    #[arg(long)]
    audit_log: Option<PathBuf>,

    /// Le a senha da entrada padrao, imprime o hash Argon2id e sai.
    #[arg(long)]
    hash_password: bool,

    /// Gera um segredo TOTP novo, imprime a URI otpauth e sai.
    #[arg(long)]
    new_totp_secret: bool,

    /// Nivel de log (error, warn, info, debug, trace).
    #[arg(long, default_value = "info", env = "FAROL_LOG")]
    log: String,
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut args = Args::parse();
    init_tracing(&args.log)?;
    rustls::crypto::ring::default_provider()
        .install_default()
        .ok();

    if args.quickstart {
        // Modo simples local: registra no servidor e aceita ofertas sem prompt
        // (para primeiro uso rapido no mesmo maquina). Implica --register,
        // --accept-all e --insecure (certificado auto-assinado local).
        args.register = true;
        args.accept_all = true;
        args.insecure = true;
    }

    if args.hash_password {
        let mut line = String::new();
        std::io::stdin()
            .read_line(&mut line)
            .context("falha ao ler senha da entrada padrao")?;
        let password = line.trim_end_matches(['\r', '\n']);
        println!("{}", farol_core::access::hash_password(password)?);
        return Ok(());
    }
    if args.new_totp_secret {
        let secret = farol_core::access::new_totp_secret()?;
        println!("segredo: {secret}");
        println!(
            "uri    : {}",
            farol_core::access::totp_uri(&secret, "agente")
        );
        return Ok(());
    }

    let data_dir = args
        .data_dir
        .clone()
        .unwrap_or_else(identity_store::default_data_dir);
    if args.vault_set_password || args.vault_new_totp || args.vault_status || args.vault_clear {
        return vault_command(&args, &data_dir);
    }
    let (identity, created) = identity_store::load_or_create(&data_dir)?;
    let identity = std::sync::Arc::new(identity);
    // Chave dedicada para quadro de avisos + update; separada da identidade do dispositivo.
    let notice_identity = std::sync::Arc::new(farol_core::crypto::Identity::generate());
    let public_key = identity.public_key();
    let device = public_key.device_id();

    tracing::info!(
        version = farol_core::VERSION,
        created,
        data_dir = %data_dir.display(),
        "identidade carregada"
    );

    println!("Dispositivo : {device}");
    println!("Impressao   : {}", public_key.fingerprint());
    println!("Dados       : {}", data_dir.display());
    println!("NoticeKey   : {}", notice_identity.public_key());

    if created {
        println!();
        println!("Identidade nova criada. Guarde a impressao digital: ela e o que");
        println!("o outro lado deve conferir antes de confiar neste dispositivo.");
    }

    if args.register {
        privacy::configure(args.privacy_block_input);
        share::configure(args.share_dir.clone());
        let _ = CONSENT.set(consent::ConsentSettings {
            program: args.consent_ui.clone().or_else(consent::default_program),
            timeout: std::time::Duration::from_secs(args.consent_timeout_secs),
        });
        video::configure(video::MediaSettings {
            capture: args.capture,
            monitor: args.monitor,
            openh264_library: args.openh264_lib.clone(),
        });
        if !args.no_p2p {
            let _ = P2P_SETTINGS.set(P2pSettings {
                server: args.server,
                timeout: std::time::Duration::from_millis(args.p2p_timeout_ms),
            });
        }
        let ctx = std::sync::Arc::new(build_access_ctx(&args, &data_dir)?);
        load_publications(&args)?;
        let connection = do_register(&args, &data_dir, &identity).await?;
        println!("aguardando ofertas de conexao (Ctrl+C para sair)");
        listen_loop(
            connection,
            identity,
            notice_identity,
            ctx,
            args.accept_all,
            args.headless,
        )
        .await?;
        return Ok(());
    }

    tracing::info!("aguardando encerramento (Ctrl+C); captura de tela chega na fase 2");
    tokio::signal::ctrl_c()
        .await
        .context("falha ao aguardar sinal de encerramento")?;
    Ok(())
}

/// Avisos e manifesto pre-assinados pelo mantenedor (Fase 5).
struct Publications {
    notices: Option<Vec<farol_core::session_proto::SignedNotice>>,
    manifest: Option<farol_core::session_proto::UpdateManifest>,
}

static PUBLICATIONS: std::sync::OnceLock<Publications> = std::sync::OnceLock::new();

fn load_publications(args: &Args) -> Result<()> {
    let notices = match &args.notices {
        Some(path) => {
            let text = std::fs::read_to_string(path)
                .with_context(|| format!("falha ao ler {}", path.display()))?;
            let list: Vec<farol_core::session_proto::SignedNotice> =
                serde_json::from_str(&text).context("--notices: JSON invalido")?;
            println!(
                "Avisos      : {} publicado(s) de {}",
                list.len(),
                path.display()
            );
            Some(list)
        }
        None => None,
    };
    let manifest = match &args.update_manifest {
        Some(source) => {
            let opts = farol_update::FetchOptions {
                allow_http: args.allow_http_update,
                ca_roots: match &args.update_ca {
                    Some(p) => farol_update::load_ca_pem(p)?,
                    None => Vec::new(),
                },
                ..farol_update::FetchOptions::default()
            };
            // obtencao bloqueante (https/file), feita uma vez na partida
            let m = tokio::task::block_in_place(|| farol_update::fetch_manifest(source, &opts))
                .context("--update-manifest")?;
            println!("Atualizacao : manifesto {} de {source}", m.version);
            Some(m)
        }
        None => None,
    };
    let _ = PUBLICATIONS.set(Publications { notices, manifest });
    Ok(())
}

/// QUIC direto; se UDP estiver bloqueado, o mesmo QUIC via WSS (Fase 5).
/// Verdadeiro quando a sinalizacao caiu para o WSS (UDP bloqueado).
static VIA_WSS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Configuracao do caminho direto (ausente com `--no-p2p`).
struct P2pSettings {
    server: SocketAddr,
    timeout: std::time::Duration,
}

static P2P_SETTINGS: std::sync::OnceLock<P2pSettings> = std::sync::OnceLock::new();
static CONSENT: std::sync::OnceLock<consent::ConsentSettings> = std::sync::OnceLock::new();

/// Caminhos diretos ativos por sessao (o envio prefere o direto).
static P2P_LINKS: std::sync::LazyLock<
    std::sync::RwLock<
        std::collections::HashMap<farol_core::ids::SessionId, farol_net::p2p::Direct>,
    >,
> = std::sync::LazyLock::new(Default::default);

/// Avisa o `listen_loop` de um caminho direto novo (para atender seus streams).
static P2P_EVENTS: std::sync::OnceLock<
    tokio::sync::mpsc::UnboundedSender<(farol_core::ids::SessionId, quinn::Connection)>,
> = std::sync::OnceLock::new();

fn p2p_settings() -> Option<&'static P2pSettings> {
    if VIA_WSS.load(std::sync::atomic::Ordering::Relaxed) {
        None
    } else {
        P2P_SETTINGS.get()
    }
}

/// Conexao para enviar mensagens da sessao: QUIC direto se ativo, senao relay.
fn session_conn(
    fallback: &quinn::Connection,
    session: farol_core::ids::SessionId,
) -> quinn::Connection {
    P2P_LINKS
        .read()
        .ok()
        .and_then(|m| {
            m.get(&session)
                .filter(|d| d.connection.close_reason().is_none())
                .map(|d| d.connection.clone())
        })
        .unwrap_or_else(|| fallback.clone())
}

fn register_p2p(session: farol_core::ids::SessionId, direct: farol_net::p2p::Direct) {
    let conn = direct.connection.clone();
    if let Ok(mut m) = P2P_LINKS.write() {
        m.insert(session, direct);
    }
    if let Some(tx) = P2P_EVENTS.get() {
        let _ = tx.send((session, conn));
    }
}

fn unregister_p2p(session: farol_core::ids::SessionId, stable_id: usize) {
    if let Ok(mut m) = P2P_LINKS.write()
        && m.get(&session)
            .is_some_and(|d| d.connection.stable_id() == stable_id)
    {
        m.remove(&session);
    }
}

/// Encerra o caminho direto de uma sessao descartada.
fn drop_p2p(session: farol_core::ids::SessionId) {
    if let Ok(mut m) = P2P_LINKS.write()
        && let Some(d) = m.remove(&session)
    {
        d.connection.close(0u32.into(), b"sessao encerrada");
    }
}

/// Verificacao TLS do QUIC a partir das opcoes.
fn quic_tls(args: &Args) -> Result<farol_net::tls::QuicTls> {
    farol_net::tls::QuicTls::from_options(
        args.quic_ca.as_deref(),
        args.quic_name.as_deref(),
        args.server,
        args.insecure,
    )
}

async fn connect_server(args: &Args, endpoint: &quinn::Endpoint) -> Result<quinn::Connection> {
    let tls = quic_tls(args)?;
    println!("QUIC TLS: {}", tls.describe());
    let wss = match args.wss.as_deref() {
        Some(text) => Some((
            farol_wss::parse_wss_target(text)?,
            farol_wss::ClientTls::from_options(
                args.wss_ca.as_deref(),
                args.wss_name.as_deref(),
                text,
                args.insecure,
            )?,
        )),
        None => None,
    };
    let (connection, transport) = farol_wss::connect_with_fallback(
        endpoint,
        args.server,
        tls.server_name(),
        wss,
        args.force_wss,
        std::time::Duration::from_millis(args.quic_timeout_ms),
    )
    .await?;
    println!("transporte: {transport}");
    VIA_WSS.store(
        matches!(transport, farol_wss::Transport::Wss(_)),
        std::sync::atomic::Ordering::Relaxed,
    );
    Ok(connection)
}

fn build_access_ctx(args: &Args, data_dir: &Path) -> Result<access_ctx::AccessCtx> {
    let mut allowed_devices = Vec::new();
    for raw in &args.allow_device {
        allowed_devices.push(
            raw.parse::<farol_core::ids::DeviceId>()
                .with_context(|| format!("--allow-device invalido: {raw}"))?,
        );
    }
    let (password_hash, totp_secret) = resolve_credentials(args, data_dir)?;
    if let Some(phc) = &password_hash
        && !phc.starts_with("$argon2id$")
    {
        bail!("hash de senha precisa ser PHC argon2id");
    }
    if let Some(secret) = &totp_secret {
        // valida formato cedo (erro claro na partida, nao na primeira sessao)
        farol_core::access::totp_code(secret, 0).context("segredo TOTP invalido")?;
    }
    let policy = farol_core::access::AccessPolicy {
        password_hash,
        totp_secret,
        allowed_devices,
        max_permissions: farol_core::protocol::Permissions::parse_list(&args.grant)
            .context("--grant invalido")?,
        max_auth_attempts: args.max_auth_attempts.max(1),
    };
    let audit_path = args
        .audit_log
        .clone()
        .unwrap_or_else(|| data_dir.join("audit.jsonl"));
    println!(
        "Acesso      : auth={} totp={} allowlist={} teto={:?}",
        policy.password_hash.is_some(),
        policy.totp_secret.is_some(),
        policy.allowed_devices.len(),
        policy.max_permissions
    );
    println!("Auditoria   : {}", audit_path.display());
    let lockout = farol_core::access::LockoutPolicy {
        threshold: args.lockout_threshold,
        base_secs: args.lockout_secs.max(1),
        max_secs: args.lockout_max_secs.max(args.lockout_secs.max(1)),
        ..farol_core::access::LockoutPolicy::default()
    };
    println!(
        "Bloqueio    : {} falhas -> {}s (ate {}s)",
        lockout.threshold, lockout.base_secs, lockout.max_secs
    );
    access_ctx::AccessCtx::new(policy, &audit_path)?
        .with_lockouts(lockout, &data_dir.join("lockouts.json"))
}

fn vault_backend(args: &Args) -> Result<farol_vault::Backend> {
    args.vault.as_deref().unwrap_or("auto").parse()
}

/// Credenciais de acesso: argumento/ambiente (dev, compativel) ou cofre do SO.
fn resolve_credentials(args: &Args, data_dir: &Path) -> Result<(Option<String>, Option<String>)> {
    if args.password_hash.is_some() || args.totp_secret.is_some() {
        println!(
            "Credenciais : argumento/ambiente (em producao use o cofre: --vault-set-password)"
        );
        return Ok((args.password_hash.clone(), args.totp_secret.clone()));
    }
    let store = match farol_vault::open(vault_backend(args)?, data_dir) {
        Ok(store) => store,
        // cofre pedido explicitamente: falha fechada
        Err(err) if args.vault.is_some() => return Err(err.context("cofre de credenciais")),
        Err(err) => {
            println!("Credenciais : cofre nativo indisponivel ({err:#}); sem senha/TOTP");
            return Ok((None, None));
        }
    };
    let hash = farol_vault::get_text(store.as_ref(), farol_vault::PASSWORD_HASH)?;
    let totp = farol_vault::get_text(store.as_ref(), farol_vault::TOTP_SECRET)?;
    println!(
        "Credenciais : cofre {} (senha={} totp={})",
        store.backend(),
        hash.is_some(),
        totp.is_some()
    );
    Ok((
        hash.map(|h| h.as_str().to_string()),
        totp.map(|t| t.as_str().to_string()),
    ))
}

/// `--vault-*`: administra o cofre e sai.
fn vault_command(args: &Args, data_dir: &Path) -> Result<()> {
    let store =
        farol_vault::open(vault_backend(args)?, data_dir).context("cofre de credenciais")?;
    if args.vault_clear {
        let p = store.delete(farol_vault::PASSWORD_HASH)?;
        let t = store.delete(farol_vault::TOTP_SECRET)?;
        println!("cofre {}: removidos senha={p} totp={t}", store.backend());
    }
    if args.vault_set_password {
        let mut line = zeroize::Zeroizing::new(String::new());
        std::io::stdin()
            .read_line(&mut line)
            .context("falha ao ler senha da entrada padrao")?;
        let password = line.trim_end_matches(['\r', '\n']);
        if password.chars().count() < 8 {
            bail!("senha muito curta (minimo 8 caracteres)");
        }
        let phc = farol_core::access::hash_password(password)?;
        store.put(farol_vault::PASSWORD_HASH, phc.as_bytes())?;
        println!("cofre {}: hash Argon2id da senha gravado", store.backend());
    }
    if args.vault_new_totp {
        let secret = zeroize::Zeroizing::new(farol_core::access::new_totp_secret()?);
        store.put(farol_vault::TOTP_SECRET, secret.as_bytes())?;
        println!("cofre {}: segredo TOTP gravado", store.backend());
        println!("cadastre AGORA no app autenticador (exibido uma unica vez):");
        println!("segredo: {}", secret.as_str());
        println!(
            "uri    : {}",
            farol_core::access::totp_uri(&secret, "agente")
        );
    }
    if args.vault_status {
        let p = store.get(farol_vault::PASSWORD_HASH)?.is_some();
        let t = store.get(farol_vault::TOTP_SECRET)?.is_some();
        println!("cofre {}: senha={p} totp={t}", store.backend());
    }
    Ok(())
}

fn init_tracing(level: &str) -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .or_else(|_| EnvFilter::try_new(level))
                .context("nivel de log invalido")?,
        )
        .init();
    Ok(())
}

async fn do_register(
    args: &Args,
    data_dir: &Path,
    identity: &farol_core::crypto::Identity,
) -> Result<quinn::Connection> {
    let device = identity.public_key().device_id();
    let endpoint = farol_net::tls::client_endpoint(&quic_tls(args)?)?;
    let connection = connect_server(args, &endpoint).await?;
    let (mut send, mut recv) = connection.open_bi().await?;

    let mut client_nonce = [0u8; 32];
    getrandom::fill(&mut client_nonce).context("falha ao gerar nonce")?;

    let hello = Envelope::new(Message::Hello {
        device,
        public_key: identity.public_key(),
        nonce: client_nonce,
    });
    write_envelope(&mut send, &hello).await?;

    let ack = read_envelope(&mut recv).await?;
    ack.validate()?;
    let Message::HelloAck {
        server_key,
        nonce: server_nonce,
        echo,
        signature,
    } = ack.message
    else {
        bail!("resposta inesperada ao hello: {:?}", ack.message);
    };
    if echo != client_nonce {
        bail!("servidor ecoou nonce errado");
    }
    let hello_payload = hello_ack_signing_payload(
        farol_core::PROTOCOL_VERSION,
        &client_nonce,
        &server_nonce,
        device,
        &identity.public_key(),
    );
    server_key
        .verify(&hello_payload, &signature.to_signature())
        .context("assinatura do servidor invalida")?;

    tofu_check(data_dir, &args.server, &server_key)?;

    let auth_payload = auth_signing_payload(
        farol_core::PROTOCOL_VERSION,
        &server_nonce,
        &client_nonce,
        device,
        &server_key,
    );
    let auth = Envelope::new(Message::Authenticate {
        device,
        signature: identity.sign_bytes(&auth_payload),
    });
    write_envelope(&mut send, &auth).await?;
    send.finish()?;

    let response = read_envelope(&mut recv).await?;
    response.validate()?;
    match response.message {
        Message::AuthOk { expires_in_secs } => {
            println!("registrado: {device}");
            println!("servidor: {}", server_key.fingerprint());
            println!("expira_em_s: {expires_in_secs}");
            Ok(connection)
        }
        Message::Error { code, message } => {
            bail!("servidor recusou ({:?}): {message}", code);
        }
        other => bail!("resposta inesperada: {other:?}"),
    }
}

async fn send_session_message(
    conn: &quinn::Connection,
    device: farol_core::ids::DeviceId,
    session: farol_core::ids::SessionId,
    cipher: &farol_core::crypto::session::SessionCipher,
    seq: u64,
    msg: &farol_core::session_proto::SessionMessage,
) -> Result<()> {
    let _ = seq;
    let encoded = msg.encode()?;
    let (relay_seq, payload) = cipher.encrypt_next(&encoded)?;
    let resp = Envelope::new(Message::Relay {
        session,
        from: device,
        seq: relay_seq,
        payload,
    });
    resp.encode()?; // garante `Envelope::encode(...).len() < MAX_CONTROL_FRAME`
    if let Ok((mut s, mut r)) = session_conn(conn, session).open_bi().await {
        let _ = write_envelope(&mut s, &resp).await;
        let _ = s.finish();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), r.read_to_end(256)).await;
    }
    Ok(())
}

/// Captura, codifica, fragmenta, cifra (E2E) e envia quadros de video.
///
/// Os fragmentos de um quadro seguem em paralelo (um stream por fragmento,
/// como as demais mensagens de sessao); o quadro seguinte so sai depois que o
/// anterior foi entregue ou expirou (2 s), o que mantem a ordem para o decoder.
async fn stream_video(
    conn: &quinn::Connection,
    device: farol_core::ids::DeviceId,
    session: farol_core::ids::SessionId,
    sessions: &Ciphers,
    headless: bool,
    req: video::VideoRequest,
) -> Result<()> {
    let generation = video::begin(session);
    let mut rx = video::start(req, headless, generation.clone());
    let mut frame_id = 0u64;
    let mut bytes = 0usize;
    let mut audio_sent = false;
    let mut monitor_id = 0u32;
    while let Some(event) = rx.recv().await {
        if !generation.current() {
            break;
        }
        match event {
            video::MediaEvent::Monitors { list, active, desc } => {
                monitor_id = active;
                video::note_monitor(session, desc);
                println!(
                    "midia: sessao={session} monitor {active} de {} disponivel(is)",
                    list.len()
                );
                send_to_session(
                    conn,
                    device,
                    session,
                    sessions,
                    &farol_core::session_proto::SessionMessage::MonitorList { monitors: list },
                )
                .await?;
            }
            video::MediaEvent::Info(info) => {
                if let farol_core::session_proto::SessionMessage::MediaInfo {
                    capture,
                    capture_notes,
                    encoder,
                    fallback,
                    ..
                } = &info
                {
                    println!("midia: sessao={session} captura: {capture}");
                    for note in capture_notes {
                        println!("midia: backend indisponivel: {note}");
                    }
                    println!("midia: sessao={session} codec: {encoder}");
                    if let Some(f) = fallback {
                        println!("midia: fallback: {f}");
                    }
                }
                send_to_session(conn, device, session, sessions, &info).await?;
                if !audio_sent {
                    // Fase 3: bloco de audio de teste (captura de audio real pendente).
                    audio_sent = true;
                    send_to_session(
                        conn,
                        device,
                        session,
                        sessions,
                        &farol_core::session_proto::SessionMessage::AudioChunk {
                            stream_id: 0,
                            offset: 0,
                            data: vec![0u8; 1024],
                        },
                    )
                    .await?;
                }
            }
            video::MediaEvent::Error(err) => {
                println!("midia: sessao={session} erro: {err}");
                break;
            }
            video::MediaEvent::Frame(f) => {
                video::note_frame_size(session, f.width, f.height);
                let chunks = farol_core::session_proto::fragment_video_frame(
                    frame_id, monitor_id, f.width, f.height, f.codec, f.keyframe, &f.data,
                );
                frame_id += 1;
                bytes += f.data.len();
                let mut pending = tokio::task::JoinSet::new();
                for chunk in chunks {
                    let encoded = chunk.encode()?;
                    let (relay_seq, payload) = {
                        let guard = sessions.read().await;
                        let Some(cipher) = guard.get(&session) else {
                            println!("midia: sessao={session} encerrada; video parado");
                            return Ok(());
                        };
                        cipher.encrypt_next(&encoded)?
                    };
                    let env = Envelope::new(Message::Relay {
                        session,
                        from: device,
                        seq: relay_seq,
                        payload,
                    });
                    if env.encode().is_err() {
                        tracing::warn!("fragmento de video excede MAX_CONTROL_FRAME; descartado");
                        continue;
                    }
                    let Ok((mut s, mut r)) = session_conn(conn, session).open_bi().await else {
                        println!("midia: sessao={session} conexao perdida; video parado");
                        return Ok(());
                    };
                    let _ = write_envelope(&mut s, &env).await;
                    let _ = s.finish();
                    pending.spawn(async move {
                        let _ = tokio::time::timeout(
                            std::time::Duration::from_secs(2),
                            r.read_to_end(256),
                        )
                        .await;
                    });
                }
                while pending.join_next().await.is_some() {}
            }
        }
    }
    println!("midia: sessao={session} quadros enviados={frame_id} bytes={bytes}");
    Ok(())
}

type Ciphers = tokio::sync::RwLock<
    std::collections::HashMap<
        farol_core::ids::SessionId,
        farol_core::crypto::session::SessionCipher,
    >,
>;

/// Envia uma mensagem de sessao se a cifra ainda existir.
async fn send_to_session(
    conn: &quinn::Connection,
    device: farol_core::ids::DeviceId,
    session: farol_core::ids::SessionId,
    sessions: &Ciphers,
    msg: &farol_core::session_proto::SessionMessage,
) -> Result<()> {
    if let Some(cipher) = sessions.read().await.get(&session) {
        send_session_message(conn, device, session, cipher, 1, msg).await?;
    }
    Ok(())
}

/// Envia um arquivo da pasta compartilhada: `FileOffer` e depois os blocos,
/// com ate `FILE_WINDOW` streams em voo (o controlador remonta por offset e
/// confere o SHA-256 no fim).
async fn send_shared_file(
    conn: &quinn::Connection,
    device: farol_core::ids::DeviceId,
    session: farol_core::ids::SessionId,
    sessions: &Ciphers,
    transfer_id: u64,
    name: &str,
    data: &[u8],
) -> Result<()> {
    use farol_core::session_proto::{CHUNK_DATA_MAX, SessionMessage};
    const FILE_WINDOW: usize = 32;
    let offer = SessionMessage::FileOffer {
        transfer_id,
        name: name.to_string(),
        size: data.len() as u64,
        sha256: farol_core::ops::sha256_bytes(data),
    };
    send_to_session(conn, device, session, sessions, &offer).await?;
    let mut pending = tokio::task::JoinSet::new();
    for (i, part) in data.chunks(CHUNK_DATA_MAX).enumerate() {
        let msg = SessionMessage::FileChunk {
            transfer_id,
            offset: (i * CHUNK_DATA_MAX) as u64,
            data: part.to_vec(),
        };
        let encoded = msg.encode()?;
        let (relay_seq, payload) = {
            let guard = sessions.read().await;
            let Some(cipher) = guard.get(&session) else {
                return Ok(());
            };
            cipher.encrypt_next(&encoded)?
        };
        let env = Envelope::new(Message::Relay {
            session,
            from: device,
            seq: relay_seq,
            payload,
        });
        let (mut s, mut r) = session_conn(conn, session)
            .open_bi()
            .await
            .context("conexao perdida durante o envio do arquivo")?;
        write_envelope(&mut s, &env).await?;
        let _ = s.finish();
        pending.spawn(async move {
            let _ =
                tokio::time::timeout(std::time::Duration::from_secs(5), r.read_to_end(256)).await;
        });
        while pending.len() >= FILE_WINDOW {
            pending.join_next().await;
        }
    }
    while pending.join_next().await.is_some() {}
    Ok(())
}

/// Fase 3/5: quadro de avisos assinado + manifesto de atualizacao anti-rollback.
/// So e enviado a sessoes ja autenticadas.
async fn send_notice_and_update(
    conn: &quinn::Connection,
    device: farol_core::ids::DeviceId,
    session: farol_core::ids::SessionId,
    sessions: &Ciphers,
    notice_identity: &farol_core::crypto::Identity,
) -> Result<()> {
    let published = PUBLICATIONS.get();
    // Fase 5: avisos e manifesto vem pre-assinados pelo mantenedor (`farol-publish`).
    // Sem eles, o agente publica um aviso/manifesto proprio com chave dedicada efemera.
    let notices = match published.and_then(|p| p.notices.clone()) {
        Some(n) => n,
        None => {
            let mut notice = farol_core::session_proto::SignedNotice {
                id: format!("session-{session}"),
                title: "Farol".into(),
                body: "Sessao pronta; protocolo hibrido X25519 + ML-KEM-768".into(),
                published_at: access_ctx::now_secs(),
                signature: farol_core::crypto::SignatureBytes::from_bytes([0u8; 64]),
            };
            farol_core::ops::sign_notice(notice_identity, &mut notice);
            vec![notice]
        }
    };
    let manifest = match published.and_then(|p| p.manifest.clone()) {
        Some(m) => m,
        None => {
            let version = env!("CARGO_PKG_VERSION");
            let mut manifest = farol_core::session_proto::UpdateManifest {
                version: version.into(),
                min_version: version.into(),
                sha256: farol_core::ops::sha256_bytes(b""),
                url: String::new(),
                signature: farol_core::crypto::SignatureBytes::from_bytes([0u8; 64]),
            };
            farol_core::ops::sign_update_manifest(notice_identity, &mut manifest);
            manifest
        }
    };
    send_to_session(
        conn,
        device,
        session,
        sessions,
        &farol_core::session_proto::SessionMessage::NoticeBoard { notices },
    )
    .await?;
    send_to_session(
        conn,
        device,
        session,
        sessions,
        &farol_core::session_proto::SessionMessage::UpdateAvailable { manifest },
    )
    .await
}

/// Fase 4: confere senha/TOTP recebidos no tunel E2E, audita e responde.
#[allow(clippy::too_many_arguments)]
async fn handle_access_auth(
    conn: &quinn::Connection,
    device: farol_core::ids::DeviceId,
    session: farol_core::ids::SessionId,
    sessions: &Ciphers,
    ctx: &access_ctx::AccessCtx,
    notice_identity: &farol_core::crypto::Identity,
    password: Option<&str>,
    totp: Option<&str>,
) -> Result<()> {
    use farol_core::access::{AuditEvent, AuthOutcome};
    use farol_core::session_proto::SessionMessage;
    let now = access_ctx::now_secs();
    let Some(peer_dev) = ctx.sessions.read().await.get(&session).map(|a| a.peer) else {
        tracing::warn!(%session, "AccessAuth para sessao desconhecida");
        return Ok(());
    };
    let peer = peer_dev.to_string();

    // Bloqueio por dispositivo (persistente): vale antes de conferir senha/TOTP,
    // inclusive para sessoes abertas antes do bloqueio.
    if let Some(until) = ctx.device_locked(&peer_dev) {
        return end_locked_session(
            conn,
            device,
            session,
            sessions,
            ctx,
            peer,
            format!("dispositivo bloqueado temporariamente ate {until} (unix)"),
        )
        .await;
    }

    let (outcome, permissions) = {
        let mut guard = ctx.sessions.write().await;
        let Some(access) = guard.get_mut(&session) else {
            return Ok(());
        };
        let outcome = access.authenticate(&ctx.policy, password, totp, now);
        (outcome, access.permissions)
    };
    match outcome {
        AuthOutcome::Granted => {
            ctx.record_auth_success(&peer_dev);
            println!("acesso concedido: sessao={session} permissoes={permissions:?}");
            ctx.audit(AuditEvent::AuthSucceeded {
                session: session.to_string(),
                peer,
            });
            send_to_session(
                conn,
                device,
                session,
                sessions,
                &SessionMessage::AccessResult {
                    granted: true,
                    permissions,
                    reason: String::new(),
                },
            )
            .await?;
            send_notice_and_update(conn, device, session, sessions, notice_identity).await
        }
        AuthOutcome::Denied { reason, remaining } => {
            if let Some(until) = ctx.record_auth_failure(&peer_dev) {
                println!("dispositivo bloqueado: {peer} ate {until}");
                return end_locked_session(
                    conn,
                    device,
                    session,
                    sessions,
                    ctx,
                    peer,
                    format!("{reason}; dispositivo bloqueado temporariamente ate {until} (unix)"),
                )
                .await;
            }
            println!("autenticacao recusada: sessao={session} ({reason}); restam {remaining}");
            ctx.audit(AuditEvent::AuthFailed {
                session: session.to_string(),
                peer,
                reason: reason.clone(),
                locked_out: false,
            });
            send_to_session(
                conn,
                device,
                session,
                sessions,
                &SessionMessage::AccessResult {
                    granted: false,
                    permissions: farol_core::protocol::Permissions::NONE,
                    reason: format!("{reason}; tentativas restantes: {remaining}"),
                },
            )
            .await
        }
        AuthOutcome::LockedOut => {
            let reason = match ctx.record_auth_failure(&peer_dev) {
                Some(until) => {
                    println!("dispositivo bloqueado: {peer} ate {until}");
                    format!(
                        "tentativas esgotadas; sessao encerrada; dispositivo bloqueado temporariamente ate {until} (unix)"
                    )
                }
                None => "tentativas esgotadas; sessao encerrada".to_string(),
            };
            println!("autenticacao bloqueada: sessao={session} (tentativas esgotadas)");
            end_locked_session(conn, device, session, sessions, ctx, peer, reason).await
        }
    }
}

/// Recusa a autenticacao, audita e descarta a sessao (cifra e estado).
async fn end_locked_session(
    conn: &quinn::Connection,
    device: farol_core::ids::DeviceId,
    session: farol_core::ids::SessionId,
    sessions: &Ciphers,
    ctx: &access_ctx::AccessCtx,
    peer: String,
    reason: String,
) -> Result<()> {
    ctx.audit(farol_core::access::AuditEvent::AuthFailed {
        session: session.to_string(),
        peer,
        reason: reason.clone(),
        locked_out: true,
    });
    send_to_session(
        conn,
        device,
        session,
        sessions,
        &farol_core::session_proto::SessionMessage::AccessResult {
            granted: false,
            permissions: farol_core::protocol::Permissions::NONE,
            reason,
        },
    )
    .await?;
    sessions.write().await.remove(&session);
    ctx.sessions.write().await.remove(&session);
    drop_p2p(session);
    video::stop(session);
    if crate::privacy::disable(session).is_some() {
        ctx.audit(farol_core::access::AuditEvent::PrivacyChanged {
            session: session.to_string(),
            peer: "-".into(),
            enabled: false,
            screen_hidden: false,
            input_blocked: false,
            detail: "sessao encerrada".into(),
        });
    }
    Ok(())
}

/// Controlador da sessao (para auditoria).
async fn session_peer(ctx: &access_ctx::AccessCtx, session: farol_core::ids::SessionId) -> String {
    ctx.sessions
        .read()
        .await
        .get(&session)
        .map(|a| a.peer.to_string())
        .unwrap_or_default()
}

/// Wake-on-LAN pedido por uma sessao: so destinos de rede local.
/// Devolve (enviado, destino, detalhe).
fn wake_on_lan(mac: &str, target: Option<&str>) -> (bool, String, String) {
    let target_addr = match target {
        Some(t) => match farol_core::wol::parse_target(t) {
            Ok(a) => a,
            Err(e) => return (false, t.to_string(), e.to_string()),
        },
        None => farol_core::wol::DEFAULT_TARGET,
    };
    let target_s = target_addr.to_string();
    let mac = match mac.parse::<farol_core::wol::MacAddr>() {
        Ok(m) => m,
        Err(e) => return (false, target_s, e.to_string()),
    };
    if let Err(e) = farol_core::wol::host_may_send_to(target_addr) {
        return (
            false,
            target_s,
            format!("recusado pela politica do host: {e}"),
        );
    }
    match farol_net::wol::send(mac, target_addr) {
        Ok(n) => (true, target_s, format!("magic packet de {n} bytes enviado")),
        Err(e) => (false, target_s, format!("falha no envio: {e:#}")),
    }
}

/// Encerra o modo privacidade vencido e avisa a sessao.
fn spawn_privacy_expiry(
    conn: quinn::Connection,
    device: farol_core::ids::DeviceId,
    sessions: std::sync::Arc<Ciphers>,
    ctx: std::sync::Arc<access_ctx::AccessCtx>,
) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
        loop {
            tick.tick().await;
            let Some(session) = crate::privacy::expire_now() else {
                continue;
            };
            println!("privacidade: sessao={session} prazo vencido, tela local liberada");
            ctx.audit(farol_core::access::AuditEvent::PrivacyChanged {
                session: session.to_string(),
                peer: session_peer(&ctx, session).await,
                enabled: false,
                screen_hidden: false,
                input_blocked: false,
                detail: "prazo vencido".into(),
            });
            let _ = send_to_session(
                &conn,
                device,
                session,
                &sessions,
                &farol_core::session_proto::SessionMessage::PrivacyStatus {
                    enabled: false,
                    screen_hidden: false,
                    input_blocked: false,
                    expires_in_secs: 0,
                    detail: "prazo vencido".into(),
                },
            )
            .await;
        }
    });
}

/// Fase 4: so deixa passar mensagens de sessoes autenticadas e com permissao.
async fn access_gate(
    conn: &quinn::Connection,
    device: farol_core::ids::DeviceId,
    session: farol_core::ids::SessionId,
    sessions: &Ciphers,
    ctx: &access_ctx::AccessCtx,
    action: Option<farol_core::access::Action>,
) -> Result<bool> {
    let (allowed, authenticated, peer) = {
        let guard = ctx.sessions.read().await;
        match guard.get(&session) {
            Some(a) => (
                match action {
                    Some(act) => a.permits(act),
                    None => a.authenticated,
                },
                a.authenticated,
                a.peer.to_string(),
            ),
            None => (false, false, "desconhecido".into()),
        }
    };
    if allowed {
        return Ok(true);
    }
    let label = match (action, authenticated) {
        (Some(act), true) => format!("{act:?}").to_lowercase(),
        (Some(act), false) => format!("{act:?} (nao autenticado)").to_lowercase(),
        (None, _) => "mensagem (nao autenticado)".into(),
    };
    println!("permissao negada: sessao={session} acao={label}");
    ctx.audit(farol_core::access::AuditEvent::PermissionDenied {
        session: session.to_string(),
        peer,
        action: label,
    });
    if let Some(action) = action {
        send_to_session(
            conn,
            device,
            session,
            sessions,
            &farol_core::session_proto::SessionMessage::PermissionDenied { action },
        )
        .await?;
    }
    Ok(false)
}

async fn listen_loop(
    connection: quinn::Connection,
    identity: std::sync::Arc<farol_core::crypto::Identity>,
    notice_identity: std::sync::Arc<farol_core::crypto::Identity>,
    ctx: std::sync::Arc<access_ctx::AccessCtx>,
    accept_all: bool,
    headless: bool,
) -> Result<()> {
    let sessions: std::sync::Arc<
        tokio::sync::RwLock<
            std::collections::HashMap<
                farol_core::ids::SessionId,
                farol_core::crypto::session::SessionCipher,
            >,
        >,
    > = Default::default();
    let file_receivers: std::sync::Arc<
        tokio::sync::RwLock<
            std::collections::HashMap<u64, farol_core::session_proto::FileReceiver>,
        >,
    > = Default::default();
    let (p2p_tx, mut p2p_rx) = tokio::sync::mpsc::unbounded_channel();
    let _ = P2P_EVENTS.set(p2p_tx);
    // Fase 5: renova o TTL do registro no servidor enquanto o host fica ocioso.
    farol_net::keepalive::spawn(connection.clone());
    spawn_privacy_expiry(
        connection.clone(),
        identity.public_key().device_id(),
        sessions.clone(),
        ctx.clone(),
    );
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                tracing::info!("encerrando agente");
                return Ok(());
            }
            Some((p2p_session, p2p_conn)) = p2p_rx.recv() => {
                let identity = identity.clone();
                let notice_identity = notice_identity.clone();
                let sessions = sessions.clone();
                let file_receivers = file_receivers.clone();
                let ctx = ctx.clone();
                tokio::spawn(async move {
                    while let Ok((mut send, mut recv)) = p2p_conn.accept_bi().await {
                        println!("p2p: stream recebido sessao={p2p_session}");
                        let conn = p2p_conn.clone();
                        let identity = identity.clone();
                        let notice_identity = notice_identity.clone();
                        let sessions = sessions.clone();
                        let file_receivers = file_receivers.clone();
                        let ctx = ctx.clone();
                        tokio::spawn(async move {
                            if let Err(err) = handle_server_stream(&conn, identity, notice_identity, &ctx, &sessions, &file_receivers, &mut send, &mut recv, accept_all, headless, Some(p2p_session)).await {
                                tracing::warn!(%err, "stream p2p encerrado");
                            }
                        });
                    }
                    unregister_p2p(p2p_session, p2p_conn.stable_id());
                    println!("p2p: caminho direto encerrado sessao={p2p_session}");
                });
            }
            stream = connection.accept_bi() => {
                let (mut send, mut recv) = match stream {
                    Ok(s) => {
                        tracing::warn!("accept_bi: stream recebido");
                        println!("accept_bi: stream recebido");
                        s
                    }
                    Err(quinn::ConnectionError::ApplicationClosed(_)) => return Ok(()),
                    Err(quinn::ConnectionError::ConnectionClosed(_)) => return Ok(()),
                    Err(err) => return Err(err.into()),
                };
                let conn = connection.clone();
                let identity = identity.clone();
                let notice_identity = notice_identity.clone();
                let sessions = sessions.clone();
                let file_receivers = file_receivers.clone();
                let ctx = ctx.clone();
                tokio::spawn(async move {
                    if let Err(err) = handle_server_stream(&conn, identity, notice_identity, &ctx, &sessions, &file_receivers, &mut send, &mut recv, accept_all, headless, None).await {
                        tracing::warn!(%err, "stream do servidor encerrado");
                        println!("stream do servidor encerrado: {err}");
                    }
                });
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_server_stream(
    conn: &quinn::Connection,
    identity: std::sync::Arc<farol_core::crypto::Identity>,
    notice_identity: std::sync::Arc<farol_core::crypto::Identity>,
    ctx: &access_ctx::AccessCtx,
    sessions: &tokio::sync::RwLock<
        std::collections::HashMap<
            farol_core::ids::SessionId,
            farol_core::crypto::session::SessionCipher,
        >,
    >,
    file_receivers: &tokio::sync::RwLock<
        std::collections::HashMap<u64, farol_core::session_proto::FileReceiver>,
    >,
    send: &mut quinn::SendStream,
    recv: &mut quinn::RecvStream,
    accept_all: bool,
    headless: bool,
    p2p_session: Option<farol_core::ids::SessionId>,
) -> Result<()> {
    let device = identity.public_key().device_id();
    let envelope = read_envelope(recv).await?;
    envelope.validate()?;
    // No QUIC direto so vale `Relay` da propria sessao (oferta/ping so pelo servidor).
    if let Some(expected) = p2p_session
        && !matches!(&envelope.message, Message::Relay { session, .. } if *session == expected)
    {
        tracing::warn!(%expected, "p2p: mensagem fora da sessao descartada");
        return Ok(());
    }
    tracing::warn!(message = ?envelope.message, "read_envelope: mensagem recebida");
    println!("read_envelope: mensagem recebida {:?}", envelope.message);
    match envelope.message {
        Message::ConnectOffer {
            session,
            from,
            from_key,
            permissions,
            ephemeral_key: peer_eph,
            peer_ml_kem_public_key,
            signature: offer_signature,
        } => {
            tracing::warn!(%session, %from, ?permissions, "ConnectOffer recebido");
            println!("ConnectOffer recebido sessao={session} de={from}");
            tracing::info!(%session, %from, ?permissions, "oferta de conexao recebida");
            println!(
                "oferta: sessao={session} de={from} chave={}",
                from_key.fingerprint()
            );
            // Fase 2: a oferta precisa vir assinada pelo controlador, com o ID
            // correspondente a chave publica e o destino igual a este host.
            // Sem isso, um servidor de sinalizacao malicioso poderia trocar as
            // chaves efemeras e fazer MITM.
            let host_device = identity.public_key().device_id();
            let offer_ok = farol_core::protocol::verify_session_offer(
                farol_core::PROTOCOL_VERSION,
                session,
                from,
                &from_key,
                host_device,
                &peer_eph,
                &peer_ml_kem_public_key,
                &offer_signature,
            )
            .is_ok();
            if !offer_ok {
                tracing::warn!(%session, %from, "ConnectOffer com assinatura/identidade invalida");
            }
            // Fase 4: allowlist primeiro; depois acesso nao assistido (senha/TOTP)
            // ou aceite explicito (`--accept-all`).
            let reject_reason = if !offer_ok {
                Some((
                    farol_core::protocol::RejectReason::Unauthorized,
                    "assinatura da oferta invalida ou identidade divergente".to_string(),
                ))
            } else if !ctx.policy.device_allowed(&from) {
                Some((
                    farol_core::protocol::RejectReason::Unauthorized,
                    "dispositivo fora da lista de permitidos".to_string(),
                ))
            } else if ctx.device_locked(&from).is_some() {
                Some((
                    farol_core::protocol::RejectReason::Locked,
                    "dispositivo bloqueado temporariamente apos falhas de autenticacao".to_string(),
                ))
            } else if !(accept_all || ctx.policy.requires_auth()) {
                if headless {
                    Some((
                        farol_core::protocol::RejectReason::Denied,
                        "sem --accept-all e sem senha de acesso nao assistido".to_string(),
                    ))
                } else {
                    // GUI: o usuario local decide (recusa por padrao)
                    println!("aceite: perguntando ao usuario local (sessao={session})");
                    let outcome = match CONSENT.get() {
                        Some(cfg) => {
                            consent::ask(
                                cfg,
                                &session.to_string(),
                                &from.to_string(),
                                &from_key.fingerprint(),
                                permissions,
                            )
                            .await
                        }
                        None => consent::Outcome::Unavailable("nao configurado".into()),
                    };
                    println!("aceite: {}", outcome.label());
                    ctx.audit(farol_core::access::AuditEvent::ConsentPrompt {
                        session: session.to_string(),
                        peer: from.to_string(),
                        permissions,
                        outcome: outcome.label(),
                    });
                    (outcome != consent::Outcome::Accept).then(|| {
                        (
                            farol_core::protocol::RejectReason::Denied,
                            outcome.reject_reason(),
                        )
                    })
                }
            } else {
                None
            };
            let eph = if reject_reason.is_none() {
                Some(farol_core::crypto::session::EphemeralKeyPair::generate()?)
            } else {
                None
            };
            // Fase 7: socket do caminho direto (so para sessao aceita e P2P ligado).
            let p2p_sock = match p2p_settings() {
                Some(_) if reject_reason.is_none() => farol_net::p2p::bind().await.ok(),
                _ => None,
            };
            let candidates = match (&p2p_sock, p2p_settings()) {
                (Some(sock), Some(cfg)) => farol_net::p2p::local_candidates(sock, cfg.server),
                _ => Vec::new(),
            };
            let mut ml_kem_shared = [0u8; 32];
            let response = if let Some(ref eph) = eph {
                println!("aceitando sessao {session}");
                let (ml_kem_ciphertext, shared) =
                    eph.encapsulate_ml_kem(&peer_ml_kem_public_key)?;
                ml_kem_shared = shared;
                let host_ephemeral = eph.public_bytes();
                // Fase 2: assina o transcript completo (identidades, papeis,
                // sessao e chaves X25519/ML-KEM) para o controlador verificar
                // antes de derivar a chave de sessao.
                let accept_payload = farol_core::protocol::session_accept_signing_payload(
                    farol_core::PROTOCOL_VERSION,
                    session,
                    from,
                    &from_key,
                    &peer_eph,
                    &peer_ml_kem_public_key,
                    device,
                    &identity.public_key(),
                    &host_ephemeral,
                    &ml_kem_ciphertext,
                );
                let signature = identity.sign_bytes(&accept_payload);
                Envelope::new(Message::ConnectAccept {
                    session,
                    ephemeral_key: host_ephemeral,
                    ml_kem_ciphertext,
                    candidates,
                    signature,
                })
            } else {
                let (reason, why) = reject_reason.unwrap_or((
                    farol_core::protocol::RejectReason::Denied,
                    "recusado".to_string(),
                ));
                println!("recusando sessao {session}: {why}");
                ctx.audit(farol_core::access::AuditEvent::ConnectionRejected {
                    session: session.to_string(),
                    peer: from.to_string(),
                    reason: why,
                });
                Envelope::new(Message::ConnectReject { session, reason })
            };
            tracing::warn!("ConnectAccept: enviando resposta");
            println!("ConnectAccept: enviando resposta");
            write_envelope(send, &response).await?;
            tracing::warn!("ConnectAccept: write_envelope ok");
            println!("ConnectAccept: write_envelope ok");
            if let Some(eph) = eph {
                let ready = read_envelope(recv).await?;
                ready.validate()?;
                if let Message::SessionReady {
                    session,
                    peer,
                    peer_key,
                    role,
                    peer_ephemeral_key,
                    peer_candidates,
                    punch,
                    ..
                } = ready.message
                {
                    // Fase 2: so aceita o par se a identidade/chave baterem com
                    // a oferta assinada. A chave efemera do controlador vem da
                    // oferta assinada, nunca de um SessionReady que o servidor
                    // poderia ter trocado.
                    if peer != from
                        || peer_key.device_id() != from
                        || role != farol_core::protocol::SessionRole::Host
                    {
                        anyhow::bail!("SessionReady com identidade/papel divergente do ofertado");
                    }
                    let key_to_use = peer_eph;
                    let _ = peer_ephemeral_key;
                    let cipher =
                        eph.derive_cipher_hybrid(&key_to_use, &ml_kem_shared, &session, false);
                    // Fase 7: hole punching coordenado; enquanto nao sobe (ou se
                    // falhar), a sessao segue pelo relay do servidor.
                    if let (Some(sock), Some(settings)) = (p2p_sock, p2p_settings()) {
                        let cfg = farol_net::p2p::PunchConfig {
                            session,
                            rendezvous: punch
                                .map(|o| (SocketAddr::new(settings.server.ip(), o.port), o.token)),
                            peer_candidates: farol_net::p2p::parse_candidates(&peer_candidates),
                            timeout: settings.timeout,
                        };
                        let key = cipher.p2p_key();
                        tokio::spawn(async move {
                            match farol_net::p2p::accept_host(sock, cfg, key).await {
                                Ok(direct) => {
                                    if let Some(r) = direct.report.reflexive {
                                        println!(
                                            "p2p: endereco publico observado pelo servidor: {r}"
                                        );
                                    }
                                    println!(
                                        "p2p: conexao direta sessao={session} remoto={}",
                                        direct.remote
                                    );
                                    register_p2p(session, direct);
                                }
                                Err(err) => println!(
                                    "p2p: sem caminho direto sessao={session} ({err:#}); usando relay"
                                ),
                            }
                        });
                    }
                    sessions.write().await.insert(session, cipher);
                    println!("sessao pronta: {session} peer={peer} papel={role:?}");

                    let access =
                        farol_core::access::SessionAccess::new(&ctx.policy, from, permissions);
                    let authenticated = access.authenticated;
                    ctx.audit(farol_core::access::AuditEvent::ConnectionAccepted {
                        session: session.to_string(),
                        peer: from.to_string(),
                        permissions: access.permissions,
                        requires_auth: !authenticated,
                    });
                    let granted = access.permissions;
                    ctx.sessions.write().await.insert(session, access);
                    if authenticated {
                        // informa as permissoes efetivas (pedido x --grant) ao controlador
                        send_to_session(
                            conn,
                            device,
                            session,
                            sessions,
                            &farol_core::session_proto::SessionMessage::AccessResult {
                                granted: true,
                                permissions: granted,
                                reason: String::new(),
                            },
                        )
                        .await?;
                        send_notice_and_update(conn, device, session, sessions, &notice_identity)
                            .await?;
                    } else {
                        println!("sessao {session}: aguardando autenticacao (senha/TOTP)");
                    }
                }
            }
        }
        Message::Relay {
            session,
            from,
            seq,
            payload,
        } => {
            let pt = {
                let guard = sessions.read().await;
                let Some(cipher) = guard.get(&session) else {
                    tracing::warn!(%session, "relay para sessao sem cifra");
                    return Ok(());
                };
                cipher.decrypt(seq, &payload)?
            };
            if let Ok(smsg) = farol_core::session_proto::SessionMessage::decode(&pt) {
                if let farol_core::session_proto::SessionMessage::AccessAuth { password, totp } =
                    &smsg
                {
                    handle_access_auth(
                        conn,
                        device,
                        session,
                        sessions,
                        ctx,
                        &notice_identity,
                        password.as_deref(),
                        totp.as_deref(),
                    )
                    .await?;
                    send.finish().ok();
                    return Ok(());
                }
                if !access_gate(
                    conn,
                    device,
                    session,
                    sessions,
                    ctx,
                    access_ctx::action_for(&smsg),
                )
                .await?
                {
                    send.finish().ok();
                    return Ok(());
                }
                match smsg {
                    farol_core::session_proto::SessionMessage::QualityConfig {
                        codec,
                        max_fps,
                        bitrate_kbps,
                        frames,
                        monitor,
                    } => {
                        // libera o controlador ja; os quadros vem em streams proprios
                        send.finish().ok();
                        stream_video(
                            conn,
                            device,
                            session,
                            sessions,
                            headless,
                            video::VideoRequest {
                                codec,
                                max_fps,
                                bitrate_kbps,
                                frames,
                                monitor,
                            },
                        )
                        .await?;
                    }
                    farol_core::session_proto::SessionMessage::MonitorList { .. } => {
                        // pedido do controlador: responde com os monitores atuais
                        let list =
                            tokio::task::spawn_blocking(move || video::monitor_list(headless))
                                .await
                                .unwrap_or_default();
                        send_to_session(
                            conn,
                            device,
                            session,
                            sessions,
                            &farol_core::session_proto::SessionMessage::MonitorList {
                                monitors: list,
                            },
                        )
                        .await?;
                    }
                    farol_core::session_proto::SessionMessage::FileListRequest => {
                        let reply = match share::dir() {
                            None => farol_core::session_proto::SessionMessage::FileList {
                                files: Vec::new(),
                                detail: "o host nao compartilha arquivos (--share-dir)".into(),
                            },
                            Some(dir) => match share::list(dir) {
                                Ok((files, detail)) => {
                                    farol_core::session_proto::SessionMessage::FileList {
                                        files,
                                        detail,
                                    }
                                }
                                Err(e) => farol_core::session_proto::SessionMessage::FileList {
                                    files: Vec::new(),
                                    detail: format!("falha ao listar a pasta: {e:#}"),
                                },
                            },
                        };
                        send_to_session(conn, device, session, sessions, &reply).await?;
                    }
                    farol_core::session_proto::SessionMessage::FileRequest { name } => {
                        // libera o controlador antes de mandar os blocos
                        send.finish().ok();
                        let read = match share::dir() {
                            None => Err(anyhow::anyhow!(
                                "o host nao compartilha arquivos (--share-dir)"
                            )),
                            Some(dir) => {
                                let dir = dir.to_path_buf();
                                let n = name.clone();
                                tokio::task::spawn_blocking(move || share::read(&dir, &n))
                                    .await
                                    .unwrap_or_else(|e| Err(anyhow::anyhow!("{e}")))
                            }
                        };
                        match read {
                            Ok(data) => {
                                let mut id = [0u8; 8];
                                getrandom::fill(&mut id).ok();
                                let transfer_id = u64::from_be_bytes(id);
                                println!(
                                    "arquivo pedido: sessao={session} {name} ({} bytes)",
                                    data.len()
                                );
                                send_shared_file(
                                    conn,
                                    device,
                                    session,
                                    sessions,
                                    transfer_id,
                                    &name,
                                    &data,
                                )
                                .await?;
                                ctx.audit(farol_core::access::AuditEvent::FileSent {
                                    session: session.to_string(),
                                    peer: session_peer(ctx, session).await,
                                    name: name.clone(),
                                    size: data.len() as u64,
                                    sha256: farol_core::access::hex_lower(
                                        &farol_core::ops::sha256_bytes(&data),
                                    ),
                                });
                            }
                            Err(e) => {
                                println!("arquivo pedido recusado: sessao={session} {name}: {e:#}");
                                send_to_session(
                                    conn,
                                    device,
                                    session,
                                    sessions,
                                    &farol_core::session_proto::SessionMessage::FileList {
                                        files: Vec::new(),
                                        detail: format!("arquivo recusado: {e:#}"),
                                    },
                                )
                                .await?;
                            }
                        }
                        return Ok(());
                    }
                    farol_core::session_proto::SessionMessage::InputEvent { event } => {
                        use crate::media::InputInjector;
                        // `--headless` nunca mexe no mouse/teclado reais
                        let mut injector: Box<dyn InputInjector> = if headless {
                            Box::new(crate::media::HeadlessMedia::new())
                        } else {
                            #[cfg(target_os = "windows")]
                            let native = crate::windows_media::WindowsMedia::new();
                            #[cfg(target_os = "linux")]
                            let native = crate::linux_media::LinuxMedia::new();
                            #[cfg(not(any(target_os = "windows", target_os = "linux")))]
                            let native = crate::media::HeadlessMedia::new();
                            Box::new(native)
                        };

                        // controlador manda pixels do quadro recebido
                        let event = match (event, video::frame_size(session)) {
                            (
                                farol_core::session_proto::InputKind::MouseMove {
                                    x,
                                    y,
                                    monitor_id,
                                },
                                Some(frame),
                            ) => {
                                let (x, y) = if headless {
                                    (x, y)
                                } else {
                                    crate::media::map_to_desktop(
                                        x,
                                        y,
                                        frame,
                                        video::active_monitor(session).as_ref(),
                                    )
                                };
                                farol_core::session_proto::InputKind::MouseMove { x, y, monitor_id }
                            }
                            (e, _) => e,
                        };
                        if headless {
                            println!("entrada (headless, nao injetada): {event:?}");
                        }
                        injector.inject(&event);
                        tracing::info!(?event, "evento de entrada injetado");
                    }
                    farol_core::session_proto::SessionMessage::ChatMessage {
                        sender,
                        text,
                        timestamp_ms,
                    } => {
                        println!("chat: {sender}: {text}");
                        if let Some(cipher) = sessions.read().await.get(&session) {
                            let reply = farol_core::session_proto::SessionMessage::ChatMessage {
                                sender: "agent".into(),
                                text: format!("recebido: {text}"),
                                timestamp_ms,
                            };
                            send_session_message(conn, device, session, cipher, 1, &reply).await?;
                        }
                    }
                    farol_core::session_proto::SessionMessage::ClipboardUpdate { text } => {
                        println!("clipboard recebido: {} bytes", text.len());
                        if let Some(cipher) = sessions.read().await.get(&session) {
                            send_session_message(
                                conn,
                                device,
                                session,
                                cipher,
                                1,
                                &farol_core::session_proto::SessionMessage::ClipboardUpdate {
                                    text,
                                },
                            )
                            .await?;
                        }
                    }
                    farol_core::session_proto::SessionMessage::FileOffer {
                        transfer_id,
                        name,
                        size,
                        sha256,
                    } => {
                        // Fase 4: limites de recepcao antes de reservar memoria.
                        // Recusa oferta vazia/grande, transferencias simultaneas
                        // demais e ID repetido; o controlador nunca deve mandar
                        // blocos de uma oferta recusada.
                        let reason = {
                            let mut guard = file_receivers.write().await;
                            let reason =
                                if !farol_core::session_proto::FileReceiver::accepts_offer(size) {
                                    Some(format!(
                                        "tamanho recusado: {size} bytes (max {})",
                                        farol_core::session_proto::SHARED_FILE_MAX
                                    ))
                                } else if guard.len()
                                    >= farol_core::session_proto::MAX_ACTIVE_FILE_TRANSFERS
                                {
                                    Some(format!(
                                        "transferencias simultaneas demais (max {})",
                                        farol_core::session_proto::MAX_ACTIVE_FILE_TRANSFERS
                                    ))
                                } else if guard.contains_key(&transfer_id) {
                                    Some("transferencia duplicada".to_string())
                                } else {
                                    None
                                };
                            if reason.is_none() {
                                guard.insert(
                                    transfer_id,
                                    farol_core::session_proto::FileReceiver::new(
                                        transfer_id,
                                        name.clone(),
                                        size,
                                        sha256,
                                    ),
                                );
                            }
                            reason
                        };
                        if let Some(reason) = reason {
                            let peer = ctx
                                .sessions
                                .read()
                                .await
                                .get(&session)
                                .map(|a| a.peer.to_string())
                                .unwrap_or_default();
                            tracing::warn!(%session, %peer, %reason, "FileOffer recusada");
                            ctx.audit(farol_core::access::AuditEvent::FileRejected {
                                session: session.to_string(),
                                peer,
                                name: name.clone(),
                                size,
                                reason: reason.clone(),
                            });
                            if let Some(cipher) = sessions.read().await.get(&session) {
                                send_session_message(
                                    conn,
                                    device,
                                    session,
                                    cipher,
                                    1,
                                    &farol_core::session_proto::SessionMessage::FileReject {
                                        transfer_id,
                                        reason,
                                    },
                                )
                                .await?;
                            }
                        } else if let Some(cipher) = sessions.read().await.get(&session) {
                            send_session_message(
                                conn,
                                device,
                                session,
                                cipher,
                                1,
                                &farol_core::session_proto::SessionMessage::FileAck {
                                    transfer_id,
                                    offset: 0,
                                },
                            )
                            .await?;
                        }
                    }
                    farol_core::session_proto::SessionMessage::FileChunk {
                        transfer_id,
                        offset,
                        data,
                    } => {
                        let ack_and_file = {
                            let mut guard = file_receivers.write().await;
                            if let Some(recv) = guard.get_mut(&transfer_id) {
                                let ack = recv.push_chunk(offset, data);
                                // so remonta quando tudo chegou (antes: a cada bloco)
                                let file = if recv.complete() {
                                    recv.finish().map(|data| (recv.name.clone(), data))
                                } else {
                                    None
                                };
                                let next = recv.next_offset();
                                if file.is_some() {
                                    guard.remove(&transfer_id);
                                }
                                (ack, file, Some(next))
                            } else {
                                (None, None, None)
                            }
                        };
                        if let Some(cipher) = sessions.read().await.get(&session) {
                            if let Some(next) = ack_and_file.2 {
                                let offset = ack_and_file.0.unwrap_or(next);
                                send_session_message(
                                    conn,
                                    device,
                                    session,
                                    cipher,
                                    1,
                                    &farol_core::session_proto::SessionMessage::FileAck {
                                        transfer_id,
                                        offset,
                                    },
                                )
                                .await?;
                            } else {
                                // Bloco sem oferta aceita: recusa explicitamente
                                // em vez de prender o controlador ate o timeout.
                                send_session_message(
                                    conn,
                                    device,
                                    session,
                                    cipher,
                                    1,
                                    &farol_core::session_proto::SessionMessage::FileReject {
                                        transfer_id,
                                        reason: "bloco sem FileOffer aceita".into(),
                                    },
                                )
                                .await?;
                            }
                        }
                        if let Some((name, data)) = ack_and_file.1 {
                            let dir = std::path::PathBuf::from("farol-downloads");
                            let _ = std::fs::create_dir_all(&dir);
                            let safe_name = std::path::Path::new(&name)
                                .file_name()
                                .and_then(|s| s.to_str())
                                .filter(|s| !s.is_empty() && *s != "." && *s != "..")
                                .unwrap_or("arquivo");
                            let path = dir.join(format!("{transfer_id}-{safe_name}"));
                            match std::fs::write(&path, &data) {
                                Ok(()) => {
                                    println!(
                                        "arquivo recebido: {} bytes sha256 ok -> {}",
                                        data.len(),
                                        path.display()
                                    );
                                    let peer = ctx
                                        .sessions
                                        .read()
                                        .await
                                        .get(&session)
                                        .map(|a| a.peer.to_string())
                                        .unwrap_or_default();
                                    ctx.audit(farol_core::access::AuditEvent::FileReceived {
                                        session: session.to_string(),
                                        peer,
                                        name: safe_name.to_string(),
                                        size: data.len() as u64,
                                        sha256: farol_core::access::hex_lower(
                                            &farol_core::ops::sha256_bytes(&data),
                                        ),
                                    });
                                }
                                Err(err) => tracing::warn!(%err, "falha ao gravar arquivo"),
                            }
                        }
                    }
                    farol_core::session_proto::SessionMessage::PrivacyMode {
                        enabled,
                        lease_secs,
                    } => {
                        let applied = if enabled {
                            crate::privacy::enable(session, lease_secs, headless)
                        } else {
                            crate::privacy::disable(session)
                                .unwrap_or_else(|| crate::privacy::status(session))
                        };
                        println!(
                            "privacidade: sessao={session} pedido={enabled} ativo={} tela_oculta={} entrada_bloqueada={} ({})",
                            applied.enabled,
                            applied.screen_hidden,
                            applied.input_blocked,
                            applied.detail
                        );
                        ctx.audit(farol_core::access::AuditEvent::PrivacyChanged {
                            session: session.to_string(),
                            peer: session_peer(ctx, session).await,
                            enabled: applied.enabled,
                            screen_hidden: applied.screen_hidden,
                            input_blocked: applied.input_blocked,
                            detail: format!("pedido={enabled}: {}", applied.detail),
                        });
                        send_to_session(conn, device, session, sessions, &applied.to_message())
                            .await?;
                    }
                    farol_core::session_proto::SessionMessage::RecordingNotice { active } => {
                        println!("gravacao: sessao={session} controlador gravando={active}");
                        ctx.audit(farol_core::access::AuditEvent::RecordingChanged {
                            session: session.to_string(),
                            peer: session_peer(ctx, session).await,
                            active,
                        });
                        send_to_session(
                            conn,
                            device,
                            session,
                            sessions,
                            &farol_core::session_proto::SessionMessage::RecordingAck { active },
                        )
                        .await?;
                    }
                    farol_core::session_proto::SessionMessage::WakeOnLan { mac, target } => {
                        let (sent, target_s, detail) = wake_on_lan(&mac, target.as_deref());
                        println!(
                            "wol: sessao={session} mac={mac} destino={target_s} enviado={sent} ({detail})"
                        );
                        ctx.audit(farol_core::access::AuditEvent::WakeRequested {
                            session: session.to_string(),
                            peer: session_peer(ctx, session).await,
                            mac: mac.clone(),
                            target: target_s,
                            sent,
                            detail: detail.clone(),
                        });
                        send_to_session(
                            conn,
                            device,
                            session,
                            sessions,
                            &farol_core::session_proto::SessionMessage::WakeResult { sent, detail },
                        )
                        .await?;
                    }
                    farol_core::session_proto::SessionMessage::FileAck {
                        transfer_id,
                        offset,
                    } => tracing::debug!(transfer_id, offset, "file ack"),
                    other => {
                        tracing::debug!(?other, "mensagem de sessao recebida");
                    }
                }
                send.finish().ok();
                return Ok(());
            }
            if !access_gate(conn, device, session, sessions, ctx, None).await? {
                send.finish().ok();
                return Ok(());
            }
            let text = String::from_utf8_lossy(&pt);
            println!("relay recebido: session={session} from={from} seq={seq} payload={text}");
            if !text.starts_with("echo:") {
                let (relay_seq, reply_ct) = {
                    let guard = sessions.read().await;
                    let Some(cipher) = guard.get(&session) else {
                        return Ok(());
                    };
                    cipher.encrypt_next(format!("echo:{text}").as_bytes())?
                };
                let echo = Envelope::new(Message::Relay {
                    session,
                    from: device,
                    seq: relay_seq,
                    payload: reply_ct,
                });
                if let Ok((mut s, mut r)) = session_conn(conn, session).open_bi().await {
                    let _ = write_envelope(&mut s, &echo).await;
                    let _ = s.finish();
                    let _ =
                        tokio::time::timeout(std::time::Duration::from_secs(2), r.read_to_end(256))
                            .await;
                }
            }
        }
        Message::Ping { nonce } => {
            write_envelope(send, &Envelope::new(Message::Pong { nonce })).await?;
        }
        other => {
            tracing::debug!(?other, "mensagem ignorada");
        }
    }
    send.finish().ok();
    Ok(())
}

fn tofu_check(
    data_dir: &Path,
    server: &SocketAddr,
    server_key: &farol_core::crypto::PublicKey,
) -> Result<()> {
    let dir = data_dir.join("known_servers");
    std::fs::create_dir_all(&dir)
        .with_context(|| format!("nao foi possivel criar {}", dir.display()))?;
    let name = server.to_string().replace([':', '[', ']'], "_");
    let path = dir.join(format!("{name}.key"));
    let current = server_key.to_string();
    if path.exists() {
        let saved = std::fs::read_to_string(&path)
            .with_context(|| format!("nao foi possivel ler {}", path.display()))?;
        if saved.trim() != current {
            bail!(
                "chave do servidor mudou! salvo={}, recebido={}. Remova {} se a troca foi intencional.",
                saved.trim(),
                server_key.fingerprint(),
                path.display()
            );
        }
        return Ok(());
    }
    std::fs::write(&path, &current)
        .with_context(|| format!("nao foi possivel gravar {}", path.display()))?;
    println!(
        "TOFU: chave do servidor salva ({}).",
        server_key.fingerprint()
    );
    Ok(())
}

async fn read_envelope(recv: &mut quinn::RecvStream) -> Result<Envelope> {
    let mut prefix = [0u8; LEN_PREFIX];
    recv.read_exact(&mut prefix).await?;
    let len = read_len_prefix(prefix);
    let mut payload = vec![0u8; len];
    recv.read_exact(&mut payload).await?;
    Ok(decode_frame(&payload)?)
}

async fn write_envelope(send: &mut quinn::SendStream, envelope: &Envelope) -> Result<()> {
    let frame = encode_frame(envelope)?;
    send.write_all(&frame).await?;
    Ok(())
}
