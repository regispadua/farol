//! `farol-gui`: cliente grafico e dialogo de aceite do host.

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use farol_gui::consent::{ConsentApp, ConsentRequest, Decision};
use farol_gui::shell::{self, WindowOptions};

/// Interface grafica do Farol.
#[derive(Debug, Parser)]
#[command(version, about = "Interface grafica do Farol")]
struct Args {
    /// Diretorio de dados do cliente (identidade, servidores conhecidos,
    /// recentes). Padrao: o mesmo do `farol-client`.
    #[arg(long, env = "FAROL_DATA_DIR", global = true)]
    data_dir: Option<PathBuf>,

    /// Binario OpenH264 da Cisco para decodificar (opcional).
    #[arg(long, env = "FAROL_OPENH264_LIB")]
    openh264_lib: Option<PathBuf>,

    /// Preenche o servidor.
    #[arg(long)]
    server: Option<String>,

    /// Preenche o ID do host.
    #[arg(long)]
    connect: Option<String>,

    /// Marca "inseguro" no formulario (servidor de desenvolvimento).
    #[arg(long)]
    insecure: bool,

    /// Marca "sem caminho direto" no formulario.
    #[arg(long)]
    no_p2p: bool,

    #[command(subcommand)]
    command: Option<Cmd>,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Dialogo de aceite (chamado pelo farol-agent). Imprime accept, reject
    /// ou timeout; codigo de saida 0 so para accept.
    Consent {
        /// Sessao.
        #[arg(long)]
        session: String,
        /// ID do dispositivo que pede acesso.
        #[arg(long)]
        peer: String,
        /// Impressao digital da chave do solicitante.
        #[arg(long)]
        fingerprint: String,
        /// Permissoes pedidas (lista do `--grant`).
        #[arg(long)]
        permissions: String,
        /// Prazo em segundos (recusa automatica).
        #[arg(long, default_value_t = 20, value_parser = clap::value_parser!(u64).range(1..=120))]
        timeout: u64,
    },
}

fn main() {
    let args = Args::parse();
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .try_init();
    let code = match &args.command {
        Some(Cmd::Consent {
            session,
            peer,
            fingerprint,
            permissions,
            timeout,
        }) => consent(
            session.clone(),
            peer.clone(),
            fingerprint.clone(),
            permissions,
            *timeout,
        ),
        None => match client(&args) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("farol-gui: {e:#}");
                1
            }
        },
    };
    std::process::exit(code);
}

fn consent(session: String, peer: String, fingerprint: String, perms: &str, timeout: u64) -> i32 {
    let decision = (|| -> Result<Decision> {
        let permissions = farol_core::protocol::Permissions::parse_list(perms)
            .context("--permissions invalido")?;
        // So para testes automatizados em build de depuracao: responde sem janela.
        if cfg!(debug_assertions)
            && let Ok(answer) = std::env::var("FAROL_GUI_TEST_CONSENT")
        {
            if answer == "wait" {
                std::thread::sleep(Duration::from_secs(timeout + 30));
            }
            return Decision::parse(&answer).context("FAROL_GUI_TEST_CONSENT invalido");
        }
        let app = ConsentApp::new(ConsentRequest {
            session,
            peer,
            fingerprint,
            permissions,
            timeout: Duration::from_secs(timeout),
        });
        let app = shell::run(
            WindowOptions {
                title: "Farol - pedido de acesso".into(),
                size: (520.0, 430.0),
                always_on_top: true,
                resizable: false,
            },
            app,
        )?;
        Ok(app.state.decision().unwrap_or(Decision::Reject))
    })();
    let decision = decision.unwrap_or_else(|e| {
        eprintln!("farol-gui consent: {e:#}");
        Decision::Reject
    });
    println!("{}", decision.as_str());
    decision.exit_code()
}

fn client(args: &Args) -> Result<()> {
    let data_dir = args
        .data_dir
        .clone()
        .unwrap_or_else(farol_gui::identity_store::default_data_dir);
    let mut app = farol_gui::app::ClientApp::new(data_dir, args.openh264_lib.clone());
    if let Some(s) = &args.server {
        app.form.server = s.clone();
    }
    if let Some(c) = &args.connect {
        app.form.target = c.clone();
    }
    app.form.insecure = args.insecure;
    app.form.no_p2p = args.no_p2p;
    if args.server.is_none() && args.connect.is_none() {
        start_local_agent_quickstart();
    }
    shell::run(
        WindowOptions {
            title: format!("Farol {}", farol_core::VERSION),
            size: (1280.0, 800.0),
            always_on_top: false,
            resizable: true,
        },
        app,
    )?;
    Ok(())
}

/// Garante que o agente local esteja rodando em modo simples (`--quickstart`).
///
/// Ao abrir o `farol-gui` sem `--server`/`--connect`, sobe o `farol-agent` da
/// mesma pasta como filho oculto (sem janela de console) no modo rapido local.
fn start_local_agent_quickstart() {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let agent = exe.with_file_name("farol-agent.exe");
    let mut cmd = std::process::Command::new(&agent);
    cmd.args(["--quickstart"]);
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    // O `Child` nao encerra o processo ao ser descartado; o agente roda ate a
    // sessao acabar (Ctrl+C do proprio agente).
    let _ = cmd.spawn();
}
