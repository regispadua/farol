//! Cliente controlador do Farol.

mod quic;

use std::net::SocketAddr;

use anyhow::{Context, Result};
use clap::Parser;
use farol_core::framing::{LEN_PREFIX, decode_frame, encode_frame, read_len_prefix};
use farol_core::ids::DeviceId;
use farol_core::protocol::{Envelope, Message};
use tracing_subscriber::EnvFilter;

/// Cliente controlador do Farol.
#[derive(Debug, Parser)]
#[command(version, about = "Cliente controlador do Farol")]
struct Args {
    /// ID do dispositivo que se quer controlar.
    #[arg(short, long)]
    connect: Option<String>,

    /// Endereco do servidor de sinalizacao.
    #[arg(long, default_value = "127.0.0.1:47800", env = "FAROL_SERVER")]
    server: SocketAddr,

    /// Testa conectividade QUIC enviando um ping.
    #[arg(long)]
    ping: bool,

    /// Aceita certificado autoassinado (apenas desenvolvimento).
    #[arg(long)]
    insecure: bool,

    /// Nivel de log (error, warn, info, debug, trace).
    #[arg(long, default_value = "info", env = "FAROL_LOG")]
    log: String,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    init_tracing(&args.log)?;
    rustls::crypto::ring::default_provider()
        .install_default()
        .ok();

    if args.ping {
        return do_ping(&args).await;
    }

    let Some(raw_target) = args.connect else {
        println!("farol-client {}", farol_core::VERSION);
        println!();
        println!("Uso:");
        println!("  farol-client --ping --insecure [--server <endereco>]");
        println!("  farol-client --connect <ID> [--server <endereco>]");
        return Ok(());
    };

    let target: DeviceId = raw_target
        .parse()
        .with_context(|| format!("ID invalido: {raw_target}"))?;

    tracing::info!(
        %target,
        server = %args.server,
        "destino valido; conexao de controle ainda nao implementada (fase 1C+)"
    );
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

async fn do_ping(args: &Args) -> Result<()> {
    let endpoint = quic::make_endpoint(args.insecure)?;
    let connection = quic::connect(&endpoint, args.server, "localhost").await?;
    let (mut send, mut recv) = connection.open_bi().await?;
    let envelope = Envelope::new(Message::Ping { nonce: 42 });
    write_envelope(&mut send, &envelope).await?;
    send.finish()?;
    let response = read_envelope(&mut recv).await?;
    match response.message {
        Message::Pong { nonce } => {
            println!("pong {nonce}");
            Ok(())
        }
        other => {
            anyhow::bail!("resposta inesperada: {other:?}");
        }
    }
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
