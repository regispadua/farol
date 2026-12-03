#![forbid(unsafe_code)]
#![warn(missing_docs)]
//! Nucleo compartilhado do Farol.
//!
//! Contem o protocolo versionado, os identificadores de dispositivo e de
//! sessao, e a identidade criptografica usada por todos os componentes.
//!
//! Este crate nao faz I/O de rede e nao depende de `tokio`: ele precisa ser
//! reutilizavel pelo servidor, pelo agente e pelo cliente.

pub mod access;
pub mod codec;
pub mod crypto;
pub mod error;
pub mod framing;
pub mod ids;
pub mod ops;
pub mod protocol;
pub mod recording;
pub mod session_proto;
pub mod wire;
pub mod wol;

/// Versao do protocolo de fio. Muda quando a compatibilidade quebra.
/// v3: `relay` e midia (video/audio/arquivo) em formato binario (`wire`).
pub const PROTOCOL_VERSION: u16 = 3;

/// Versao desta compilacao, vinda do `Cargo.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Nome usado no ALPN do QUIC.
pub const ALPN: &[u8] = b"farol/1";

/// Porta UDP padrao do servidor de sinalizacao e do relay.
pub const DEFAULT_PORT: u16 = 47800;
