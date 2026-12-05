//! Rede do Farol.
//!
//! - [`tls`]: verificacao real do certificado do servidor no QUIC (CA propria
//!   ou raizes do sistema + nome), com `--insecure` restrito a desenvolvimento,
//!   e fixacao (pin) do certificado efemero do caminho direto.
//! - [`p2p`]: hole punching UDP coordenado pelo servidor de sinalizacao e
//!   QUIC direto entre controlador e host, vinculado a chave E2E da sessao.
//! - [`wol`]: envio do magic packet Wake-on-LAN.
#![forbid(unsafe_code)]

pub mod keepalive;
pub mod p2p;
pub mod tls;
pub mod wol;
