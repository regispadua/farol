use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result};
use quinn::crypto::rustls::QuicServerConfig;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};

pub struct QuicServer {
    pub endpoint: quinn::Endpoint,
}

impl QuicServer {
    pub fn bind(bind: SocketAddr) -> Result<Self> {
        let (certs, key) = self_signed_cert()?;
        let mut server_crypto = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key.into())
            .context("configuracao TLS do servidor invalida")?;
        server_crypto.alpn_protocols = vec![farol_core::ALPN.to_vec()];

        let quic_config: QuicServerConfig = server_crypto
            .try_into()
            .context("configuracao QUIC invalida")?;
        let server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_config));

        let endpoint = quinn::Endpoint::server(server_config, bind)
            .with_context(|| format!("nao foi possivel escutar QUIC em {bind}"))?;
        Ok(Self { endpoint })
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.endpoint.local_addr()?)
    }
}

pub fn self_signed_cert() -> Result<(Vec<CertificateDer<'static>>, PrivatePkcs8KeyDer<'static>)> {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into(), "farol".into()])
        .context("falha ao gerar certificado autoassinado")?;
    let cert_der = CertificateDer::from(cert.cert);
    let key_der = PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    Ok((vec![cert_der], key_der))
}
