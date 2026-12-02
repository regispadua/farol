use std::net::SocketAddr;

use anyhow::{Context, Result};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};

pub struct QuicServer {
    pub endpoint: quinn::Endpoint,
}

impl QuicServer {
    pub fn bind(
        bind: SocketAddr,
        certs: Vec<CertificateDer<'static>>,
        key: rustls::pki_types::PrivateKeyDer<'static>,
    ) -> Result<Self> {
        let server_config = farol_net::tls::server_config(certs, key, farol_core::ALPN)?;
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
