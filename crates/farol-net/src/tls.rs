//! TLS do QUIC.
//!
//! O cliente/agente valida o certificado do servidor contra uma CA informada
//! (`--quic-ca`) ou contra as raizes do sistema, sempre conferindo o nome
//! (`--quic-name`, ou o IP do servidor). `--insecure` mantem o modo legado de
//! desenvolvimento, em que a autenticidade do servidor vem apenas do HelloAck
//! assinado + TOFU.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use sha2::{Digest, Sha256};

/// Intervalo de keep-alive do QUIC direto (mantem o mapeamento do NAT aberto).
pub const P2P_KEEP_ALIVE: Duration = Duration::from_secs(5);

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Como o cliente valida o certificado TLS do servidor QUIC.
#[derive(Debug, Clone)]
pub enum QuicTls {
    /// Sem verificacao (desenvolvimento / TOFU legado, `--insecure`).
    Insecure,
    /// Cadeia validada contra estas CAs + nome esperado.
    Verified {
        /// CAs confiaveis (PEM de `--quic-ca`).
        roots: Vec<CertificateDer<'static>>,
        /// Nome DNS ou IP esperado no certificado.
        server_name: String,
    },
    /// Cadeia validada contra as raizes do sistema + nome esperado.
    System {
        /// Nome DNS ou IP esperado no certificado.
        server_name: String,
    },
}

impl QuicTls {
    /// Monta o modo a partir das opcoes de linha de comando.
    ///
    /// Com CA, sempre valida (mesmo com `--insecure`). Sem CA e sem
    /// `--insecure`, valida contra as raizes do sistema. O nome padrao e o IP
    /// do servidor.
    pub fn from_options(
        ca_pem: Option<&Path>,
        server_name: Option<&str>,
        server: SocketAddr,
        insecure: bool,
    ) -> Result<Self> {
        let name = server_name
            .map(str::to_string)
            .unwrap_or_else(|| server.ip().to_string());
        ServerName::try_from(name.clone()).map_err(|_| anyhow!("nome TLS invalido: {name}"))?;
        Ok(match (ca_pem, insecure) {
            (Some(path), _) => Self::Verified {
                roots: farol_wss::load_pem_certs(path)?,
                server_name: name,
            },
            (None, true) => Self::Insecure,
            (None, false) => Self::System { server_name: name },
        })
    }

    /// Nome usado no SNI e na verificacao.
    pub fn server_name(&self) -> &str {
        match self {
            Self::Insecure => "localhost",
            Self::Verified { server_name, .. } | Self::System { server_name } => server_name,
        }
    }

    /// Descricao curta para log de partida.
    pub fn describe(&self) -> String {
        match self {
            Self::Insecure => {
                "INSEGURO (--insecure: sem verificacao de certificado; so HelloAck assinado + TOFU)"
                    .into()
            }
            Self::Verified { server_name, .. } => {
                format!("verificado (CA de --quic-ca, nome {server_name})")
            }
            Self::System { server_name } => {
                format!("verificado (raizes do sistema, nome {server_name})")
            }
        }
    }

    /// Configuracao rustls (TLS 1.3, ALPN do Farol) para este modo.
    pub fn rustls_client_config(&self) -> Result<rustls::ClientConfig> {
        let builder = rustls::ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .context("TLS 1.3 indisponivel")?;
        let mut cfg = match self {
            Self::Insecure => builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(SkipServerVerification))
                .with_no_client_auth(),
            Self::Verified { roots, .. } => {
                let mut store = rustls::RootCertStore::empty();
                for c in roots {
                    store.add(c.clone()).context("CA invalida em --quic-ca")?;
                }
                builder.with_root_certificates(store).with_no_client_auth()
            }
            Self::System { .. } => {
                let mut store = rustls::RootCertStore::empty();
                let native = rustls_native_certs::load_native_certs();
                let (added, _) = store.add_parsable_certificates(native.certs);
                if added == 0 {
                    bail!("nenhuma CA do sistema disponivel; informe --quic-ca <pem>");
                }
                builder.with_root_certificates(store).with_no_client_auth()
            }
        };
        cfg.alpn_protocols = vec![farol_core::ALPN.to_vec()];
        Ok(cfg)
    }
}

/// Endpoint QUIC de cliente com a verificacao escolhida.
pub fn client_endpoint(tls: &QuicTls) -> Result<quinn::Endpoint> {
    let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse().expect("endereco fixo"))
        .context("nao foi possivel abrir socket QUIC do cliente")?;
    let quic: QuicClientConfig = tls
        .rustls_client_config()?
        .try_into()
        .context("config QUIC invalida")?;
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
    Ok(endpoint)
}

/// Configuracao de servidor QUIC (TLS 1.3) com o certificado dado.
pub fn server_config(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    alpn: &[u8],
) -> Result<quinn::ServerConfig> {
    let mut crypto = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("TLS 1.3 indisponivel")?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("certificado/chave TLS invalidos")?;
    crypto.alpn_protocols = vec![alpn.to_vec()];
    let quic: QuicServerConfig = crypto.try_into().context("config QUIC invalida")?;
    Ok(quinn::ServerConfig::with_crypto(Arc::new(quic)))
}

/// Certificado autoassinado (desenvolvimento ou efemero do P2P).
pub fn self_signed(
    names: Vec<String>,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let cert = rcgen::generate_simple_self_signed(names)
        .context("falha ao gerar certificado autoassinado")?;
    let key = PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    Ok((vec![CertificateDer::from(cert.cert)], key.into()))
}

/// SHA-256 do certificado (DER), usado como pin do caminho direto.
pub fn cert_sha256(cert: &[u8]) -> [u8; 32] {
    Sha256::digest(cert).into()
}

/// Cliente QUIC que so aceita o certificado com este SHA-256 (o host o envia
/// dentro de pacote selado com a chave E2E da sessao) e confere a assinatura
/// do handshake TLS 1.3 com a chave desse certificado.
pub fn pinned_client_config(pin: [u8; 32], alpn: &[u8]) -> Result<quinn::ClientConfig> {
    let provider = provider();
    let verifier = PinnedCert {
        pin,
        algs: provider.signature_verification_algorithms,
    };
    let mut crypto = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("TLS 1.3 indisponivel")?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    crypto.alpn_protocols = vec![alpn.to_vec()];
    let quic: QuicClientConfig = crypto.try_into().context("config QUIC invalida")?;
    let mut cfg = quinn::ClientConfig::new(Arc::new(quic));
    cfg.transport_config(Arc::new(p2p_transport()));
    Ok(cfg)
}

/// Transporte do QUIC direto: keep-alive para o NAT nao fechar o caminho.
pub fn p2p_transport() -> quinn::TransportConfig {
    let mut t = quinn::TransportConfig::default();
    t.keep_alive_interval(Some(P2P_KEEP_ALIVE));
    t
}

#[derive(Debug)]
struct PinnedCert {
    pin: [u8; 32],
    algs: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl rustls::client::danger::ServerCertVerifier for PinnedCert {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if cert_sha256(end_entity) == self.pin {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algs.supported_schemes()
    }
}

#[derive(Debug)]
struct SkipServerVerification;

impl rustls::client::danger::ServerCertVerifier for SkipServerVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Pki {
        ca: CertificateDer<'static>,
        leaf: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    }

    fn pki() -> Pki {
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf = rcgen::CertificateParams::new(vec!["127.0.0.1".into(), "farol.test".into()])
            .unwrap()
            .signed_by(&leaf_key, &ca, &ca_key)
            .unwrap();
        Pki {
            ca: ca.der().clone(),
            leaf: vec![leaf.der().clone()],
            key: PrivatePkcs8KeyDer::from(leaf_key.serialize_der()).into(),
        }
    }

    /// Servidor QUIC em 127.0.0.1 que aceita e segura conexoes.
    fn serve(certs: Vec<CertificateDer<'static>>, key: PrivateKeyDer<'static>) -> SocketAddr {
        let ep = quinn::Endpoint::server(
            server_config(certs, key, farol_core::ALPN).unwrap(),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let addr = ep.local_addr().unwrap();
        tokio::spawn(async move {
            while let Some(incoming) = ep.accept().await {
                tokio::spawn(async move {
                    if let Ok(c) = incoming.await {
                        c.closed().await;
                    }
                });
            }
        });
        addr
    }

    async fn try_connect(tls: &QuicTls, addr: SocketAddr) -> Result<()> {
        let ep = client_endpoint(tls)?;
        let conn =
            tokio::time::timeout(Duration::from_secs(5), ep.connect(addr, tls.server_name())?)
                .await
                .context("timeout")??;
        conn.close(0u32.into(), b"ok");
        Ok(())
    }

    #[tokio::test]
    async fn quic_aceita_ca_valida_por_ip_e_por_nome() {
        let p = pki();
        let addr = serve(p.leaf, p.key);
        let by_ip = QuicTls::Verified {
            roots: vec![p.ca.clone()],
            server_name: "127.0.0.1".into(),
        };
        try_connect(&by_ip, addr).await.unwrap();
        let by_name = QuicTls::Verified {
            roots: vec![p.ca],
            server_name: "farol.test".into(),
        };
        try_connect(&by_name, addr).await.unwrap();
    }

    #[tokio::test]
    async fn quic_recusa_ca_errada_nome_divergente_e_autoassinado() {
        let p = pki();
        let addr = serve(p.leaf, p.key);
        let other = pki();
        let wrong_ca = QuicTls::Verified {
            roots: vec![other.ca],
            server_name: "127.0.0.1".into(),
        };
        let err = try_connect(&wrong_ca, addr).await.unwrap_err();
        assert!(
            format!("{err:#}").to_lowercase().contains("cert"),
            "{err:#}"
        );

        let wrong_name = QuicTls::Verified {
            roots: vec![p.ca],
            server_name: "outro.nome".into(),
        };
        assert!(try_connect(&wrong_name, addr).await.is_err());

        // autoassinado de desenvolvimento nao passa sem --insecure
        let (certs, key) = self_signed(vec!["localhost".into()]).unwrap();
        let dev = serve(certs, key);
        let system = QuicTls::System {
            server_name: "localhost".into(),
        };
        // sem CA do sistema o proprio modo ja falha; com CA, o handshake falha
        assert!(try_connect(&system, dev).await.is_err());
        // o modo legado continua disponivel, explicitamente
        try_connect(&QuicTls::Insecure, dev).await.unwrap();
    }

    #[test]
    fn opcoes_escolhem_modo_e_nome() {
        let server: SocketAddr = "10.0.0.5:47800".parse().unwrap();
        let t = QuicTls::from_options(None, None, server, false).unwrap();
        assert!(matches!(&t, QuicTls::System { server_name } if server_name == "10.0.0.5"));
        let t = QuicTls::from_options(None, Some("farol.exemplo"), server, true).unwrap();
        assert!(matches!(t, QuicTls::Insecure));
        assert!(QuicTls::from_options(None, Some("nome invalido!"), server, false).is_err());
    }

    #[tokio::test]
    async fn pin_aceita_certificado_certo_e_recusa_outro() {
        let (certs, key) = self_signed(vec!["farol-p2p".into()]).unwrap();
        let pin = cert_sha256(&certs[0]);
        let ep = quinn::Endpoint::server(
            server_config(certs, key, b"teste").unwrap(),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let addr = ep.local_addr().unwrap();
        tokio::spawn(async move {
            while let Some(i) = ep.accept().await {
                tokio::spawn(async move {
                    if let Ok(c) = i.await {
                        c.closed().await;
                    }
                });
            }
        });
        let client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let ok = client
            .connect_with(
                pinned_client_config(pin, b"teste").unwrap(),
                addr,
                "farol-p2p",
            )
            .unwrap()
            .await;
        assert!(ok.is_ok(), "{ok:?}");
        let mut wrong = pin;
        wrong[0] ^= 1;
        let bad = client
            .connect_with(
                pinned_client_config(wrong, b"teste").unwrap(),
                addr,
                "farol-p2p",
            )
            .unwrap()
            .await;
        assert!(bad.is_err());
    }
}
