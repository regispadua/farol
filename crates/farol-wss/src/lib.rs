#![forbid(unsafe_code)]
#![warn(missing_docs)]
//! Fallback WSS do Farol (Fase 5).
//!
//! Quando UDP/QUIC esta bloqueado (redes corporativas, hoteis), o cliente e o
//! agente levam os **mesmos datagramas QUIC** dentro de mensagens binarias de
//! WebSocket sobre TLS na porta 443. O servidor desembrulha cada mensagem e a
//! entrega ao seu proprio endpoint QUIC como datagrama UDP local.
//!
//! Por isso nada muda acima do transporte: registro assinado, TOFU, handshake
//! hibrido X25519 + ML-KEM-768, cifra E2E da sessao, permissoes e auditoria
//! continuam iguais. O TLS externo serve para atravessar firewall/proxy; a
//! autenticacao do servidor continua sendo a do QUIC interno (HelloAck assinado
//! + TOFU) e o conteudo da sessao continua cifrado ponta a ponta.

use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use futures_util::{SinkExt, StreamExt};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};

/// Porta padrao do fallback WSS.
pub const DEFAULT_WSS_PORT: u16 = 443;
/// Caminho HTTP do upgrade WebSocket.
pub const WS_PATH: &str = "/farol";
/// Maior datagrama aceito no tunel (limite de UDP).
pub const MAX_DATAGRAM: usize = 65_535;
/// Tempo maximo para TCP + TLS + upgrade WebSocket.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Como a conexao com o servidor foi estabelecida.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// QUIC direto em UDP.
    Quic,
    /// QUIC tunelado em WSS (fallback).
    Wss(SocketAddr),
}

impl std::fmt::Display for Transport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Transport::Quic => f.write_str("quic direto"),
            Transport::Wss(addr) => write!(f, "wss fallback ({addr})"),
        }
    }
}

/// Le `host`, `host:porta`, `[ipv6]` ou `[ipv6]:porta`; sem porta usa 443.
pub fn parse_wss_target(text: &str) -> Result<SocketAddr> {
    let text = text
        .trim()
        .trim_start_matches("wss://")
        .trim_end_matches(WS_PATH)
        .trim_end_matches('/');
    if text.is_empty() {
        bail!("endereco WSS vazio");
    }
    if let Ok(addr) = text.parse::<SocketAddr>() {
        return Ok(addr);
    }
    let with_port = if text.starts_with('[') && text.ends_with(']') {
        format!("{text}:{DEFAULT_WSS_PORT}")
    } else if text.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{text}]:{DEFAULT_WSS_PORT}")
    } else if text.contains(':') {
        text.to_string()
    } else {
        format!("{text}:{DEFAULT_WSS_PORT}")
    };
    with_port
        .to_socket_addrs()
        .with_context(|| format!("endereco WSS invalido: {text}"))?
        .next()
        .with_context(|| format!("endereco WSS sem IP: {text}"))
}

// ---------------------------------------------------------------- servidor

/// Configuracao TLS do lado servidor a partir de certificado e chave.
pub fn server_tls_config(
    certs: Vec<CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
) -> Result<Arc<rustls::ServerConfig>> {
    let mut cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("configuracao TLS do WSS invalida")?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Aceita conexoes WSS em `listener` e tunela cada uma ate `quic_target`.
/// Roda ate o listener falhar.
pub async fn serve(
    listener: TcpListener,
    tls: Arc<rustls::ServerConfig>,
    quic_target: SocketAddr,
) -> Result<()> {
    let acceptor = tokio_rustls::TlsAcceptor::from(tls);
    loop {
        let (tcp, peer) = listener.accept().await.context("accept WSS falhou")?;
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            match handle_server_conn(acceptor, tcp, quic_target).await {
                Ok(()) => tracing::debug!(%peer, "tunel WSS encerrado"),
                Err(err) => tracing::warn!(%peer, %err, "tunel WSS falhou"),
            }
        });
    }
}

async fn handle_server_conn(
    acceptor: tokio_rustls::TlsAcceptor,
    tcp: TcpStream,
    quic_target: SocketAddr,
) -> Result<()> {
    tcp.set_nodelay(true).ok();
    let ws = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let tls = acceptor.accept(tcp).await.context("handshake TLS do WSS")?;
        let check_path =
            |req: &Request, resp: Response| -> std::result::Result<Response, ErrorResponse> {
                if req.uri().path() == WS_PATH {
                    Ok(resp)
                } else {
                    let mut err = ErrorResponse::new(Some("caminho desconhecido".into()));
                    *err.status_mut() = tokio_tungstenite::tungstenite::http::StatusCode::NOT_FOUND;
                    Err(err)
                }
            };
        tokio_tungstenite::accept_hdr_async(tls, check_path)
            .await
            .context("upgrade WebSocket")
    })
    .await
    .context("timeout no handshake WSS")??;

    let bind: SocketAddr = if quic_target.is_ipv4() {
        "0.0.0.0:0".parse()?
    } else {
        "[::]:0".parse()?
    };
    let udp = UdpSocket::bind(bind).await.context("socket UDP do tunel")?;
    udp.connect(quic_target).await?;
    tracing::info!(local = %udp.local_addr()?, %quic_target, "tunel WSS aberto");

    let (mut sink, mut stream) = ws.split();
    let mut buf = vec![0u8; MAX_DATAGRAM];
    loop {
        tokio::select! {
            msg = stream.next() => match msg {
                Some(Ok(Message::Binary(data))) => {
                    if data.len() <= MAX_DATAGRAM {
                        udp.send(&data).await?;
                    }
                }
                Some(Ok(Message::Close(_))) | None => return Ok(()),
                Some(Ok(_)) => {}
                Some(Err(err)) if is_disconnect(&err) => return Ok(()),
                Some(Err(err)) => return Err(err.into()),
            },
            n = udp.recv(&mut buf) => {
                let n = n?;
                sink.send(Message::binary(buf[..n].to_vec())).await?;
            }
        }
    }
}

/// Queda do par sem fechamento educado (processo encerrado, rede caiu):
/// fim normal do tunel, nao erro.
fn is_disconnect(err: &tokio_tungstenite::tungstenite::Error) -> bool {
    use tokio_tungstenite::tungstenite::Error as WsError;
    use tokio_tungstenite::tungstenite::error::ProtocolError;
    match err {
        WsError::ConnectionClosed | WsError::AlreadyClosed => true,
        WsError::Protocol(ProtocolError::ResetWithoutClosingHandshake) => true,
        WsError::Io(io) => matches!(
            io.kind(),
            std::io::ErrorKind::UnexpectedEof
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::BrokenPipe
        ),
        _ => false,
    }
}

// ------------------------------------------------------------------ cliente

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

/// Abre o WSS ate `target` e devolve um endereco UDP local (127.0.0.1) que
/// encaminha datagramas pelo tunel. Aponte o endpoint QUIC para ele.
pub async fn start_client_bridge(target: SocketAddr, insecure: bool) -> Result<SocketAddr> {
    if !insecure {
        bail!("verificacao de certificado do WSS ainda nao implementada; use --insecure em dev");
    }
    let mut crypto = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SkipServerVerification))
        .with_no_client_auth();
    crypto.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(crypto));

    let ws = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let tcp = TcpStream::connect(target)
            .await
            .with_context(|| format!("TCP ate {target} falhou"))?;
        tcp.set_nodelay(true).ok();
        let name = ServerName::try_from("localhost").expect("nome fixo valido");
        let tls = connector
            .connect(name, tcp)
            .await
            .context("handshake TLS do WSS")?;
        let (ws, _) = tokio_tungstenite::client_async(format!("wss://localhost{WS_PATH}"), tls)
            .await
            .context("upgrade WebSocket")?;
        anyhow::Ok(ws)
    })
    .await
    .context("timeout no handshake WSS")??;

    let udp = UdpSocket::bind("127.0.0.1:0")
        .await
        .context("socket UDP local da ponte WSS")?;
    let local = udp.local_addr()?;
    tokio::spawn(async move {
        let (mut sink, mut stream) = ws.split();
        let mut buf = vec![0u8; MAX_DATAGRAM];
        let mut quic_peer: Option<SocketAddr> = None;
        loop {
            tokio::select! {
                r = udp.recv_from(&mut buf) => match r {
                    Ok((n, from)) => {
                        quic_peer = Some(from);
                        if sink.send(Message::binary(buf[..n].to_vec())).await.is_err() {
                            break;
                        }
                    }
                    Err(err) => {
                        // Windows devolve ConnectionReset em UDP apos ICMP; nao e fatal.
                        tracing::debug!(%err, "ponte WSS: recv_from");
                    }
                },
                msg = stream.next() => match msg {
                    Some(Ok(Message::Binary(data))) => {
                        if let Some(peer) = quic_peer {
                            let _ = udp.send_to(&data, peer).await;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    Some(Ok(_)) => {}
                },
            }
        }
        tracing::debug!("ponte WSS encerrada");
    });
    Ok(local)
}

/// Tenta QUIC direto em `server`; se nao houver resposta em `quic_timeout`
/// (UDP bloqueado) e `wss` estiver configurado, repete o mesmo QUIC pelo
/// tunel WSS. `force_wss` pula a tentativa direta.
pub async fn connect_with_fallback(
    endpoint: &quinn::Endpoint,
    server: SocketAddr,
    wss: Option<SocketAddr>,
    force_wss: bool,
    quic_timeout: Duration,
    insecure: bool,
) -> Result<(quinn::Connection, Transport)> {
    let mut direct_err = None;
    if !force_wss {
        let attempt = async {
            endpoint
                .connect(server, "localhost")
                .context("falha ao iniciar conexao QUIC")?
                .await
                .context("falha ao concluir handshake QUIC")
        };
        match tokio::time::timeout(quic_timeout, attempt).await {
            Ok(Ok(conn)) => return Ok((conn, Transport::Quic)),
            Ok(Err(err)) => direct_err = Some(format!("{err:#}")),
            Err(_) => direct_err = Some(format!("sem resposta QUIC em {quic_timeout:?}")),
        }
    }
    let Some(target) = wss else {
        bail!(
            "QUIC direto indisponivel ({}) e nenhum --wss configurado",
            direct_err.unwrap_or_default()
        );
    };
    if let Some(err) = &direct_err {
        tracing::warn!(%server, %err, %target, "QUIC direto falhou; usando fallback WSS");
    }
    let local = start_client_bridge(target, insecure).await?;
    let conn = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        endpoint
            .connect(local, "localhost")
            .context("falha ao iniciar QUIC pelo WSS")?
            .await
            .context("falha no handshake QUIC pelo WSS")
    })
    .await
    .context("timeout no QUIC pelo WSS")??;
    Ok((conn, Transport::Wss(target)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn install_provider() {
        rustls::crypto::ring::default_provider()
            .install_default()
            .ok();
    }

    fn test_tls() -> Arc<rustls::ServerConfig> {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
        server_tls_config(vec![CertificateDer::from(cert.cert)], key.into()).unwrap()
    }

    #[test]
    fn alvo_wss_usa_443_por_padrao() {
        assert_eq!(
            parse_wss_target("127.0.0.1").unwrap(),
            "127.0.0.1:443".parse().unwrap()
        );
        assert_eq!(
            parse_wss_target("127.0.0.1:8443").unwrap(),
            "127.0.0.1:8443".parse().unwrap()
        );
        assert_eq!(
            parse_wss_target("wss://127.0.0.1/farol").unwrap(),
            "127.0.0.1:443".parse().unwrap()
        );
        assert_eq!(
            parse_wss_target("[::1]").unwrap(),
            "[::1]:443".parse().unwrap()
        );
        assert_eq!(
            parse_wss_target("::1").unwrap(),
            "[::1]:443".parse().unwrap()
        );
        assert_eq!(parse_wss_target("localhost").unwrap().port(), 443);
        assert!(parse_wss_target("").is_err());
        assert_eq!(DEFAULT_WSS_PORT, 443);
    }

    #[tokio::test]
    async fn tunel_leva_datagramas_ida_e_volta() {
        install_provider();
        // "servidor QUIC" falso: eco UDP
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; MAX_DATAGRAM];
            while let Ok((n, from)) = echo.recv_from(&mut buf).await {
                let _ = echo.send_to(&buf[..n], from).await;
            }
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let wss_addr = listener.local_addr().unwrap();
        tokio::spawn(serve(listener, test_tls(), echo_addr));

        let bridge = start_client_bridge(wss_addr, true).await.unwrap();
        let app = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = vec![0u8; MAX_DATAGRAM];
        for payload in [b"datagrama-1".to_vec(), vec![7u8; 1350]] {
            app.send_to(&payload, bridge).await.unwrap();
            let (n, _) = tokio::time::timeout(Duration::from_secs(5), app.recv_from(&mut buf))
                .await
                .expect("eco pelo tunel")
                .unwrap();
            assert_eq!(&buf[..n], &payload[..]);
        }
    }

    #[tokio::test]
    async fn caminho_errado_e_recusado() {
        install_provider();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let wss_addr = listener.local_addr().unwrap();
        tokio::spawn(serve(listener, test_tls(), "127.0.0.1:9".parse().unwrap()));

        let mut crypto = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipServerVerification))
            .with_no_client_auth();
        crypto.alpn_protocols = vec![b"http/1.1".to_vec()];
        let tcp = TcpStream::connect(wss_addr).await.unwrap();
        let tls = tokio_rustls::TlsConnector::from(Arc::new(crypto))
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        let result = tokio_tungstenite::client_async("wss://localhost/outro", tls).await;
        assert!(result.is_err(), "upgrade fora de {WS_PATH} deve falhar");
    }

    #[tokio::test]
    async fn sem_wss_e_quic_bloqueado_falha_com_mensagem_clara() {
        install_provider();
        let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        // porta UDP sem ninguem escutando simula QUIC bloqueado
        let blocked = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let blocked_addr = blocked.local_addr().unwrap();
        let err = connect_with_fallback(
            &endpoint,
            blocked_addr,
            None,
            false,
            Duration::from_millis(300),
            true,
        )
        .await
        .unwrap_err();
        assert!(format!("{err:#}").contains("nenhum --wss"), "{err:#}");
    }

    #[tokio::test]
    async fn wss_exige_insecure_enquanto_nao_ha_verificacao() {
        install_provider();
        let err = start_client_bridge("127.0.0.1:1".parse().unwrap(), false)
            .await
            .unwrap_err();
        assert!(format!("{err}").contains("--insecure"));
    }
}
