//! Caminho direto P2P com hole punching UDP coordenado pelo servidor.
//!
//! Fluxo (os dois lados ja tem a cifra E2E da sessao):
//! 1. Cada lado abre um socket UDP e anuncia o endereco local como candidato
//!    (`Connect`/`ConnectAccept`). O servidor devolve no `SessionReady` os
//!    candidatos do par e um [`PunchOffer`] com porta de encontro e token.
//! 2. Do mesmo socket, cada lado envia `FPH1 || sessao || token` ao ponto de
//!    encontro ([`Rendezvous`]); o servidor responde a cada um com o endereco
//!    publico observado dos dois lados (endereco refletido).
//! 3. Os dois lados disparam sondas seladas com a [`P2pKey`] da sessao para
//!    todos os candidatos ao mesmo tempo (abertura simultanea abre os NATs).
//!    O host responde com `ack` que carrega o SHA-256 do seu certificado QUIC
//!    efemero.
//! 4. No mesmo socket, o controlador abre QUIC para o host fixando esse
//!    certificado e prova a posse da chave E2E selando o exportador TLS da
//!    conexao (vincula o QUIC direto a sessao; um intermediario nao consegue
//!    repassar). Sem resposta no prazo, os dois seguem pelo relay.
//!
//! [`PunchOffer`]: farol_core::protocol::PunchOffer

use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket as StdUdpSocket};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use farol_core::crypto::session::P2pKey;
use farol_core::ids::SessionId;
use tokio::net::UdpSocket;
use tokio::time::Instant;

use crate::tls;

/// ALPN do QUIC direto entre controlador e host.
pub const P2P_ALPN: &[u8] = b"farol-p2p/1";
/// Nome TLS do QUIC direto (o certificado e fixado por hash, nao por nome).
const P2P_NAME: &str = "farol-p2p";

const HELLO_MAGIC: &[u8; 4] = b"FPH1";
const REPLY_MAGIC: &[u8; 4] = b"FPR1";
const HELLO_LEN: usize = 4 + 16 + 16;
const ENTRY_TTL: Duration = Duration::from_secs(120);
const MAX_ENTRIES: usize = 4096;
const MAX_CANDIDATES: usize = 16;
const PROBE_INTERVAL: Duration = Duration::from_millis(100);
const QUIC_SETUP: Duration = Duration::from_secs(4);
const BIND_LABEL: &[u8] = b"farol-p2p-bind-v1";

const PROBE: u8 = b'P';
const ACK: u8 = b'A';
const BIND: u8 = b'B';

// ------------------------------------------------------------ servidor

struct Entry {
    tokens: [[u8; 16]; 2],
    addrs: [Option<SocketAddr>; 2],
    created: std::time::Instant,
}

/// Ponto de encontro UDP do servidor: so responde a quem apresenta um token
/// valido de sessao (entregue pelo QUIC autenticado) e so devolve enderecos
/// dos dois participantes daquela sessao.
#[derive(Default)]
pub struct Rendezvous {
    entries: Mutex<HashMap<SessionId, Entry>>,
}

/// Papel no encontro: indice 0 = controlador, 1 = host.
pub const CONTROLLER: usize = 0;
/// Papel no encontro: indice 0 = controlador, 1 = host.
pub const HOST: usize = 1;

impl Rendezvous {
    /// Ponto de encontro vazio.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Registra a sessao e devolve os tokens `[controlador, host]`.
    pub fn register(&self, session: SessionId) -> Result<[[u8; 16]; 2]> {
        let mut tokens = [[0u8; 16]; 2];
        for t in &mut tokens {
            getrandom::fill(t).map_err(|_| anyhow!("sem entropia para token P2P"))?;
        }
        let mut map = self.entries.lock().map_err(|_| anyhow!("encontro P2P"))?;
        map.retain(|_, e| e.created.elapsed() <= ENTRY_TTL);
        if map.len() >= MAX_ENTRIES {
            bail!("encontro P2P cheio");
        }
        map.insert(
            session,
            Entry {
                tokens,
                addrs: [None, None],
                created: std::time::Instant::now(),
            },
        );
        Ok(tokens)
    }

    /// Esquece a sessao.
    pub fn remove(&self, session: &SessionId) {
        if let Ok(mut map) = self.entries.lock() {
            map.remove(session);
        }
    }

    /// Processa um datagrama recebido de `from`; devolve as respostas a enviar.
    pub fn handle(&self, pkt: &[u8], from: SocketAddr) -> Vec<(SocketAddr, Vec<u8>)> {
        if pkt.len() != HELLO_LEN || &pkt[..4] != HELLO_MAGIC {
            return Vec::new();
        }
        let session = SessionId::from_bytes(pkt[4..20].try_into().expect("16 bytes"));
        let token: [u8; 16] = pkt[20..36].try_into().expect("16 bytes");
        let Ok(mut map) = self.entries.lock() else {
            return Vec::new();
        };
        let Some(entry) = map.get_mut(&session) else {
            return Vec::new();
        };
        if entry.created.elapsed() > ENTRY_TTL {
            map.remove(&session);
            return Vec::new();
        }
        let Some(role) = entry.tokens.iter().position(|t| *t == token) else {
            return Vec::new();
        };
        entry.addrs[role] = Some(from);
        let other = 1 - role;
        let mut out = vec![(from, reply(&session, &token, from, entry.addrs[other]))];
        if let Some(peer) = entry.addrs[other] {
            out.push((
                peer,
                reply(&session, &entry.tokens[other], peer, Some(from)),
            ));
        }
        out
    }

    /// Atende o socket UDP de encontro ate o processo terminar.
    pub async fn serve(self: Arc<Self>, sock: UdpSocket) {
        let mut buf = [0u8; 256];
        loop {
            let (n, from) = match sock.recv_from(&mut buf).await {
                Ok(x) => x,
                // Windows devolve WSAECONNRESET apos ICMP "porta inalcancavel"
                Err(err) => {
                    tracing::debug!(%err, "encontro p2p: recv");
                    continue;
                }
            };
            for (to, pkt) in self.handle(&buf[..n], from) {
                let _ = sock.send_to(&pkt, to).await;
            }
        }
    }
}

fn hello(session: &SessionId, token: &[u8; 16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HELLO_LEN);
    out.extend_from_slice(HELLO_MAGIC);
    out.extend_from_slice(session.as_bytes());
    out.extend_from_slice(token);
    out
}

fn reply(
    session: &SessionId,
    token: &[u8; 16],
    me: SocketAddr,
    peer: Option<SocketAddr>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(HELLO_LEN + 64);
    out.extend_from_slice(REPLY_MAGIC);
    out.extend_from_slice(session.as_bytes());
    out.extend_from_slice(token);
    out.extend_from_slice(me.to_string().as_bytes());
    out.push(b'\n');
    if let Some(p) = peer {
        out.extend_from_slice(p.to_string().as_bytes());
    }
    out
}

fn parse_reply(
    pkt: &[u8],
    session: &SessionId,
    token: &[u8; 16],
) -> Option<(SocketAddr, Option<SocketAddr>)> {
    if pkt.len() <= HELLO_LEN
        || &pkt[..4] != REPLY_MAGIC
        || &pkt[4..20] != session.as_bytes()
        || &pkt[20..36] != token
    {
        return None;
    }
    let text = std::str::from_utf8(&pkt[HELLO_LEN..]).ok()?;
    let (me, peer) = text.split_once('\n')?;
    let me = me.parse().ok()?;
    let peer = if peer.is_empty() {
        None
    } else {
        Some(peer.parse().ok()?)
    };
    Some((me, peer))
}

// ------------------------------------------------------------ pares

/// Parametros de uma tentativa de caminho direto.
#[derive(Debug, Clone)]
pub struct PunchConfig {
    /// Sessao (vincula o exportador TLS).
    pub session: SessionId,
    /// Ponto de encontro do servidor e token deste lado (se houver).
    pub rendezvous: Option<(SocketAddr, [u8; 16])>,
    /// Candidatos anunciados pelo par (enderecos locais).
    pub peer_candidates: Vec<SocketAddr>,
    /// Prazo da fase de sondas.
    pub timeout: Duration,
}

/// O que se descobriu na tentativa.
#[derive(Debug, Clone, Default)]
pub struct PunchReport {
    /// Endereco publico deste lado visto pelo servidor.
    pub reflexive: Option<SocketAddr>,
    /// Endereco publico do par visto pelo servidor.
    pub peer_reflexive: Option<SocketAddr>,
}

/// Caminho direto estabelecido.
pub struct Direct {
    /// Conexao QUIC direta (mesmo formato de envelopes do relay).
    pub connection: quinn::Connection,
    /// Endereco do par.
    pub remote: SocketAddr,
    /// Enderecos observados pelo ponto de encontro.
    pub report: PunchReport,
    _endpoint: quinn::Endpoint,
}

/// Abre o socket UDP do caminho direto (IPv4, porta efemera).
pub async fn bind() -> Result<UdpSocket> {
    UdpSocket::bind("0.0.0.0:0")
        .await
        .context("nao foi possivel abrir socket UDP do P2P")
}

/// Candidato local: IP da interface que sai para o servidor + porta do socket.
pub fn local_candidates(sock: &UdpSocket, server: SocketAddr) -> Vec<String> {
    let Ok(port) = sock.local_addr().map(|a| a.port()) else {
        return Vec::new();
    };
    let ip = StdUdpSocket::bind("0.0.0.0:0").and_then(|s| {
        s.connect(server)?;
        s.local_addr()
    });
    match ip {
        Ok(a) if !a.ip().is_unspecified() => vec![SocketAddr::new(a.ip(), port).to_string()],
        _ => Vec::new(),
    }
}

/// Converte candidatos anunciados, descartando invalidos/inuteis.
pub fn parse_candidates(list: &[String]) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for c in list {
        if let Ok(a) = c.parse::<SocketAddr>()
            && a.is_ipv4()
            && !a.ip().is_unspecified()
            && a.port() != 0
            && !out.contains(&a)
        {
            out.push(a);
        }
        if out.len() >= MAX_CANDIDATES {
            break;
        }
    }
    out
}

enum Role {
    Controller,
    Host { pin: [u8; 32] },
}

fn push_candidate(list: &mut Vec<SocketAddr>, a: SocketAddr) {
    if a.is_ipv4() && !list.contains(&a) && list.len() < MAX_CANDIDATES {
        list.push(a);
    }
}

/// Fase de sondas. Devolve o endereco do par, o pin (so no controlador) e o
/// relatorio do encontro.
async fn punch(
    sock: &UdpSocket,
    cfg: &PunchConfig,
    key: &P2pKey,
    role: &Role,
) -> Result<(SocketAddr, Option<[u8; 32]>, PunchReport)> {
    let mut challenge = [0u8; 16];
    getrandom::fill(&mut challenge).map_err(|_| anyhow!("sem entropia"))?;
    let mut probe_pt = vec![PROBE];
    probe_pt.extend_from_slice(&challenge);

    let mut cands = Vec::new();
    for a in &cfg.peer_candidates {
        push_candidate(&mut cands, *a);
    }
    let mut report = PunchReport::default();
    let deadline = Instant::now() + cfg.timeout;
    let mut tick = tokio::time::interval(PROBE_INTERVAL);
    let mut buf = [0u8; 1500];
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => {
                bail!(
                    "sem caminho direto em {:?} (candidatos tentados: {})",
                    cfg.timeout,
                    cands.len()
                );
            }
            _ = tick.tick() => {
                if let Some((rv, token)) = &cfg.rendezvous {
                    let _ = sock.send_to(&hello(&cfg.session, token), rv).await;
                }
                let probe = key.seal(&probe_pt)?;
                for c in &cands {
                    let _ = sock.send_to(&probe, c).await;
                }
            }
            r = sock.recv_from(&mut buf) => {
                // erros (ex.: WSAECONNRESET por ICMP) nao encerram a tentativa
                let Ok((n, from)) = r else { continue };
                let pkt = &buf[..n];
                if let Some((rv, token)) = &cfg.rendezvous
                    && from == *rv
                {
                    if let Some((me, peer)) = parse_reply(pkt, &cfg.session, token) {
                        report.reflexive = Some(me);
                        if let Some(p) = peer {
                            report.peer_reflexive = Some(p);
                            push_candidate(&mut cands, p);
                        }
                    }
                    continue;
                }
                let Ok(pt) = key.open(pkt) else { continue };
                match (pt.first().copied(), role) {
                    (Some(PROBE), _) if pt.len() == 17 => {
                        let pin = match role {
                            Role::Host { pin } => *pin,
                            Role::Controller => [0u8; 32],
                        };
                        let mut ack = vec![ACK];
                        ack.extend_from_slice(&pt[1..17]);
                        ack.extend_from_slice(&pin);
                        let ack = key.seal(&ack)?;
                        push_candidate(&mut cands, from);
                        match role {
                            Role::Host { .. } => {
                                // o socket vira QUIC a seguir: rajada curta contra perda
                                for _ in 0..3 {
                                    let _ = sock.send_to(&ack, from).await;
                                }
                                return Ok((from, None, report));
                            }
                            Role::Controller => {
                                let _ = sock.send_to(&ack, from).await;
                            }
                        }
                    }
                    (Some(ACK), Role::Controller) if pt.len() == 49 && pt[1..17] == challenge => {
                        let pin: [u8; 32] = pt[17..49].try_into().expect("32 bytes");
                        if pin == [0u8; 32] {
                            continue;
                        }
                        return Ok((from, Some(pin), report));
                    }
                    (Some(ACK), Role::Host { .. }) if pt.len() == 49 && pt[1..17] == challenge => {
                        // o controlador nos ve; a sonda dele chega em seguida
                        push_candidate(&mut cands, from);
                    }
                    _ => {}
                }
            }
        }
    }
}

fn exporter(conn: &quinn::Connection, session: &SessionId) -> Result<[u8; 32]> {
    let mut out = [0u8; 32];
    conn.export_keying_material(&mut out, BIND_LABEL, session.as_bytes())
        .map_err(|_| anyhow!("exportador TLS indisponivel"))?;
    Ok(out)
}

fn into_endpoint(sock: UdpSocket, server: Option<quinn::ServerConfig>) -> Result<quinn::Endpoint> {
    let std_sock = sock.into_std().context("socket P2P")?;
    quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        server,
        std_sock,
        Arc::new(quinn::TokioRuntime),
    )
    .context("endpoint QUIC do P2P")
}

/// Lado controlador: sonda, abre QUIC direto fixando o certificado do host e
/// vincula a conexao a chave E2E.
pub async fn connect_controller(sock: UdpSocket, cfg: PunchConfig, key: P2pKey) -> Result<Direct> {
    let (addr, pin, report) = punch(&sock, &cfg, &key, &Role::Controller).await?;
    let pin = pin.ok_or_else(|| anyhow!("ack do host sem certificado"))?;
    let endpoint = into_endpoint(sock, None)?;
    let client_cfg = tls::pinned_client_config(pin, P2P_ALPN)?;
    let conn = tokio::time::timeout(QUIC_SETUP, async {
        endpoint
            .connect_with(client_cfg, addr, P2P_NAME)
            .context("QUIC direto")?
            .await
            .context("handshake QUIC direto")
    })
    .await
    .context("timeout no QUIC direto")??;

    let bind = async {
        let mut msg = vec![BIND];
        msg.extend_from_slice(&exporter(&conn, &cfg.session)?);
        let (mut send, mut recv) = conn.open_bi().await?;
        send.write_all(&key.seal(&msg)?).await?;
        send.finish()?;
        let answer = recv.read_to_end(128).await?;
        let ok = key
            .open(&answer)
            .map_err(|_| anyhow!("resposta de vinculo invalida"))?;
        if ok != b"ok" {
            bail!("host recusou o vinculo P2P");
        }
        Ok::<_, anyhow::Error>(())
    };
    tokio::time::timeout(QUIC_SETUP, bind)
        .await
        .context("timeout no vinculo P2P")??;
    Ok(Direct {
        connection: conn,
        remote: addr,
        report,
        _endpoint: endpoint,
    })
}

async fn host_verify_bind(
    conn: &quinn::Connection,
    session: &SessionId,
    key: &P2pKey,
    deadline: Instant,
) -> Result<()> {
    let (mut send, mut recv) = tokio::time::timeout_at(deadline, conn.accept_bi())
        .await
        .context("timeout aguardando vinculo")??;
    let data = tokio::time::timeout_at(deadline, recv.read_to_end(256))
        .await
        .context("timeout lendo vinculo")??;
    let pt = key
        .open(&data)
        .map_err(|_| anyhow!("vinculo P2P com chave de outra sessao"))?;
    let expected = exporter(conn, session)?;
    if pt.len() != 33 || pt[0] != BIND || pt[1..] != expected {
        bail!("vinculo P2P nao confere com o TLS desta conexao");
    }
    send.write_all(&key.seal(b"ok")?).await?;
    send.finish()?;
    Ok(())
}

/// Lado host: sonda, vira servidor QUIC com certificado efemero no mesmo
/// socket e so aceita o controlador que prova a chave E2E da sessao.
pub async fn accept_host(sock: UdpSocket, cfg: PunchConfig, key: P2pKey) -> Result<Direct> {
    let (certs, cert_key) = tls::self_signed(vec![P2P_NAME.into()])?;
    let pin = tls::cert_sha256(&certs[0]);
    let (_, _, report) = punch(&sock, &cfg, &key, &Role::Host { pin }).await?;
    let mut server_cfg = tls::server_config(certs, cert_key, P2P_ALPN)?;
    server_cfg.transport_config(Arc::new(tls::p2p_transport()));
    let endpoint = into_endpoint(sock, Some(server_cfg))?;
    let deadline = Instant::now() + QUIC_SETUP;
    loop {
        let incoming = tokio::time::timeout_at(deadline, endpoint.accept())
            .await
            .map_err(|_| anyhow!("controlador nao abriu o QUIC direto"))?
            .ok_or_else(|| anyhow!("endpoint P2P encerrado"))?;
        let Ok(Ok(conn)) = tokio::time::timeout_at(deadline, incoming).await else {
            continue;
        };
        match host_verify_bind(&conn, &cfg.session, &key, deadline).await {
            Ok(()) => {
                let remote = conn.remote_address();
                return Ok(Direct {
                    connection: conn,
                    remote,
                    report,
                    _endpoint: endpoint,
                });
            }
            Err(err) => {
                tracing::warn!(%err, remote = %conn.remote_address(), "p2p: vinculo recusado");
                conn.close(1u32.into(), b"vinculo");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use farol_core::crypto::session::EphemeralKeyPair;

    fn keys(session: &SessionId) -> (P2pKey, P2pKey) {
        let ctrl = EphemeralKeyPair::generate().unwrap();
        let host = EphemeralKeyPair::generate().unwrap();
        let (ct, hs) = host
            .encapsulate_ml_kem(&ctrl.ml_kem_public_bytes())
            .unwrap();
        let cs = ctrl.decapsulate_ml_kem(&ct).unwrap();
        (
            ctrl.derive_cipher_hybrid(&host.public_bytes(), &cs, session, true)
                .p2p_key(),
            host.derive_cipher_hybrid(&ctrl.public_bytes(), &hs, session, false)
                .p2p_key(),
        )
    }

    #[test]
    fn encontro_troca_enderecos_e_ignora_token_errado() {
        let rv = Rendezvous::new();
        let s = SessionId::new_v4();
        let [tc, th] = rv.register(s).unwrap();
        let a: SocketAddr = "203.0.113.1:4000".parse().unwrap();
        let b: SocketAddr = "198.51.100.2:5000".parse().unwrap();

        // token desconhecido, sessao desconhecida e lixo: silencio (sem amplificacao)
        assert!(rv.handle(&hello(&s, &[7u8; 16]), a).is_empty());
        assert!(rv.handle(&hello(&SessionId::new_v4(), &tc), a).is_empty());
        assert!(rv.handle(b"lixo", a).is_empty());

        let out = rv.handle(&hello(&s, &tc), a);
        assert_eq!(out.len(), 1);
        assert_eq!(parse_reply(&out[0].1, &s, &tc), Some((a, None)));

        let out = rv.handle(&hello(&s, &th), b);
        assert_eq!(out.len(), 2, "segundo lado avisa os dois");
        assert_eq!(out[0].0, b);
        assert_eq!(parse_reply(&out[0].1, &s, &th), Some((b, Some(a))));
        assert_eq!(out[1].0, a);
        assert_eq!(parse_reply(&out[1].1, &s, &tc), Some((a, Some(b))));
        // resposta de um lado nao vale com o token do outro
        assert_eq!(parse_reply(&out[1].1, &s, &th), None);

        rv.remove(&s);
        assert!(rv.handle(&hello(&s, &tc), a).is_empty());
    }

    #[test]
    fn candidatos_filtram_invalidos() {
        let c = parse_candidates(&[
            "0.0.0.0:5000".into(),
            "127.0.0.1:0".into(),
            "nao-e-endereco".into(),
            "[::1]:5000".into(),
            "192.168.0.10:5000".into(),
            "192.168.0.10:5000".into(),
        ]);
        assert_eq!(c, vec!["192.168.0.10:5000".parse().unwrap()]);
    }

    async fn rendezvous() -> (SocketAddr, Arc<Rendezvous>) {
        let rv = Rendezvous::new();
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(rv.clone().serve(sock));
        (addr, rv)
    }

    /// So o encontro do servidor informa os enderecos (sem candidatos locais):
    /// e o hole punching coordenado propriamente dito.
    #[tokio::test]
    async fn hole_punching_coordenado_estabelece_quic_direto() {
        let (rv_addr, rv) = rendezvous().await;
        let s = SessionId::new_v4();
        let [tc, th] = rv.register(s).unwrap();
        let (kc, kh) = keys(&s);
        let cfg = |token| PunchConfig {
            session: s,
            rendezvous: Some((rv_addr, token)),
            peer_candidates: Vec::new(),
            timeout: Duration::from_secs(3),
        };
        let host_sock = bind().await.unwrap();
        let ctrl_sock = bind().await.unwrap();
        let host_port = host_sock.local_addr().unwrap().port();
        let host = tokio::spawn(accept_host(host_sock, cfg(th), kh));
        let ctrl = connect_controller(ctrl_sock, cfg(tc), kc).await.unwrap();
        let host = host.await.unwrap().unwrap();

        assert_eq!(ctrl.remote.port(), host_port);
        assert!(ctrl.report.reflexive.is_some());
        assert_eq!(
            ctrl.report.peer_reflexive.map(|a| a.port()),
            Some(host_port)
        );

        // dados fluem pelo QUIC direto nos dois sentidos
        let (mut s1, mut r1) = ctrl.connection.open_bi().await.unwrap();
        s1.write_all(b"ola direto").await.unwrap();
        s1.finish().unwrap();
        let (mut s2, mut r2) = host.connection.accept_bi().await.unwrap();
        assert_eq!(r2.read_to_end(64).await.unwrap(), b"ola direto");
        s2.write_all(b"eco").await.unwrap();
        s2.finish().unwrap();
        assert_eq!(r1.read_to_end(64).await.unwrap(), b"eco");
    }

    /// Mesma rede: os candidatos locais bastam, sem ponto de encontro.
    #[tokio::test]
    async fn candidatos_locais_sem_encontro() {
        let s = SessionId::new_v4();
        let (kc, kh) = keys(&s);
        let host_sock = bind().await.unwrap();
        let ctrl_sock = bind().await.unwrap();
        let server: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let hc = parse_candidates(&local_candidates(&host_sock, server));
        let cc = parse_candidates(&local_candidates(&ctrl_sock, server));
        assert_eq!(hc.len(), 1);
        let mk = |peer| PunchConfig {
            session: s,
            rendezvous: None,
            peer_candidates: peer,
            timeout: Duration::from_secs(3),
        };
        let host = tokio::spawn(accept_host(host_sock, mk(cc), kh));
        let ctrl = connect_controller(ctrl_sock, mk(hc), kc).await.unwrap();
        assert!(ctrl.report.reflexive.is_none());
        host.await.unwrap().unwrap();
    }

    /// Sem o par (host nao participa ou bloqueado): falha no prazo -> relay.
    #[tokio::test]
    async fn sem_par_falha_no_prazo() {
        let (rv_addr, rv) = rendezvous().await;
        let s = SessionId::new_v4();
        let [tc, _] = rv.register(s).unwrap();
        let (kc, _) = keys(&s);
        let started = std::time::Instant::now();
        let err = connect_controller(
            bind().await.unwrap(),
            PunchConfig {
                session: s,
                rendezvous: Some((rv_addr, tc)),
                peer_candidates: Vec::new(),
                timeout: Duration::from_millis(500),
            },
            kc,
        )
        .await
        .err()
        .expect("deve falhar");
        assert!(format!("{err:#}").contains("sem caminho direto"), "{err:#}");
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    /// Chave de outra sessao: sondas nao abrem, nada e estabelecido.
    #[tokio::test]
    async fn chave_errada_nao_estabelece() {
        let (rv_addr, rv) = rendezvous().await;
        let s = SessionId::new_v4();
        let [tc, th] = rv.register(s).unwrap();
        let (kc, _) = keys(&s);
        let (_, kh_outra) = keys(&SessionId::new_v4());
        let cfg = |token| PunchConfig {
            session: s,
            rendezvous: Some((rv_addr, token)),
            peer_candidates: Vec::new(),
            timeout: Duration::from_millis(800),
        };
        let host = tokio::spawn(accept_host(bind().await.unwrap(), cfg(th), kh_outra));
        assert!(
            connect_controller(bind().await.unwrap(), cfg(tc), kc)
                .await
                .is_err()
        );
        assert!(host.await.unwrap().is_err());
    }
}
