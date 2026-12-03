//! Wake-on-LAN: MAC, magic packet e politica de destino (sem I/O).
//!
//! Magic packet: 6 bytes `0xFF` seguidos de 16 repeticoes do MAC (102 bytes),
//! opcionalmente seguidos de uma senha SecureOn de 4 ou 6 bytes. O envio (UDP,
//! normalmente broadcast na porta 9) fica em `farol-net::wol`.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;

use crate::error::{Error, Result};

/// Tamanho do magic packet sem SecureOn.
pub const MAGIC_PACKET_LEN: usize = 102;
/// Destino padrao: broadcast limitado, porta 9 (discard).
pub const DEFAULT_TARGET: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), 9);

/// Endereco MAC (EUI-48).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MacAddr(pub [u8; 6]);

impl FromStr for MacAddr {
    type Err = Error;

    /// Aceita `AA:BB:CC:DD:EE:FF`, `AA-BB-...` ou `AABBCCDDEEFF`.
    fn from_str(s: &str) -> Result<Self> {
        let hex: String = s
            .trim()
            .chars()
            .filter(|c| *c != ':' && *c != '-')
            .collect();
        if hex.len() != 12 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(Error::Malformed(format!("MAC invalido: {s}")));
        }
        let mut out = [0u8; 6];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
                .map_err(|_| Error::Malformed(format!("MAC invalido: {s}")))?;
        }
        if out == [0; 6] || out == [0xff; 6] || out[0] & 1 == 1 {
            return Err(Error::Malformed(format!(
                "MAC {s} nao e de uma interface (nulo, broadcast ou multicast)"
            )));
        }
        Ok(Self(out))
    }
}

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let m = self.0;
        write!(
            f,
            "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
            m[0], m[1], m[2], m[3], m[4], m[5]
        )
    }
}

/// Monta o magic packet (com SecureOn opcional de 4 ou 6 bytes).
pub fn magic_packet(mac: MacAddr, secure_on: Option<&[u8]>) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(MAGIC_PACKET_LEN + 6);
    out.extend_from_slice(&[0xff; 6]);
    for _ in 0..16 {
        out.extend_from_slice(&mac.0);
    }
    if let Some(pw) = secure_on {
        if pw.len() != 4 && pw.len() != 6 {
            return Err(Error::Malformed("SecureOn deve ter 4 ou 6 bytes".into()));
        }
        out.extend_from_slice(pw);
    }
    Ok(out)
}

/// Confere se um pacote e magic packet para `mac` (receptores e testes).
pub fn is_magic_packet_for(packet: &[u8], mac: MacAddr) -> bool {
    packet.len() >= MAGIC_PACKET_LEN
        && packet[..6] == [0xff; 6]
        && packet[6..MAGIC_PACKET_LEN]
            .as_chunks::<6>()
            .0
            .iter()
            .all(|c| *c == mac.0)
}

/// Le o destino `ip[:porta]` (porta padrao 9).
pub fn parse_target(s: &str) -> Result<SocketAddr> {
    if let Ok(addr) = s.parse::<SocketAddr>() {
        return Ok(addr);
    }
    s.parse::<IpAddr>()
        .map(|ip| SocketAddr::new(ip, 9))
        .map_err(|_| Error::Malformed(format!("destino WOL invalido: {s}")))
}

/// Politica do host para pedidos remotos: so IPv4 de rede local (RFC 1918,
/// loopback, link-local, broadcast). Impede usar o agente para mandar UDP a
/// enderecos publicos arbitrarios.
pub fn host_may_send_to(target: SocketAddr) -> Result<()> {
    match target.ip() {
        IpAddr::V4(ip)
            if ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_broadcast() =>
        {
            Ok(())
        }
        other => Err(Error::Malformed(format!(
            "destino WOL {other} fora da rede local (permitido: RFC 1918, loopback, link-local, broadcast)"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_em_varios_formatos() {
        let a: MacAddr = "00:1a:2B:3c:4D:5e".parse().unwrap();
        let b: MacAddr = "00-1A-2B-3C-4D-5E".parse().unwrap();
        let c: MacAddr = "001A2B3C4D5E".parse().unwrap();
        assert_eq!(a, b);
        assert_eq!(b, c);
        assert_eq!(a.to_string(), "00:1A:2B:3C:4D:5E");
        for bad in [
            "",
            "00:11:22:33:44",
            "zz:11:22:33:44:55",
            "FF:FF:FF:FF:FF:FF",
            "00:00:00:00:00:00",
            "01:00:5E:00:00:01",
        ] {
            assert!(bad.parse::<MacAddr>().is_err(), "{bad}");
        }
    }

    #[test]
    fn magic_packet_tem_102_bytes_e_16_repeticoes() {
        let mac: MacAddr = "00:1A:2B:3C:4D:5E".parse().unwrap();
        let p = magic_packet(mac, None).unwrap();
        assert_eq!(p.len(), MAGIC_PACKET_LEN);
        assert!(is_magic_packet_for(&p, mac));
        assert!(!is_magic_packet_for(
            &p,
            "00:1A:2B:3C:4D:5F".parse().unwrap()
        ));
        let s = magic_packet(mac, Some(&[1, 2, 3, 4, 5, 6])).unwrap();
        assert_eq!(s.len(), 108);
        assert!(magic_packet(mac, Some(&[1, 2, 3])).is_err());
    }

    #[test]
    fn politica_de_destino_do_host() {
        for ok in [
            "192.168.1.255:9",
            "10.0.0.7",
            "127.0.0.1:40000",
            "255.255.255.255",
            "172.16.5.255:7",
            "169.254.1.1",
        ] {
            host_may_send_to(parse_target(ok).unwrap()).unwrap();
        }
        for bad in ["8.8.8.8:9", "203.0.113.5", "[::1]:9"] {
            assert!(
                host_may_send_to(parse_target(bad).unwrap()).is_err(),
                "{bad}"
            );
        }
        assert_eq!(parse_target("10.0.0.7").unwrap().port(), 9);
        assert!(parse_target("nao-e-ip").is_err());
    }
}
