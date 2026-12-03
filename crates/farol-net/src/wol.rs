//! Envio do magic packet Wake-on-LAN (UDP).

use std::net::{SocketAddr, UdpSocket};

use anyhow::{Context, Result};
use farol_core::wol::{MacAddr, magic_packet};

/// Envia o magic packet de `mac` para `target` (broadcast habilitado).
/// Devolve os bytes enviados.
pub fn send(mac: MacAddr, target: SocketAddr) -> Result<usize> {
    let packet = magic_packet(mac, None)?;
    let bind: SocketAddr = if target.is_ipv4() {
        "0.0.0.0:0".parse().expect("endereco fixo")
    } else {
        "[::]:0".parse().expect("endereco fixo")
    };
    let sock = UdpSocket::bind(bind).context("socket UDP para WOL")?;
    sock.set_broadcast(true).context("SO_BROADCAST")?;
    let n = sock
        .send_to(&packet, target)
        .with_context(|| format!("envio WOL para {target}"))?;
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn magic_packet_chega_ao_receptor_local() {
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        rx.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mac: MacAddr = "02:11:22:33:44:55".parse().unwrap();
        let n = send(mac, rx.local_addr().unwrap()).unwrap();
        assert_eq!(n, farol_core::wol::MAGIC_PACKET_LEN);
        let mut buf = [0u8; 256];
        let (got, _) = rx.recv_from(&mut buf).unwrap();
        assert!(farol_core::wol::is_magic_packet_for(&buf[..got], mac));
    }
}
