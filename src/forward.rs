//! Forward DNS queries to the configured resolvers with bounded I/O.
use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::Duration;

use crate::dns;

const UPSTREAM_TIMEOUT: Duration = Duration::from_millis(1200);
const FLAG_TC: u8 = 0x02;

#[derive(Clone, Copy)]
pub enum Transport {
    Udp,
    Tcp,
}

/// Проверить, что ответ длиннее заголовка, является ответом (QR=1) и совпадает по ID.
fn validate_reply(packet: &[u8], response: &[u8]) -> io::Result<()> {
    let header = dns::parse_header(response).map_err(io::Error::other)?;
    if header.is_query() || response.get(..2) != packet.get(..2) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unmatched DNS reply",
        ));
    }
    Ok(())
}

/// Переслать запрос одному upstream-адресу с валидацией ответа и fallback на TCP при TC=1.
fn exchange_with_fns(
    packet: &[u8],
    transport: Transport,
    send_udp: impl FnOnce(&[u8]) -> io::Result<Vec<u8>>,
    send_tcp: impl FnOnce(&[u8]) -> io::Result<Vec<u8>>,
) -> io::Result<Vec<u8>> {
    match transport {
        Transport::Udp => {
            let reply = send_udp(packet)?;
            if reply.len() > dns::MAX_UDP_EDNS {
                // Ответ превысил буфер recv; пробуем получить целиком по TCP.
                let tcp_reply = send_tcp(packet)?;
                validate_reply(packet, &tcp_reply)?;
                return Ok(tcp_reply);
            }
            validate_reply(packet, &reply)?;
            if reply[2] & FLAG_TC != 0
                && let Ok(tcp_reply) = send_tcp(packet)
                && validate_reply(packet, &tcp_reply).is_ok()
            {
                return Ok(tcp_reply);
            }
            Ok(reply)
        }
        Transport::Tcp => {
            let reply = send_tcp(packet)?;
            validate_reply(packet, &reply)?;
            Ok(reply)
        }
    }
}

/// Разобрать адрес upstream без обращения к системному DNS, если это IP или `ip:port`.
fn resolve_upstream_addrs(upstream: &str) -> io::Result<Vec<SocketAddr>> {
    if let Ok(addr) = upstream.parse::<SocketAddr>() {
        return Ok(vec![addr]);
    }
    if let Ok(ip) = upstream.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, 53)]);
    }
    Ok(upstream.to_socket_addrs()?.collect())
}

pub fn forward(packet: &[u8], upstreams: &[String], transport: Transport) -> io::Result<Vec<u8>> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, "no DNS upstream configured");
    for upstream in upstreams {
        let addresses = match resolve_upstream_addrs(upstream) {
            Ok(addresses) => addresses,
            Err(error) => {
                last = error;
                continue;
            }
        };
        for address in addresses {
            match exchange_with_fns(packet, transport, |p| udp(p, address), |p| tcp(p, address)) {
                Ok(response) => return Ok(response),
                Err(error) => last = error,
            }
        }
    }
    Err(last)
}

fn udp(packet: &[u8], address: SocketAddr) -> io::Result<Vec<u8>> {
    let wildcard = if address.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(wildcard)?;
    socket.set_read_timeout(Some(UPSTREAM_TIMEOUT))?;
    socket.set_write_timeout(Some(UPSTREAM_TIMEOUT))?;
    socket.connect(address)?;
    socket.send(packet)?;
    // +1 байт позволяет обнаружить ответ > 4096 без аллокации 64 КиБ в куче на каждый запрос.
    let mut response = [0u8; dns::MAX_UDP_EDNS + 1];
    let length = socket.recv(&mut response)?;
    Ok(response[..length].to_vec())
}

fn tcp(packet: &[u8], address: SocketAddr) -> io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect_timeout(&address, UPSTREAM_TIMEOUT)?;
    stream.set_read_timeout(Some(UPSTREAM_TIMEOUT))?;
    stream.set_write_timeout(Some(UPSTREAM_TIMEOUT))?;
    dns::write_tcp_frame(&mut stream, packet)?;
    dns::read_tcp_frame(&mut stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(id: u16, flags: u16) -> Vec<u8> {
        let mut p = vec![0u8; 12];
        p[..2].copy_from_slice(&id.to_be_bytes());
        p[2..4].copy_from_slice(&flags.to_be_bytes());
        p
    }

    #[test]
    fn tc_bit_on_unmatched_or_short_udp_does_not_retry_tcp() {
        let req = packet(0x1234, 0x0100);
        let mut tcp_called = false;

        // Короткий ответ с выставленным битом TC.
        let res = exchange_with_fns(
            &req,
            Transport::Udp,
            |_| Ok(vec![0x12, 0x34, FLAG_TC]),
            |_| {
                tcp_called = true;
                Ok(packet(0x1234, 0x8180))
            },
        );
        assert!(res.is_err());
        assert!(!tcp_called);

        // Несовпавший ID с выставленным битом TC.
        let res = exchange_with_fns(
            &req,
            Transport::Udp,
            |_| Ok(packet(0x9999, 0x8380)),
            |_| {
                tcp_called = true;
                Ok(packet(0x1234, 0x8180))
            },
        );
        assert!(res.is_err());
        assert!(!tcp_called);
    }

    #[test]
    fn valid_truncated_udp_retries_tcp_and_falls_back_on_tcp_error() {
        let req = packet(0x1234, 0x0100);
        let truncated = packet(0x1234, 0x8380); // QR=1, TC=1
        let full = packet(0x1234, 0x8180); // QR=1, TC=0

        let res = exchange_with_fns(
            &req,
            Transport::Udp,
            |_| Ok(truncated.clone()),
            |_| Ok(full.clone()),
        )
        .unwrap();
        assert_eq!(res, full);

        let fallback = exchange_with_fns(
            &req,
            Transport::Udp,
            |_| Ok(truncated.clone()),
            |_| Err(io::Error::new(io::ErrorKind::TimedOut, "timeout")),
        )
        .unwrap();
        assert_eq!(fallback, truncated);

        // Невалидный TCP-ответ не должен подменять валидный truncated UDP-ответ.
        let fallback_bad_tcp = exchange_with_fns(
            &req,
            Transport::Udp,
            |_| Ok(truncated.clone()),
            |_| Ok(packet(0x5678, 0x8180)),
        )
        .unwrap();
        assert_eq!(fallback_bad_tcp, truncated);
    }

    #[test]
    fn oversized_udp_retries_tcp() {
        let req = packet(0x1234, 0x0100);
        let mut oversized = vec![0u8; dns::MAX_UDP_EDNS + 1];
        oversized[..2].copy_from_slice(&0x1234u16.to_be_bytes());
        oversized[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        let full = packet(0x1234, 0x8180);

        let res = exchange_with_fns(
            &req,
            Transport::Udp,
            |_| Ok(oversized),
            |_| Ok(full.clone()),
        )
        .unwrap();
        assert_eq!(res, full);
    }

    #[test]
    fn resolve_upstream_addrs_handles_numeric_without_system_dns() {
        assert_eq!(
            resolve_upstream_addrs("1.1.1.1:5353").unwrap(),
            vec!["1.1.1.1:5353".parse().unwrap()]
        );
        assert_eq!(
            resolve_upstream_addrs("9.9.9.9").unwrap(),
            vec!["9.9.9.9:53".parse().unwrap()]
        );
    }
}
