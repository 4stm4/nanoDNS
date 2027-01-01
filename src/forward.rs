//! Forward DNS queries to the configured resolvers with bounded I/O.
use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

use crate::dns;

const UPSTREAM_TIMEOUT: Duration = Duration::from_millis(1200);
const FLAG_TC: u8 = 0x02;

#[derive(Clone, Copy)]
pub enum Transport {
    Udp,
    Tcp,
}

/// Проверить заголовок, ID, opcode и (для одиночного вопроса) секцию Question ответа.
fn validate_reply(packet: &[u8], response: &[u8]) -> io::Result<()> {
    let req_header = dns::parse_header(packet).map_err(io::Error::other)?;
    let resp_header = dns::parse_header(response).map_err(io::Error::other)?;
    if resp_header.is_query()
        || resp_header.id != req_header.id
        || resp_header.opcode() != req_header.opcode()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unmatched DNS reply",
        ));
    }
    if req_header.qdcount == 1 {
        let req = dns::parse_query(packet).map_err(io::Error::other)?;
        match resp_header.qdcount {
            1 => {
                let resp = dns::parse_query(response).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid question in DNS reply")
                })?;
                if resp.question.name != req.question.name
                    || resp.question.qtype != req.question.qtype
                    || resp.question.qclass != req.question.qclass
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "mismatched DNS reply question",
                    ));
                }
            }
            0 => {
                let rcode = dns::response_rcode(response).unwrap_or(u16::from(dns::RCODE_NOERROR));
                if rcode == u16::from(dns::RCODE_NOERROR) || rcode == u16::from(dns::RCODE_NXDOMAIN)
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "missing question in DNS reply",
                    ));
                }
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected QDCOUNT in DNS reply",
                ));
            }
        }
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
            validate_reply(packet, &reply)?;
            if reply.len() > dns::MAX_UDP_EDNS {
                // Ответ превысил буфер recv; пробуем получить целиком по TCP.
                let tcp_reply = send_tcp(packet)?;
                validate_reply(packet, &tcp_reply)?;
                return Ok(tcp_reply);
            }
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

struct DeadlineReader<'a, R> {
    inner: &'a mut R,
    deadline: Instant,
    set_timeout: fn(&mut R, Duration) -> io::Result<()>,
}

impl<R: io::Read> io::Read for DeadlineReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "upstream TCP deadline exceeded",
            ));
        }
        (self.set_timeout)(self.inner, remaining)?;
        self.inner.read(buf)
    }
}

fn udp(packet: &[u8], address: SocketAddr) -> io::Result<Vec<u8>> {
    let wildcard = if address.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(wildcard)?;
    socket.set_write_timeout(Some(UPSTREAM_TIMEOUT))?;
    socket.connect(address)?;
    socket.send(packet)?;
    let deadline = Instant::now() + UPSTREAM_TIMEOUT;
    // +1 байт позволяет обнаружить ответ > 4096 без аллокации 64 КиБ в куче на каждый запрос.
    let mut response = [0u8; dns::MAX_UDP_EDNS + 1];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "upstream UDP deadline exceeded",
            ));
        }
        socket.set_read_timeout(Some(remaining))?;
        let length = socket.recv(&mut response)?;
        if validate_reply(packet, &response[..length]).is_ok() {
            return Ok(response[..length].to_vec());
        }
    }
}

fn tcp(packet: &[u8], address: SocketAddr) -> io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect_timeout(&address, UPSTREAM_TIMEOUT)?;
    let deadline = Instant::now() + UPSTREAM_TIMEOUT;
    stream.set_write_timeout(Some(UPSTREAM_TIMEOUT))?;
    dns::write_tcp_frame(&mut stream, packet)?;
    let mut reader = DeadlineReader {
        inner: &mut stream,
        deadline,
        set_timeout: |s, d| s.set_read_timeout(Some(d)),
    };
    dns::read_tcp_frame(&mut reader)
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
    fn oversized_unmatched_udp_does_not_retry_tcp() {
        let req = packet(0x1234, 0x0100);
        let mut tcp_called = false;

        let mut wrong_id = vec![0u8; dns::MAX_UDP_EDNS + 1];
        wrong_id[..2].copy_from_slice(&0x9999u16.to_be_bytes());
        wrong_id[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        let res = exchange_with_fns(
            &req,
            Transport::Udp,
            |_| Ok(wrong_id),
            |_| {
                tcp_called = true;
                Ok(packet(0x1234, 0x8180))
            },
        );
        assert!(res.is_err());
        assert!(!tcp_called);

        let mut qr_zero = vec![0u8; dns::MAX_UDP_EDNS + 1];
        qr_zero[..2].copy_from_slice(&0x1234u16.to_be_bytes());
        qr_zero[2..4].copy_from_slice(&0x0100u16.to_be_bytes());
        let res = exchange_with_fns(
            &req,
            Transport::Udp,
            |_| Ok(qr_zero),
            |_| {
                tcp_called = true;
                Ok(packet(0x1234, 0x8180))
            },
        );
        assert!(res.is_err());
        assert!(!tcp_called);
    }

    fn query_packet(id: u16, flags: u16, name: &str, qtype: u16, qclass: u16) -> Vec<u8> {
        let mut p = packet(id, flags);
        p[4..6].copy_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        for label in name.split('.') {
            p.push(label.len() as u8);
            p.extend_from_slice(label.as_bytes());
        }
        p.push(0);
        p.extend_from_slice(&qtype.to_be_bytes());
        p.extend_from_slice(&qclass.to_be_bytes());
        p
    }

    #[test]
    fn validate_reply_checks_opcode_and_question() {
        let req = query_packet(0x1234, 0x0100, "example.com", dns::TYPE_A, dns::CLASS_IN);

        // Case-insensitive match succeeds.
        let ok = query_packet(0x1234, 0x8180, "EXAMPLE.COM", dns::TYPE_A, dns::CLASS_IN);
        assert!(validate_reply(&req, &ok).is_ok());

        // Mismatched name, qtype, qclass, and opcode fail.
        let bad_name = query_packet(0x1234, 0x8180, "other.com", dns::TYPE_A, dns::CLASS_IN);
        assert!(validate_reply(&req, &bad_name).is_err());
        let bad_type = query_packet(0x1234, 0x8180, "example.com", 28, dns::CLASS_IN);
        assert!(validate_reply(&req, &bad_type).is_err());
        let bad_class = query_packet(0x1234, 0x8180, "example.com", dns::TYPE_A, 3);
        assert!(validate_reply(&req, &bad_class).is_err());
        let bad_opcode = query_packet(0x1234, 0x8980, "example.com", dns::TYPE_A, dns::CLASS_IN);
        assert!(validate_reply(&req, &bad_opcode).is_err());

        // QDCOUNT=0 rejected for NOERROR/NXDOMAIN, allowed for FORMERR.
        assert!(validate_reply(&req, &packet(0x1234, 0x8180)).is_err());
        assert!(validate_reply(&req, &packet(0x1234, 0x8183)).is_err());
        assert!(validate_reply(&req, &packet(0x1234, 0x8181)).is_ok());

        // QDCOUNT > 1 rejected.
        let mut two_q = ok;
        two_q[4..6].copy_from_slice(&2u16.to_be_bytes());
        assert!(validate_reply(&req, &two_q).is_err());
    }

    #[test]
    fn deadline_reader_stops_when_deadline_elapsed() {
        let source = [0u8; 4];
        let mut slice = source.as_slice();
        let mut reader = DeadlineReader {
            inner: &mut slice,
            deadline: Instant::now() - Duration::from_millis(1),
            set_timeout: |_, _| Ok(()),
        };
        let mut buf = [0u8; 2];
        let err = io::Read::read(&mut reader, &mut buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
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
