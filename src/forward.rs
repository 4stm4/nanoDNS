//! Forward DNS queries to the configured resolvers with bounded I/O.
use std::io;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

use crate::dns;

const UPSTREAM_TIMEOUT: Duration = Duration::from_millis(1200);
const FLAG_TC: u8 = 0x02;

#[derive(Clone, Copy)]
pub enum Transport {
    Udp,
    Tcp,
}

/// Validate reply header, ID, opcode, and (for single-question queries) the Question section.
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

/// Forward a query to one upstream with reply validation and TCP fallback on TC=1.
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
                // Reply exceeded the recv buffer; retry over TCP for the full message.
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

/// Parse an upstream address without invoking system DNS for IP or `ip:port` entries.
fn resolve_upstream_addrs(upstream: &str) -> io::Result<Vec<SocketAddr>> {
    if let Some(normalized) = crate::config::parse_numeric_upstream(upstream)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?
    {
        return Ok(vec![normalized.parse().map_err(io::Error::other)?]);
    }
    Ok(upstream.to_socket_addrs()?.collect())
}

fn forward_with_fn(
    packet: &[u8],
    upstreams: &[String],
    transport: Transport,
    mut resolve_addrs: impl FnMut(&str) -> io::Result<Vec<SocketAddr>>,
    mut exchange: impl FnMut(&[u8], SocketAddr, Transport) -> io::Result<Vec<u8>>,
) -> io::Result<Vec<u8>> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, "no DNS upstream configured");
    let mut truncated_fallback: Option<Vec<u8>> = None;
    let mut servfail_fallback: Option<Vec<u8>> = None;
    for upstream in upstreams {
        let addresses = match resolve_addrs(upstream) {
            Ok(addresses) => addresses,
            Err(error) => {
                last = error;
                continue;
            }
        };
        for address in addresses {
            match exchange(packet, address, transport) {
                Ok(response) => {
                    if matches!(transport, Transport::Udp)
                        && response.len() >= 3
                        && response[2] & FLAG_TC != 0
                    {
                        truncated_fallback.get_or_insert(response);
                        continue;
                    }
                    if dns::response_rcode(&response) == Some(u16::from(dns::RCODE_SERVFAIL)) {
                        servfail_fallback.get_or_insert(response);
                        continue;
                    }
                    return Ok(response);
                }
                Err(error) => last = error,
            }
        }
    }
    truncated_fallback.or(servfail_fallback).ok_or(last)
}

pub fn forward(packet: &[u8], upstreams: &[String], transport: Transport) -> io::Result<Vec<u8>> {
    forward_with_fn(
        packet,
        upstreams,
        transport,
        resolve_upstream_addrs,
        |p, address, t| exchange_with_fns(p, t, |req| udp(req, address), |req| tcp(req, address)),
    )
}

fn remaining_timeout(deadline: Instant, message: &'static str) -> io::Result<Duration> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(io::Error::new(io::ErrorKind::TimedOut, message));
    }
    Ok(remaining)
}

struct DeadlineReader<'a, R> {
    inner: &'a mut R,
    deadline: Instant,
    set_timeout: fn(&mut R, Duration) -> io::Result<()>,
}

impl<R: io::Read> io::Read for DeadlineReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let remaining = remaining_timeout(self.deadline, "upstream TCP deadline exceeded")?;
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
    // +1 byte detects replies > 4096 without allocating 64 KiB on the heap per query.
    let mut response = [0u8; dns::MAX_UDP_EDNS + 1];
    loop {
        let remaining = remaining_timeout(deadline, "upstream UDP deadline exceeded")?;
        socket.set_read_timeout(Some(remaining))?;
        let length = socket.recv(&mut response)?;
        if validate_reply(packet, &response[..length]).is_ok() {
            return Ok(response[..length].to_vec());
        }
    }
}

fn tcp(packet: &[u8], address: SocketAddr) -> io::Result<Vec<u8>> {
    let deadline = Instant::now() + UPSTREAM_TIMEOUT;
    let remaining = remaining_timeout(deadline, "upstream TCP deadline exceeded")?;
    let mut stream = TcpStream::connect_timeout(&address, remaining)?;
    let remaining = remaining_timeout(deadline, "upstream TCP deadline exceeded")?;
    stream.set_write_timeout(Some(remaining))?;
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

        // Short reply with TC bit set.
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

        // Mismatched ID with TC bit set.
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

        // An invalid TCP reply must not replace a valid truncated UDP reply.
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
        assert!(resolve_upstream_addrs("1.1.1.1:0").is_err());
    }

    #[test]
    fn forward_fails_over_on_servfail_and_truncated_udp() {
        let req = packet(0x1234, 0x0100);
        let upstreams = vec!["1.1.1.1:53".to_string(), "8.8.8.8:53".to_string()];
        let servfail = packet(0x1234, 0x8182);
        let truncated = packet(0x1234, 0x8380);
        let ok = packet(0x1234, 0x8180);

        let res = forward_with_fn(
            &req,
            &upstreams,
            Transport::Udp,
            resolve_upstream_addrs,
            |_, addr, _| {
                if addr.to_string() == "1.1.1.1:53" {
                    Ok(servfail.clone())
                } else {
                    Ok(ok.clone())
                }
            },
        )
        .unwrap();
        assert_eq!(res, ok);

        let res_tc = forward_with_fn(
            &req,
            &upstreams,
            Transport::Udp,
            resolve_upstream_addrs,
            |_, addr, _| {
                if addr.to_string() == "1.1.1.1:53" {
                    Ok(truncated.clone())
                } else {
                    Ok(ok.clone())
                }
            },
        )
        .unwrap();
        assert_eq!(res_tc, ok);

        // If the second upstream fails, return the first TC=1 / SERVFAIL reply.
        let fallback_tc = forward_with_fn(
            &req,
            &upstreams,
            Transport::Udp,
            resolve_upstream_addrs,
            |_, addr, _| {
                if addr.to_string() == "1.1.1.1:53" {
                    Ok(truncated.clone())
                } else {
                    Err(io::Error::new(io::ErrorKind::TimedOut, "down"))
                }
            },
        )
        .unwrap();
        assert_eq!(fallback_tc, truncated);

        let fallback_sf = forward_with_fn(
            &req,
            &upstreams,
            Transport::Udp,
            resolve_upstream_addrs,
            |_, addr, _| {
                if addr.to_string() == "1.1.1.1:53" {
                    Ok(servfail.clone())
                } else {
                    Err(io::Error::new(io::ErrorKind::TimedOut, "down"))
                }
            },
        )
        .unwrap();
        assert_eq!(fallback_sf, servfail);
    }
}
