//! Forward DNS queries to the configured resolvers with bounded I/O.
use std::io;
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use crate::dns;

const UPSTREAM_TIMEOUT: Duration = Duration::from_millis(1200);
const MAX_FORWARD_TIMEOUT: Duration = Duration::from_secs(4);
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

/// Handle TCP fallback for an already-validated UDP reply.
fn finish_udp_exchange(
    packet: &[u8],
    reply: Vec<u8>,
    send_tcp: impl FnOnce(&[u8]) -> io::Result<Vec<u8>>,
) -> io::Result<Vec<u8>> {
    if reply.len() > dns::MAX_UDP_EDNS {
        // Reply exceeded the recv buffer; retry over TCP for the full message.
        let tcp_reply = send_tcp(packet)?;
        validate_reply(packet, &tcp_reply)?;
        return Ok(tcp_reply);
    }
    if reply[2] & FLAG_TC != 0
        && let Ok(tcp_reply) = send_tcp(packet)
        && validate_reply(packet, &tcp_reply).is_ok()
        && dns::response_rcode(&tcp_reply).is_some()
    {
        return Ok(tcp_reply);
    }
    Ok(reply)
}

/// Forward a query to one upstream with reply validation and TCP fallback on TC=1.
#[cfg(test)]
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
            finish_udp_exchange(packet, reply, send_tcp)
        }
        Transport::Tcp => {
            let reply = send_tcp(packet)?;
            validate_reply(packet, &reply)?;
            Ok(reply)
        }
    }
}

struct FailoverState {
    last: io::Error,
    truncated_fallback: Option<Vec<u8>>,
    servfail_fallback: Option<Vec<u8>>,
    truncated_servfail_fallback: Option<Vec<u8>>,
}

impl FailoverState {
    fn new() -> Self {
        Self {
            last: io::Error::new(io::ErrorKind::NotFound, "no DNS upstream configured"),
            truncated_fallback: None,
            servfail_fallback: None,
            truncated_servfail_fallback: None,
        }
    }

    fn handle_response(&mut self, transport: Transport, response: Vec<u8>) -> Option<Vec<u8>> {
        let Some(rcode) = dns::response_rcode(&response) else {
            self.last = io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed DNS additional section",
            );
            return None;
        };
        let is_servfail = rcode == u16::from(dns::RCODE_SERVFAIL);
        if matches!(transport, Transport::Udp) && response[2] & FLAG_TC != 0 {
            if is_servfail {
                self.truncated_servfail_fallback.get_or_insert(response);
            } else {
                self.truncated_fallback.get_or_insert(response);
            }
            return None;
        }
        if is_servfail {
            self.servfail_fallback.get_or_insert(response);
            return None;
        }
        Some(response)
    }

    fn finish(self) -> io::Result<Vec<u8>> {
        self.truncated_fallback
            .or(self.servfail_fallback)
            .or(self.truncated_servfail_fallback)
            .ok_or(self.last)
    }
}

#[cfg(test)]
fn forward_with_fn(
    packet: &[u8],
    upstreams: &[SocketAddr],
    transport: Transport,
    mut exchange: impl FnMut(&[u8], SocketAddr, Transport) -> io::Result<Vec<u8>>,
) -> io::Result<Vec<u8>> {
    let mut state = FailoverState::new();
    for &address in upstreams {
        match exchange(packet, address, transport) {
            Ok(response) => {
                if let Some(done) = state.handle_response(transport, response) {
                    return Ok(done);
                }
            }
            Err(error) => state.last = error,
        }
    }
    state.finish()
}

pub fn forward_with_resolver(
    packet: &[u8],
    upstreams: &[String],
    transport: Transport,
    mut resolve_one: impl FnMut(&str, Instant) -> io::Result<Vec<SocketAddr>>,
) -> io::Result<Vec<u8>> {
    let total_deadline = Instant::now() + MAX_FORWARD_TIMEOUT;
    let mut state = FailoverState::new();
    for upstream in upstreams {
        if Instant::now() >= total_deadline {
            state.last = io::Error::new(
                io::ErrorKind::TimedOut,
                "upstream forwarding deadline exceeded",
            );
            break;
        }
        let lookup_deadline = (Instant::now() + UPSTREAM_TIMEOUT).min(total_deadline);
        let addrs = match resolve_one(upstream, lookup_deadline) {
            Ok(addrs) if !addrs.is_empty() => addrs,
            Ok(_) => {
                state.last = io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("upstream '{upstream}' resolved to no addresses"),
                );
                continue;
            }
            Err(error) => {
                state.last = error;
                continue;
            }
        };
        for address in addrs {
            if Instant::now() >= total_deadline {
                state.last = io::Error::new(
                    io::ErrorKind::TimedOut,
                    "upstream forwarding deadline exceeded",
                );
                break;
            }
            let result = match transport {
                Transport::Udp => {
                    // `udp()` validates replies inside its receive loop; avoid re-validating here.
                    udp(packet, address, total_deadline).and_then(|reply| {
                        finish_udp_exchange(packet, reply, |req| tcp(req, address, total_deadline))
                    })
                }
                Transport::Tcp => tcp(packet, address, total_deadline).and_then(|reply| {
                    validate_reply(packet, &reply)?;
                    Ok(reply)
                }),
            };
            match result {
                Ok(response) => {
                    if let Some(done) = state.handle_response(transport, response) {
                        return Ok(done);
                    }
                }
                Err(error) => state.last = error,
            }
        }
    }
    state.finish()
}

fn udp(packet: &[u8], address: SocketAddr, total_deadline: Instant) -> io::Result<Vec<u8>> {
    let deadline = (Instant::now() + UPSTREAM_TIMEOUT).min(total_deadline);
    let wildcard = if address.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(wildcard)?;
    let remaining = dns::remaining_timeout(deadline, "upstream UDP deadline exceeded")?;
    socket.set_write_timeout(Some(remaining))?;
    socket.connect(address)?;
    socket.send(packet)?;
    // +1 byte detects replies > 4096 without allocating 64 KiB on the heap per query.
    let mut response = [0u8; dns::MAX_UDP_EDNS + 1];
    loop {
        let remaining = dns::remaining_timeout(deadline, "upstream UDP deadline exceeded")?;
        socket.set_read_timeout(Some(remaining))?;
        let length = socket.recv(&mut response)?;
        if validate_reply(packet, &response[..length]).is_ok()
            && (length > dns::MAX_UDP_EDNS || dns::response_rcode(&response[..length]).is_some())
        {
            return Ok(response[..length].to_vec());
        }
    }
}

fn tcp(packet: &[u8], address: SocketAddr, total_deadline: Instant) -> io::Result<Vec<u8>> {
    let deadline = (Instant::now() + UPSTREAM_TIMEOUT).min(total_deadline);
    let remaining = dns::remaining_timeout(deadline, "upstream TCP deadline exceeded")?;
    let mut stream = TcpStream::connect_timeout(&address, remaining)?;
    let mut io = dns::DeadlineIo::new(
        &mut stream,
        deadline,
        "upstream TCP deadline exceeded",
        |s, d| s.set_read_timeout(Some(d)),
        |s, d| s.set_write_timeout(Some(d)),
    );
    dns::write_tcp_frame(&mut io, packet)?;
    dns::read_tcp_frame(&mut io)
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

        // A TCP reply with a malformed Additional section must not replace a valid TC=1 reply.
        let qreq = query_packet(0x1234, 0x0100, "example.com", dns::TYPE_A, dns::CLASS_IN);
        let qtrunc = query_packet(0x1234, 0x8380, "example.com", dns::TYPE_A, dns::CLASS_IN);
        let mut bad_ar_tcp =
            query_packet(0x1234, 0x8180, "example.com", dns::TYPE_A, dns::CLASS_IN);
        bad_ar_tcp[10..12].copy_from_slice(&1u16.to_be_bytes());
        let fallback_bad_ar = exchange_with_fns(
            &qreq,
            Transport::Udp,
            |_| Ok(qtrunc.clone()),
            |_| Ok(bad_ar_tcp),
        )
        .unwrap();
        assert_eq!(fallback_bad_ar, qtrunc);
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
    fn forward_fails_over_on_servfail_and_truncated_udp() {
        let req = packet(0x1234, 0x0100);
        let upstreams: Vec<SocketAddr> =
            vec!["1.1.1.1:53".parse().unwrap(), "8.8.8.8:53".parse().unwrap()];
        let servfail = packet(0x1234, 0x8182);
        let truncated = packet(0x1234, 0x8380);
        let ok = packet(0x1234, 0x8180);

        let res = forward_with_fn(&req, &upstreams, Transport::Udp, |_, addr, _| {
            if addr == upstreams[0] {
                Ok(servfail.clone())
            } else {
                Ok(ok.clone())
            }
        })
        .unwrap();
        assert_eq!(res, ok);

        let res_tc = forward_with_fn(&req, &upstreams, Transport::Udp, |_, addr, _| {
            if addr == upstreams[0] {
                Ok(truncated.clone())
            } else {
                Ok(ok.clone())
            }
        })
        .unwrap();
        assert_eq!(res_tc, ok);

        // If the second upstream fails, return the first TC=1 / SERVFAIL reply.
        let fallback_tc = forward_with_fn(&req, &upstreams, Transport::Udp, |_, addr, _| {
            if addr == upstreams[0] {
                Ok(truncated.clone())
            } else {
                Err(io::Error::new(io::ErrorKind::TimedOut, "down"))
            }
        })
        .unwrap();
        assert_eq!(fallback_tc, truncated);

        let fallback_sf = forward_with_fn(&req, &upstreams, Transport::Udp, |_, addr, _| {
            if addr == upstreams[0] {
                Ok(servfail.clone())
            } else {
                Err(io::Error::new(io::ErrorKind::TimedOut, "down"))
            }
        })
        .unwrap();
        assert_eq!(fallback_sf, servfail);

        // Prefer a truncated NOERROR reply over an earlier truncated SERVFAIL reply.
        let truncated_sf = packet(0x1234, 0x8382); // QR=1, TC=1, SERVFAIL
        let preferred = forward_with_fn(&req, &upstreams, Transport::Udp, |_, addr, _| {
            if addr == upstreams[0] {
                Ok(truncated_sf.clone())
            } else {
                Ok(truncated.clone())
            }
        })
        .unwrap();
        assert_eq!(preferred, truncated);

        // Prefer a complete SERVFAIL reply over an earlier truncated SERVFAIL reply.
        let preferred_sf = forward_with_fn(&req, &upstreams, Transport::Udp, |_, addr, _| {
            if addr == upstreams[0] {
                Ok(truncated_sf.clone())
            } else {
                Ok(servfail.clone())
            }
        })
        .unwrap();
        assert_eq!(preferred_sf, servfail);
    }

    #[test]
    fn forward_fails_over_on_malformed_additional_section() {
        let req = packet(0x1234, 0x0100);
        let upstreams: Vec<SocketAddr> =
            vec!["1.1.1.1:53".parse().unwrap(), "8.8.8.8:53".parse().unwrap()];
        let mut malformed = packet(0x1234, 0x8180);
        malformed[10..12].copy_from_slice(&1u16.to_be_bytes()); // ARCOUNT=1 without RR
        let ok = packet(0x1234, 0x8180);

        let res = forward_with_fn(&req, &upstreams, Transport::Udp, |_, addr, _| {
            if addr == upstreams[0] {
                Ok(malformed.clone())
            } else {
                Ok(ok.clone())
            }
        })
        .unwrap();
        assert_eq!(res, ok);

        let mut malformed_tc = malformed;
        malformed_tc[2] |= FLAG_TC;
        let err = forward_with_fn(&req, &upstreams, Transport::Udp, |_, _, _| {
            Ok(malformed_tc.clone())
        })
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn forward_with_resolver_resolves_lazily() {
        let req = packet(0x1234, 0x0100);
        let upstreams = vec!["1.1.1.1:53".to_string(), "never.invalid:53".to_string()];
        let mut calls = Vec::new();
        let err = forward_with_resolver(&req, &upstreams, Transport::Tcp, |u, deadline| {
            let now = Instant::now();
            assert!(deadline > now);
            assert!(deadline <= now + UPSTREAM_TIMEOUT);
            calls.push(u.to_string());
            Err(io::Error::new(io::ErrorKind::NotFound, "offline"))
        })
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert_eq!(calls, upstreams);
    }
}
