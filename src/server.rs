//! UDP and TCP listeners sharing the same resolver.

use std::io;
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::config::Config;
use crate::dns;
use crate::forward::Transport;
use crate::resolver::Resolver;

const TCP_TIMEOUT: Duration = Duration::from_secs(4);
const TCP_CONN_LIFETIME: Duration = Duration::from_secs(30);
const IO_ERROR_BACKOFF: Duration = Duration::from_millis(50);

struct InflightGuard(Arc<AtomicUsize>);

impl Drop for InflightGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

pub fn run(config: Config) -> Result<(), Box<dyn std::error::Error>> {
    let max_inflight = config.max_inflight.max(1);
    let udp = Arc::new(UdpSocket::bind(&config.listen)?);
    let tcp = TcpListener::bind(udp.local_addr()?)?;
    log_info!("nanodns: listening on {} (UDP and TCP)", udp.local_addr()?);
    let resolver = Arc::new(Resolver::new(config));
    resolver.start_reload_thread();
    let tcp_resolver = Arc::clone(&resolver);
    // Keep independent limits so idle TCP clients cannot starve UDP.
    thread::Builder::new()
        .name("dns-tcp".into())
        .spawn(move || accept_tcp(tcp, tcp_resolver, max_inflight))?;

    let inflight = Arc::new(AtomicUsize::new(0));
    let mut buffer = [0; dns::MAX_UDP_EDNS + 1];
    loop {
        let (length, peer) = match udp.recv_from(&mut buffer) {
            Ok(received) => received,
            Err(error) => {
                log_err!("DNS UDP receive: {error}");
                thread::sleep(IO_ERROR_BACKOFF);
                continue;
            }
        };
        let bytes = &buffer[..length];
        let Ok(header) = dns::parse_header(bytes) else {
            continue;
        };
        if !header.is_query() || header.opcode() != 0 {
            continue;
        }
        if length > dns::MAX_UDP_EDNS || header.qdcount != 1 {
            let response = dns::build_header_error_response(&header, dns::RCODE_FORMERR);
            send_udp(&udp, &response, peer);
            continue;
        }
        let Ok(query) = dns::parse_query(bytes) else {
            let response = dns::build_header_error_response(&header, dns::RCODE_FORMERR);
            send_udp(&udp, &response, peer);
            continue;
        };
        if let Some(response) = validate_query_edns(&query, bytes) {
            send_udp(&udp, &response, peer);
            continue;
        }
        // Answer local, blocked, and cached queries inline so slow upstreams cannot starve them.
        if let Some(response) = resolver.resolve_local_or_cached(&query, bytes) {
            let response = truncate_udp_if_needed(&query, bytes, response);
            send_udp(&udp, &response, peer);
            continue;
        }
        if inflight.load(Ordering::Relaxed) >= max_inflight {
            reply_overloaded(&udp, &query, bytes, peer);
            continue;
        }
        let request = bytes.to_vec();
        let worker_query = query.clone();
        inflight.fetch_add(1, Ordering::Relaxed);
        let guard = InflightGuard(Arc::clone(&inflight));
        let (worker_resolver, worker_udp) = (Arc::clone(&resolver), Arc::clone(&udp));
        if let Err(error) = thread::Builder::new().spawn(move || {
            let _guard = guard;
            let response =
                worker_resolver.forward_or_servfail(&worker_query, &request, Transport::Udp);
            let response = truncate_udp_if_needed(&worker_query, &request, response);
            send_udp(&worker_udp, &response, peer);
        }) {
            log_err!("DNS UDP spawn: {error}");
            reply_overloaded(&udp, &query, bytes, peer);
        }
    }
}

fn send_udp(socket: &UdpSocket, response: &[u8], peer: std::net::SocketAddr) {
    if let Err(error) = socket.send_to(response, peer) {
        log_err!("DNS UDP send {peer}: {error}");
    }
}

fn validate_query_edns(query: &dns::Query, bytes: &[u8]) -> Option<Vec<u8>> {
    match dns::inspect_opt(bytes) {
        dns::OptStatus::UnsupportedVersion => Some(badvers_response(query)),
        dns::OptStatus::Malformed => {
            Some(dns::build_error_response(query, dns::RCODE_FORMERR, false))
        }
        dns::OptStatus::Absent | dns::OptStatus::Version0 { .. } => None,
    }
}

fn badvers_response(query: &dns::Query) -> Vec<u8> {
    let mut response = dns::build_error_response(query, dns::RCODE_NOERROR, false);
    dns::append_edns_opt(
        &mut response,
        dns::MAX_UDP_EDNS as u16,
        dns::EXT_RCODE_BADVERS,
        false,
    );
    response
}

fn reply_overloaded(
    socket: &UdpSocket,
    query: &dns::Query,
    request: &[u8],
    peer: std::net::SocketAddr,
) {
    let mut response = dns::build_error_response(query, dns::RCODE_SERVFAIL, false);
    dns::maybe_append_edns_opt(request, &mut response);
    send_udp(socket, &response, peer);
}

fn accept_tcp(listener: TcpListener, resolver: Arc<Resolver>, limit: usize) {
    let inflight = Arc::new(AtomicUsize::new(0));
    for connection in listener.incoming() {
        let stream = match connection {
            Ok(stream) => stream,
            Err(error) => {
                log_err!("DNS TCP accept: {error}");
                thread::sleep(IO_ERROR_BACKOFF);
                continue;
            }
        };
        if inflight.load(Ordering::Relaxed) >= limit {
            continue;
        }
        inflight.fetch_add(1, Ordering::Relaxed);
        let guard = InflightGuard(Arc::clone(&inflight));
        let resolver = Arc::clone(&resolver);
        if let Err(error) = thread::Builder::new().spawn(move || {
            let _guard = guard;
            let _ = serve_tcp(stream, &resolver);
        }) {
            log_err!("DNS TCP spawn: {error}");
        }
    }
    log_err!("DNS TCP listener exited");
}

fn serve_tcp(mut stream: TcpStream, resolver: &Resolver) -> io::Result<()> {
    let conn_deadline = Instant::now() + TCP_CONN_LIFETIME;
    loop {
        let remaining = conn_deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let read_deadline = Instant::now() + remaining.min(TCP_TIMEOUT);
        let request = {
            let mut reader = dns::DeadlineIo::new(
                &mut stream,
                read_deadline,
                "DNS TCP read deadline exceeded",
                |s, d| s.set_read_timeout(Some(d)),
                |s, d| s.set_write_timeout(Some(d)),
            );
            let Ok(request) = dns::read_tcp_frame(&mut reader) else {
                break;
            };
            request
        };
        if let Some(response) = reply(resolver, &request, Transport::Tcp) {
            let remaining = conn_deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let write_deadline = Instant::now() + remaining.min(TCP_TIMEOUT);
            let mut writer = dns::DeadlineIo::new(
                &mut stream,
                write_deadline,
                "DNS TCP write deadline exceeded",
                |s, d| s.set_read_timeout(Some(d)),
                |s, d| s.set_write_timeout(Some(d)),
            );
            dns::write_tcp_frame(&mut writer, &response)?;
        }
    }
    Ok(())
}

fn truncate_udp_if_needed(query: &dns::Query, query_bytes: &[u8], response: Vec<u8>) -> Vec<u8> {
    let opt_status = dns::inspect_opt(query_bytes);
    let limit = dns::opt_udp_limit(opt_status);
    if response.len() > limit {
        // Clients can retry over TCP. Do not cut a resource record in the middle.
        let full_rcode = dns::response_rcode(&response).unwrap_or_else(|| {
            response
                .get(3)
                .map_or(u16::from(dns::RCODE_NOERROR), |b| u16::from(b & 0x0F))
        });
        let low_rcode = (full_rcode & 0x0F) as u8;
        let ext_rcode = (full_rcode >> 4) as u8;
        let authoritative = response.get(2).is_some_and(|b| b & 0x04 != 0);
        let mut truncated = dns::build_error_response(query, low_rcode, authoritative);
        truncated[2] |= 2;
        let (query_has_edns, dnssec_ok) = match opt_status {
            dns::OptStatus::Version0 { dnssec_ok, .. } => (true, dnssec_ok),
            _ => (false, false),
        };
        if ext_rcode != 0 || query_has_edns {
            dns::append_edns_opt(
                &mut truncated,
                dns::MAX_UDP_EDNS as u16,
                ext_rcode,
                dnssec_ok,
            );
        }
        return truncated;
    }
    response
}

fn reply(resolver: &Resolver, bytes: &[u8], transport: Transport) -> Option<Vec<u8>> {
    let header = dns::parse_header(bytes).ok()?;
    if !header.is_query() || header.opcode() != 0 {
        return None;
    }
    if header.qdcount != 1 {
        return Some(dns::build_header_error_response(
            &header,
            dns::RCODE_FORMERR,
        ));
    }
    let Ok(query) = dns::parse_query(bytes) else {
        return Some(dns::build_header_error_response(
            &header,
            dns::RCODE_FORMERR,
        ));
    };
    if let Some(response) = validate_query_edns(&query, bytes) {
        return Some(response);
    }
    let response = resolver.resolve(&query, bytes, transport);
    if matches!(transport, Transport::Udp) {
        return Some(truncate_udp_if_needed(&query, bytes, response));
    }
    Some(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_connection_serves_multiple_framed_queries() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let worker = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            serve_tcp(stream, &Resolver::new(Config::default())).unwrap();
        });
        let mut stream = TcpStream::connect(address).unwrap();
        for id in [7, 9] {
            let query = [
                0, id, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 6, b'r', b'o', b'u', b't', b'e', b'r', 3,
                b'l', b'a', b'n', 0, 0, 1, 0, 1,
            ];
            dns::write_tcp_frame(&mut stream, &query).unwrap();
            let reply = dns::read_tcp_frame(&mut stream).unwrap();
            assert_eq!(reply[1], id);
            assert_eq!(reply[7], 1);
        }
        drop(stream);
        worker.join().unwrap();
    }

    #[test]
    fn udp_truncates_at_512_without_edns0_and_preserves_aa() {
        let raw_query = [
            0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 6, b'r', b'o', b'u', b't', b'e', b'r', 3, b'l',
            b'a', b'n', 0, 0, 1, 0, 1,
        ];
        let query = dns::parse_query(&raw_query).unwrap();
        let mut large = vec![0u8; 600];
        large[2] = 0x84; // QR=1, AA=1
        large[3] = 0x80; // RA=1, NOERROR

        let truncated = truncate_udp_if_needed(&query, &raw_query, large.clone());
        assert_eq!(truncated[2] & 0x02, 0x02); // TC=1
        assert_eq!(truncated[2] & 0x04, 0x04); // AA=1 preserved
        assert_eq!(u16::from_be_bytes([truncated[6], truncated[7]]), 0);

        // With EDNS0 payload=1232, a 600-byte response is not truncated.
        let mut edns_query = raw_query.to_vec();
        edns_query[10..12].copy_from_slice(&1u16.to_be_bytes());
        edns_query.push(0);
        edns_query.extend_from_slice(&41u16.to_be_bytes());
        edns_query.extend_from_slice(&1232u16.to_be_bytes());
        edns_query.extend_from_slice(&0u32.to_be_bytes());
        edns_query.extend_from_slice(&0u16.to_be_bytes());
        let untouched = truncate_udp_if_needed(&query, &edns_query, large.clone());
        assert_eq!(untouched.len(), 600);

        // Extended RCODE is preserved when truncating a response > limit.
        let mut ext_large = raw_query.to_vec();
        ext_large[2] = 0x84; // QR=1, AA=1
        ext_large[3] = 0x80; // RA=1, low RCODE=0
        ext_large[10..12].copy_from_slice(&1u16.to_be_bytes());
        ext_large.push(0); // root owner
        ext_large.extend_from_slice(&41u16.to_be_bytes());
        ext_large.extend_from_slice(&1232u16.to_be_bytes());
        ext_large.extend_from_slice(&[1, 0, 0, 0]); // ext RCODE=1 (BADVERS=16)
        ext_large.extend_from_slice(&520u16.to_be_bytes());
        ext_large.extend(std::iter::repeat_n(0u8, 520));
        let truncated_ext = truncate_udp_if_needed(&query, &raw_query, ext_large);
        assert_eq!(truncated_ext[2] & 0x02, 0x02);
        assert_eq!(dns::response_rcode(&truncated_ext), Some(16));
    }

    #[test]
    fn reply_returns_formerr_when_qdcount_not_one() {
        let query = [
            0, 5, 1, 0, 0, 2, 0, 0, 0, 0, 0, 0, 6, b'r', b'o', b'u', b't', b'e', b'r', 3, b'l',
            b'a', b'n', 0, 0, 1, 0, 1,
        ];
        let resolver = Resolver::new(Config::default());
        let resp = reply(&resolver, &query, Transport::Udp).unwrap();
        assert_eq!(resp[3] & 0x0F, dns::RCODE_FORMERR);
        assert_eq!(u16::from_be_bytes([resp[4], resp[5]]), 0);

        let zero_q = [0, 6, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let resp_zero = reply(&resolver, &zero_q, Transport::Udp).unwrap();
        assert_eq!(resp_zero[3] & 0x0F, dns::RCODE_FORMERR);
        assert_eq!(u16::from_be_bytes([resp_zero[4], resp_zero[5]]), 0);
    }

    #[test]
    fn reply_returns_formerr_on_malformed_question_and_badvers_on_edns_v1() {
        let resolver = Resolver::new(Config::default());
        // QDCOUNT=1 with compression pointer in question name.
        let malformed = [0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 0x0C, 0, 1, 0, 1];
        let resp = reply(&resolver, &malformed, Transport::Tcp).unwrap();
        assert_eq!(resp[3] & 0x0F, dns::RCODE_FORMERR);
        assert_eq!(u16::from_be_bytes([resp[4], resp[5]]), 0);

        // EDNS version 1 must return BADVERS (extended RCODE 16).
        let mut edns_v1 = vec![
            0, 8, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1, 6, b'r', b'o', b'u', b't', b'e', b'r', 3, b'l',
            b'a', b'n', 0, 0, 1, 0, 1,
        ];
        edns_v1.push(0); // root owner
        edns_v1.extend_from_slice(&41u16.to_be_bytes());
        edns_v1.extend_from_slice(&1232u16.to_be_bytes());
        edns_v1.extend_from_slice(&[0, 1, 0, 0]); // version 1
        edns_v1.extend_from_slice(&0u16.to_be_bytes());
        let badvers = reply(&resolver, &edns_v1, Transport::Udp).unwrap();
        assert_eq!(dns::response_rcode(&badvers), Some(16));

        // Malformed Additional section (ARCOUNT=1 without RR) must return FORMERR.
        let malformed_opt = [
            0, 9, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1, 6, b'r', b'o', b'u', b't', b'e', b'r', 3, b'l',
            b'a', b'n', 0, 0, 1, 0, 1,
        ];
        let formerr = reply(&resolver, &malformed_opt, Transport::Udp).unwrap();
        assert_eq!(formerr[3] & 0x0F, dns::RCODE_FORMERR);
    }

    #[test]
    fn truncate_preserves_low_rcode_on_malformed_opt_and_do_bit() {
        let mut edns_do_query = vec![
            0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1, 6, b'r', b'o', b'u', b't', b'e', b'r', 3, b'l',
            b'a', b'n', 0, 0, 1, 0, 1,
        ];
        edns_do_query.push(0);
        edns_do_query.extend_from_slice(&41u16.to_be_bytes());
        edns_do_query.extend_from_slice(&512u16.to_be_bytes());
        edns_do_query.extend_from_slice(&[0, 0, 0x80, 0]); // DO=1
        edns_do_query.extend_from_slice(&0u16.to_be_bytes());
        let query = dns::parse_query(&edns_do_query).unwrap();

        let mut malformed_servfail = vec![0u8; 600];
        malformed_servfail[2] = 0x80; // QR=1
        malformed_servfail[3] = 0x80 | dns::RCODE_SERVFAIL;
        malformed_servfail[10..12].copy_from_slice(&1u16.to_be_bytes()); // ARCOUNT=1 with invalid RR
        let truncated = truncate_udp_if_needed(&query, &edns_do_query, malformed_servfail);
        assert_eq!(truncated[2] & 0x02, 0x02);
        assert_eq!(truncated[3] & 0x0F, dns::RCODE_SERVFAIL);
        assert!(dns::has_edns_do(&truncated));
    }
}
