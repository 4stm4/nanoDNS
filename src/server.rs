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
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);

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
    println!("nanodns: listening on {} (UDP and TCP)", udp.local_addr()?);
    let resolver = Arc::new(Resolver::new(config));
    let tcp_resolver = Arc::clone(&resolver);
    // Keep independent limits so idle TCP clients cannot starve UDP.
    thread::Builder::new()
        .name("dns-tcp".into())
        .spawn(move || accept_tcp(tcp, tcp_resolver, max_inflight))?;

    let inflight = Arc::new(AtomicUsize::new(0));
    let mut buffer = [0; dns::MAX_UDP_EDNS];
    loop {
        let (length, peer) = match udp.recv_from(&mut buffer) {
            Ok(received) => received,
            Err(error) => {
                eprintln!("DNS UDP receive: {error}");
                continue;
            }
        };
        if inflight.load(Ordering::Relaxed) >= max_inflight {
            reply_overloaded(&udp, &buffer[..length], peer);
            continue;
        }
        let request = buffer[..length].to_vec();
        inflight.fetch_add(1, Ordering::Relaxed);
        let guard = InflightGuard(Arc::clone(&inflight));
        let (worker_resolver, worker_udp) = (Arc::clone(&resolver), Arc::clone(&udp));
        if let Err(error) = thread::Builder::new().spawn(move || {
            let _guard = guard;
            reply_udp(&worker_resolver, &worker_udp, &request, peer);
        }) {
            eprintln!("DNS UDP spawn: {error}");
            reply_overloaded(&udp, &buffer[..length], peer);
        }
    }
}

fn reply_overloaded(socket: &UdpSocket, request: &[u8], peer: std::net::SocketAddr) {
    let Ok(header) = dns::parse_header(request) else {
        return;
    };
    if !header.is_query() || header.opcode() != 0 {
        return;
    }
    let response = if header.qdcount != 1 {
        dns::build_header_error_response(&header, dns::RCODE_FORMERR)
    } else if let Ok(query) = dns::parse_query(request) {
        dns::build_error_response(&query, dns::RCODE_SERVFAIL, false)
    } else {
        return;
    };
    if let Err(error) = socket.send_to(&response, peer) {
        eprintln!("DNS UDP send {peer}: {error}");
    }
}

fn reply_udp(resolver: &Resolver, socket: &UdpSocket, request: &[u8], peer: std::net::SocketAddr) {
    if let Some(response) = reply(resolver, request, Transport::Udp)
        && let Err(error) = socket.send_to(&response, peer)
    {
        eprintln!("DNS UDP send {peer}: {error}");
    }
}

fn accept_tcp(listener: TcpListener, resolver: Arc<Resolver>, limit: usize) {
    let inflight = Arc::new(AtomicUsize::new(0));
    for connection in listener.incoming() {
        let stream = match connection {
            Ok(stream) => stream,
            Err(error) => {
                eprintln!("DNS TCP accept: {error}");
                thread::sleep(ACCEPT_ERROR_BACKOFF);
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
            eprintln!("DNS TCP spawn: {error}");
        }
    }
    eprintln!("DNS TCP listener exited");
}

fn serve_tcp(mut stream: TcpStream, resolver: &Resolver) -> io::Result<()> {
    let deadline = Instant::now() + TCP_CONN_LIFETIME;
    stream.set_write_timeout(Some(TCP_TIMEOUT))?;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        stream.set_read_timeout(Some(remaining.min(TCP_TIMEOUT)))?;
        let Ok(request) = dns::read_tcp_frame(&mut stream) else {
            break;
        };
        if let Some(response) = reply(resolver, &request, Transport::Tcp) {
            dns::write_tcp_frame(&mut stream, &response)?;
        }
    }
    Ok(())
}

fn truncate_udp_if_needed(query: &dns::Query, query_bytes: &[u8], response: Vec<u8>) -> Vec<u8> {
    let limit = dns::udp_response_limit(query_bytes);
    if response.len() > limit {
        // Clients can retry over TCP. Do not cut a resource record in the middle.
        let rcode = response.get(3).map_or(dns::RCODE_NOERROR, |b| b & 0x0F);
        let authoritative = response.get(2).is_some_and(|b| b & 0x04 != 0);
        let mut truncated = dns::build_error_response(query, rcode, authoritative);
        truncated[2] |= 2;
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
    let query = dns::parse_query(bytes).ok()?;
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

        // С EDNS0 payload=1232 ответ длиной 600 байт не усекается.
        let mut edns_query = raw_query.to_vec();
        edns_query[10..12].copy_from_slice(&1u16.to_be_bytes());
        edns_query.push(0);
        edns_query.extend_from_slice(&41u16.to_be_bytes());
        edns_query.extend_from_slice(&1232u16.to_be_bytes());
        edns_query.extend_from_slice(&0u32.to_be_bytes());
        edns_query.extend_from_slice(&0u16.to_be_bytes());
        let untouched = truncate_udp_if_needed(&query, &edns_query, large.clone());
        assert_eq!(untouched.len(), 600);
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
}
