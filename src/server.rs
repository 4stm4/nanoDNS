//! UDP and TCP listeners sharing the same resolver.

use std::io;
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use crate::config::Config;
use crate::dns;
use crate::forward::Transport;
use crate::resolver::Resolver;

const MAX_PACKET: usize = 4096;
const TCP_TIMEOUT: Duration = Duration::from_secs(4);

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
    let mut buffer = [0; MAX_PACKET];
    loop {
        let (length, peer) = match udp.recv_from(&mut buffer) {
            Ok(received) => received,
            Err(error) => {
                eprintln!("DNS UDP receive: {error}");
                continue;
            }
        };
        let request = buffer[..length].to_vec();
        if inflight.load(Ordering::Relaxed) >= max_inflight {
            reply_udp(&resolver, &udp, &request, peer);
            continue;
        }
        inflight.fetch_add(1, Ordering::Relaxed);
        let (resolver, udp, inflight) = (
            Arc::clone(&resolver),
            Arc::clone(&udp),
            Arc::clone(&inflight),
        );
        thread::spawn(move || {
            reply_udp(&resolver, &udp, &request, peer);
            inflight.fetch_sub(1, Ordering::Relaxed);
        });
    }
}

fn reply_udp(resolver: &Resolver, socket: &UdpSocket, request: &[u8], peer: std::net::SocketAddr) {
    if let Some(response) = reply(resolver, request, Transport::Udp) {
        let _ = socket.send_to(&response, peer);
    }
}

fn accept_tcp(listener: TcpListener, resolver: Arc<Resolver>, limit: usize) {
    let inflight = Arc::new(AtomicUsize::new(0));
    for connection in listener.incoming() {
        let Ok(stream) = connection else { continue };
        if inflight.load(Ordering::Relaxed) >= limit {
            continue;
        }
        inflight.fetch_add(1, Ordering::Relaxed);
        let (resolver, inflight) = (Arc::clone(&resolver), Arc::clone(&inflight));
        thread::spawn(move || {
            let _ = serve_tcp(stream, &resolver);
            inflight.fetch_sub(1, Ordering::Relaxed);
        });
    }
}

fn serve_tcp(mut stream: TcpStream, resolver: &Resolver) -> io::Result<()> {
    stream.set_read_timeout(Some(TCP_TIMEOUT))?;
    stream.set_write_timeout(Some(TCP_TIMEOUT))?;
    while let Ok(request) = dns::read_tcp_frame(&mut stream) {
        if let Some(response) = reply(resolver, &request, Transport::Tcp) {
            dns::write_tcp_frame(&mut stream, &response)?;
        }
    }
    Ok(())
}

fn reply(resolver: &Resolver, bytes: &[u8], transport: Transport) -> Option<Vec<u8>> {
    let query = dns::parse_query(bytes).ok()?;
    if !query.header.is_query() || query.header.opcode() != 0 {
        return None;
    }
    let response = resolver.resolve(&query, bytes, transport);
    // Clients can retry over TCP. Do not cut a resource record in the middle.
    if matches!(transport, Transport::Udp) && response.len() > MAX_PACKET {
        let mut truncated = dns::build_error_response(&query, response[3] & 15, false);
        truncated[2] |= 2;
        return Some(truncated);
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
}
