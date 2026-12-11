//! Forward DNS queries to the configured resolvers with bounded I/O.
use std::io;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::Duration;

use crate::dns;

const UPSTREAM_TIMEOUT: Duration = Duration::from_millis(1200);

#[derive(Clone, Copy)]
pub enum Transport {
    Udp,
    Tcp,
}

pub fn forward(packet: &[u8], upstreams: &[String], transport: Transport) -> io::Result<Vec<u8>> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, "no DNS upstream configured");
    for upstream in upstreams {
        let addresses = match upstream.to_socket_addrs() {
            Ok(addresses) => addresses,
            Err(error) => {
                last = error;
                continue;
            }
        };
        for address in addresses {
            let attempt = || -> io::Result<Vec<u8>> {
                let response = match transport {
                    Transport::Udp => {
                        let reply = udp(packet, address)?;
                        if reply.get(2).is_some_and(|flags| flags & 2 != 0) {
                            tcp(packet, address).unwrap_or(reply)
                        } else {
                            reply
                        }
                    }
                    Transport::Tcp => tcp(packet, address)?,
                };
                let header = dns::parse_header(&response).map_err(io::Error::other)?;
                if header.is_query() || response.get(..2) != packet.get(..2) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unmatched DNS reply",
                    ));
                }
                Ok(response)
            };
            match attempt() {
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
    let mut response = vec![0; 65535];
    let length = socket.recv(&mut response)?;
    response.truncate(length);
    Ok(response)
}

fn tcp(packet: &[u8], address: SocketAddr) -> io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect_timeout(&address, UPSTREAM_TIMEOUT)?;
    stream.set_read_timeout(Some(UPSTREAM_TIMEOUT))?;
    stream.set_write_timeout(Some(UPSTREAM_TIMEOUT))?;
    dns::write_tcp_frame(&mut stream, packet)?;
    dns::read_tcp_frame(&mut stream)
}
