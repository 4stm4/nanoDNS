//! UDP and TCP listeners sharing the same resolver.

use std::collections::VecDeque;
use std::io;
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::config::Config;
use crate::dns;
use crate::forward::Transport;
use crate::resolver::Resolver;

const TCP_TIMEOUT: Duration = Duration::from_secs(4);
const TCP_CONN_LIFETIME: Duration = Duration::from_secs(30);
const IO_ERROR_BACKOFF: Duration = Duration::from_millis(50);
const WORKER_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const OVERLOAD_LOG_INTERVAL: Duration = Duration::from_secs(5);

type Job = Box<dyn FnOnce() + Send>;

struct PoolState {
    queue: VecDeque<Job>,
    total_workers: usize,
    idle_workers: usize,
    shutdown: bool,
}

/// Bounded lazy worker pool: spawns threads on demand up to `max_workers`,
/// reuses idle threads across bursts, and retires them after `WORKER_IDLE_TIMEOUT`.
struct WorkerPool(Arc<WorkerPoolInner>);

struct WorkerPoolInner {
    state: Mutex<PoolState>,
    ready: Condvar,
    max_workers: usize,
    name: &'static str,
}

struct WorkerGuard(Arc<WorkerPoolInner>);

impl Drop for WorkerGuard {
    fn drop(&mut self) {
        if let Ok(mut state) = self.0.state.lock() {
            state.total_workers -= 1;
        }
    }
}

impl Drop for WorkerPool {
    fn drop(&mut self) {
        if let Ok(mut state) = self.0.state.lock() {
            state.shutdown = true;
            self.0.ready.notify_all();
        }
    }
}

impl WorkerPool {
    fn new(max_workers: usize, name: &'static str) -> Self {
        Self(Arc::new(WorkerPoolInner {
            state: Mutex::new(PoolState {
                queue: VecDeque::new(),
                total_workers: 0,
                idle_workers: 0,
                shutdown: false,
            }),
            ready: Condvar::new(),
            max_workers: max_workers.max(1),
            name,
        }))
    }

    fn try_submit(&self, job: impl FnOnce() + Send + 'static) -> io::Result<()> {
        let mut state = self.0.state.lock().unwrap();
        if state.shutdown {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "worker pool shut down",
            ));
        }
        if state.idle_workers > state.queue.len() {
            state.queue.push_back(Box::new(job));
            self.0.ready.notify_one();
            return Ok(());
        }
        if state.total_workers >= self.0.max_workers {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "worker pool at capacity",
            ));
        }
        state.total_workers += 1;
        drop(state);

        let inner = Arc::clone(&self.0);
        let initial_job: Job = Box::new(job);
        if let Err(error) = thread::Builder::new()
            .name(self.0.name.into())
            .spawn(move || {
                let _guard = WorkerGuard(Arc::clone(&inner));
                initial_job();
                inner.worker_loop();
            })
        {
            if let Ok(mut state) = self.0.state.lock() {
                state.total_workers -= 1;
            }
            return Err(error);
        }
        Ok(())
    }
}

impl WorkerPoolInner {
    fn worker_loop(&self) {
        loop {
            let next_job = {
                let mut state = self.state.lock().unwrap();
                loop {
                    if let Some(job) = state.queue.pop_front() {
                        break Some(job);
                    }
                    if state.shutdown {
                        break None;
                    }
                    state.idle_workers += 1;
                    let (next_state, wait_result) =
                        self.ready.wait_timeout(state, WORKER_IDLE_TIMEOUT).unwrap();
                    state = next_state;
                    state.idle_workers -= 1;
                    if let Some(job) = state.queue.pop_front() {
                        break Some(job);
                    }
                    if state.shutdown || wait_result.timed_out() {
                        break None;
                    }
                }
            };
            match next_job {
                Some(job) => job(),
                None => return,
            }
        }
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
    // Keep independent pools so idle TCP clients cannot starve UDP.
    thread::Builder::new()
        .name("dns-tcp".into())
        .spawn(move || accept_tcp(tcp, tcp_resolver, max_inflight))?;

    let udp_pool = WorkerPool::new(max_inflight, "dns-udp-worker");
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
        let opt_status = dns::inspect_opt(bytes);
        if let Some(response) = validate_query_edns(&query, opt_status) {
            send_udp(&udp, &response, peer);
            continue;
        }
        // Answer local, blocked, and cached queries inline so slow upstreams cannot starve them.
        if let Some(response) = resolver.resolve_local_or_cached(&query, bytes, opt_status) {
            let response = truncate_udp_if_needed(&query, opt_status, response);
            send_udp(&udp, &response, peer);
            continue;
        }
        let request = bytes.to_vec();
        let worker_query = query.clone();
        let (worker_resolver, worker_udp) = (Arc::clone(&resolver), Arc::clone(&udp));
        if let Err(error) = udp_pool.try_submit(move || {
            let response = worker_resolver.forward_or_servfail(
                &worker_query,
                &request,
                opt_status,
                Transport::Udp,
            );
            let response = truncate_udp_if_needed(&worker_query, opt_status, response);
            send_udp(&worker_udp, &response, peer);
        }) {
            if error.kind() != io::ErrorKind::WouldBlock {
                log_err!("DNS UDP worker spawn: {error}");
            }
            reply_overloaded(&udp, &query, opt_status, peer);
        }
    }
}

fn send_udp(socket: &UdpSocket, response: &[u8], peer: std::net::SocketAddr) {
    if let Err(error) = socket.send_to(response, peer) {
        log_err!("DNS UDP send {peer}: {error}");
    }
}

fn validate_query_edns(query: &dns::Query, opt_status: dns::OptStatus) -> Option<Vec<u8>> {
    match opt_status {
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
    opt_status: dns::OptStatus,
    peer: std::net::SocketAddr,
) {
    let mut response = dns::build_error_response(query, dns::RCODE_SERVFAIL, false);
    dns::append_edns_opt_for_status(opt_status, &mut response);
    send_udp(socket, &response, peer);
}

fn accept_tcp(listener: TcpListener, resolver: Arc<Resolver>, limit: usize) {
    let tcp_pool = WorkerPool::new(limit, "dns-tcp-worker");
    let mut last_overload_log: Option<Instant> = None;
    for connection in listener.incoming() {
        let stream = match connection {
            Ok(stream) => stream,
            Err(error) => {
                log_err!("DNS TCP accept: {error}");
                thread::sleep(IO_ERROR_BACKOFF);
                continue;
            }
        };
        let resolver = Arc::clone(&resolver);
        if let Err(error) = tcp_pool.try_submit(move || {
            let _ = serve_tcp(stream, &resolver);
        }) {
            let should_log =
                last_overload_log.is_none_or(|last| last.elapsed() >= OVERLOAD_LOG_INTERVAL);
            if should_log {
                last_overload_log = Some(Instant::now());
                if error.kind() == io::ErrorKind::WouldBlock {
                    log_err!("DNS TCP overloaded (limit={limit}), dropping connection");
                } else {
                    log_err!("DNS TCP worker spawn: {error}");
                }
            }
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

fn truncate_udp_if_needed(
    query: &dns::Query,
    opt_status: dns::OptStatus,
    response: Vec<u8>,
) -> Vec<u8> {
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
        if let Some(&resp_byte3) = response.get(3) {
            // Preserve RA, AD, and CD bits from the upstream response.
            truncated[3] =
                (truncated[3] & !(0x80 | 0x20 | 0x10)) | (resp_byte3 & (0x80 | 0x20 | 0x10));
        }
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
    let opt_status = dns::inspect_opt(bytes);
    if let Some(response) = validate_query_edns(&query, opt_status) {
        return Some(response);
    }
    let response = resolver.resolve(&query, bytes, opt_status, transport);
    if matches!(transport, Transport::Udp) {
        return Some(truncate_udp_if_needed(&query, opt_status, response));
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

        let truncated = truncate_udp_if_needed(&query, dns::inspect_opt(&raw_query), large.clone());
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
        let untouched =
            truncate_udp_if_needed(&query, dns::inspect_opt(&edns_query), large.clone());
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
        let truncated_ext = truncate_udp_if_needed(&query, dns::inspect_opt(&raw_query), ext_large);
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
        malformed_servfail[3] = 0x30 | dns::RCODE_SERVFAIL; // RA=0, AD=1, CD=1
        malformed_servfail[10..12].copy_from_slice(&1u16.to_be_bytes()); // ARCOUNT=1 with invalid RR
        let truncated =
            truncate_udp_if_needed(&query, dns::inspect_opt(&edns_do_query), malformed_servfail);
        assert_eq!(truncated[2] & 0x02, 0x02);
        assert_eq!(truncated[3] & 0xF0, 0x30); // RA=0, AD=1, CD=1 preserved
        assert_eq!(truncated[3] & 0x0F, dns::RCODE_SERVFAIL);
        assert!(dns::has_edns_do(&truncated));
    }

    #[test]
    fn worker_pool_reuses_workers_and_bounds_concurrency() {
        use std::sync::mpsc;

        let pool = WorkerPool::new(1, "test-worker");
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();

        pool.try_submit(move || {
            started_tx.send(thread::current().id()).unwrap();
            release_rx.recv().unwrap();
            done_tx.send(()).unwrap();
        })
        .unwrap();
        let first_id = started_rx.recv().unwrap();

        // While the single worker is busy, a second submission must be rejected immediately.
        let err = pool.try_submit(|| {}).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);

        release_tx.send(()).unwrap();
        done_rx.recv().unwrap();

        // Wait until the worker returns to idle and verify the next job reuses the thread.
        let wait_deadline = Instant::now() + Duration::from_secs(1);
        while pool.0.state.lock().unwrap().idle_workers < 1 {
            assert!(Instant::now() < wait_deadline, "worker did not become idle");
            thread::sleep(Duration::from_millis(1));
        }
        let (reuse_tx, reuse_rx) = mpsc::channel();
        pool.try_submit(move || {
            reuse_tx.send(thread::current().id()).unwrap();
        })
        .unwrap();
        assert_eq!(reuse_rx.recv().unwrap(), first_id);
        assert_eq!(pool.0.state.lock().unwrap().total_workers, 1);
    }
}
