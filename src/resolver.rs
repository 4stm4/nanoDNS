//! Resolver: decides how to answer a parsed DNS query.
//!
//! Resolution order (strict):
//!   1. captive mode (if enabled)
//!   2. static records from config
//!   3. router_name.domain (fallback if not overridden by a static record)
//!   4. leases from lease_file
//!   5. blocklist (if block_file is set)
//!   6. local zone with no matching record (authoritative NXDOMAIN)
//!   7. cache (if enabled)
//!   8. forward to upstream (upstream_file if present and non-empty, else config.upstream)
//!   9. SERVFAIL (if upstream is unreachable)
//!
//! Decoupled from packet parsing (`dns`). All methods take `&self` using
//! interior mutability (`Mutex`) so the resolver can be shared via `Arc`.
//! Upstream forwarding runs without holding any locks so a slow upstream never
//! blocks local lookups.

use std::collections::HashMap;
use std::fs::File;
use std::io::{ErrorKind, Read};
use std::net::{Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime};

use crate::blocklist::{self, Blocklist};
use crate::cache::Cache;
use crate::config::{self, BlockResponse, Config};
use crate::dns::{self, Query};
use crate::forward::{self, Transport};
use crate::leases::{self, Lease};

/// Minimum interval between file metadata checks.
const RELOAD_INTERVAL: Duration = Duration::from_secs(2);
/// Cache lifetime for resolved hostname upstreams.
const UPSTREAM_DNS_CACHE_TTL: Duration = Duration::from_secs(60);
/// Backoff before retrying a failed hostname upstream lookup while serving stale addresses.
const UPSTREAM_DNS_RETRY_BACKOFF: Duration = Duration::from_secs(5);

/// File identity fingerprint used for hot-reload change detection.
#[cfg(unix)]
type FileStat = (SystemTime, u64, u64);
#[cfg(not(unix))]
type FileStat = (SystemTime, u64);

fn file_stat(meta: &std::fs::Metadata) -> std::io::Result<FileStat> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok((meta.modified()?, meta.len(), meta.ino()))
    }
    #[cfg(not(unix))]
    {
        Ok((meta.modified()?, meta.len()))
    }
}

/// Shared state for a hot-reloaded file.
struct FileState<T> {
    path: Option<String>,
    data: T,
    last_reload: Instant,
    last_stat: Option<FileStat>,
    in_progress: bool,
}

/// Clears `in_progress` even if parsing or the callback panics.
struct ReloadGuard<'a, T>(&'a Mutex<FileState<T>>);

impl<T> Drop for ReloadGuard<'_, T> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.0.lock() {
            state.in_progress = false;
        }
    }
}

/// Open a file once and read its content together with the same inode's metadata (no TOCTOU).
fn read_file_with_stat(path: &str) -> std::io::Result<(String, FileStat)> {
    let mut file = File::open(path)?;
    let stat = file_stat(&file.metadata()?)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok((String::from_utf8_lossy(&bytes).into_owned(), stat))
}

/// Load initial file state; record `last_stat` only when reading succeeds.
fn load_initial_state<T>(
    path: Option<String>,
    label: &str,
    parse_fn: fn(&str) -> T,
    empty_fn: fn() -> T,
) -> Mutex<FileState<T>> {
    let (data, last_stat) = match &path {
        Some(p) => match read_file_with_stat(p) {
            Ok((text, stat)) => (parse_fn(&text), Some(stat)),
            Err(e) => {
                log_err!("{label}: failed to read {p}: {e} (skipping)");
                (empty_fn(), None)
            }
        },
        None => (empty_fn(), None),
    };
    Mutex::new(FileState {
        path,
        data,
        last_reload: Instant::now(),
        last_stat,
        in_progress: false,
    })
}

/// Reload a file without holding its mutex during disk I/O and parsing.
/// `in_progress` prevents overlapping reloads and stale overwrites.
/// Transient read errors preserve the previous working state.
fn maybe_reload<T>(
    mutex: &Mutex<FileState<T>>,
    label: &str,
    clear_on_not_found: Option<fn() -> T>,
    respect_interval: bool,
    parse_fn: fn(&str) -> T,
    on_reloaded: impl FnOnce(&str, &T),
) {
    let (path, last_stat) = {
        let mut state = mutex.lock().unwrap();
        let Some(path) = state.path.clone() else {
            return;
        };
        if state.in_progress || (respect_interval && state.last_reload.elapsed() < RELOAD_INTERVAL)
        {
            return;
        }
        state.last_reload = Instant::now();
        state.in_progress = true;
        (path, state.last_stat)
    };
    let _reload_guard = ReloadGuard(mutex);

    let stat = match std::fs::metadata(&path).and_then(|m| file_stat(&m)) {
        Ok(stat) => stat,
        Err(e) => {
            if e.kind() == ErrorKind::NotFound
                && last_stat.is_some()
                && let Some(empty) = clear_on_not_found
            {
                let old = {
                    let mut state = mutex.lock().unwrap();
                    let old = std::mem::replace(&mut state.data, empty());
                    state.last_stat = None;
                    old
                };
                drop(old);
                log_err!("{label}: file {path} removed, clearing cached entries");
            }
            return;
        }
    };
    if Some(stat) == last_stat {
        return;
    }

    match read_file_with_stat(&path) {
        Ok((text, stat)) => {
            if Some(stat) == last_stat {
                return;
            }
            let new_data = parse_fn(&text);
            on_reloaded(&path, &new_data);
            let old = {
                let mut state = mutex.lock().unwrap();
                let old = std::mem::replace(&mut state.data, new_data);
                state.last_stat = Some(stat);
                old
            };
            drop(old);
        }
        Err(e) => {
            if e.kind() == ErrorKind::NotFound
                && last_stat.is_some()
                && let Some(empty) = clear_on_not_found
            {
                let old = {
                    let mut state = mutex.lock().unwrap();
                    let old = std::mem::replace(&mut state.data, empty());
                    state.last_stat = None;
                    old
                };
                drop(old);
                log_err!("{label}: file {path} removed, clearing cached entries");
            } else {
                log_err!("{label}: failed to reload {path}: {e} (keeping previous data)");
            }
        }
    }
}

/// Parse `upstream_file`: supports `ip:port` (port > 0) and bare IPs (port 53).
fn parse_upstreams(text: &str) -> Vec<String> {
    let mut servers = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Ok(Some(addr)) = config::parse_numeric_upstream(line) {
            servers.push(addr);
        }
    }
    servers
}

/// Only cache responses to recursive, checking-enabled queries (`RD=1`, `CD=0`).
fn should_use_cache(query: &Query) -> bool {
    let flags = query.header.flags;
    flags & 0x0100 != 0 && flags & 0x0010 == 0
}

/// Prepare a cache-safe copy of an upstream reply in a single pass (QR=1, not truncated,
/// non-referral, NOERROR/NXDOMAIN, and valid/absent trailing EDNS0 OPT record).
fn cacheable_response(resp: &[u8]) -> Option<Vec<u8>> {
    if resp.len() < 12 || resp[2] & 0x80 == 0 || resp[2] & 2 != 0 {
        return None;
    }
    let aa = resp[2] & 0x04 != 0;
    let ra = resp[3] & 0x80 != 0;
    let ancount = u16::from_be_bytes([resp[6], resp[7]]);
    if !ra && !aa && ancount == 0 {
        return None;
    }
    let (rcode, has_ecs, stripped) = dns::strip_trailing_opt_with_rcode(resp)?;
    if has_ecs
        || (rcode != u16::from(dns::RCODE_NOERROR) && rcode != u16::from(dns::RCODE_NXDOMAIN))
    {
        return None;
    }
    Some(stripped)
}

#[cfg(test)]
fn should_cache_response(resp: &[u8]) -> bool {
    cacheable_response(resp).is_some()
}

/// Echo an EDNS0 OPT record when the client sent an EDNS0 query.
fn finish_local(opt_status: dns::OptStatus, mut response: Vec<u8>) -> Vec<u8> {
    dns::append_edns_opt_for_status(opt_status, &mut response);
    response
}

/// Cached state for a hostname-based upstream with single-flight coalescing.
enum HostLookupState {
    Ready {
        addrs: Vec<SocketAddr>,
        expires_at: Instant,
    },
    Failed {
        message: String,
        expires_at: Instant,
    },
    InFlight {
        stale: Option<Vec<SocketAddr>>,
    },
}

struct UpstreamDnsCache {
    entries: Mutex<HashMap<String, HostLookupState>>,
    ready: Condvar,
}

impl UpstreamDnsCache {
    fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            ready: Condvar::new(),
        }
    }
}

/// Clears an `InFlight` entry and wakes waiters even if lookup panics.
struct LookupGuard<'a> {
    cache: &'a UpstreamDnsCache,
    upstream: &'a str,
    stale: Option<Vec<SocketAddr>>,
    active: bool,
}

impl Drop for LookupGuard<'_> {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        if let Ok(mut map) = self.cache.entries.lock() {
            if let Some(addrs) = self.stale.take() {
                if let Some(expires_at) = Instant::now().checked_add(UPSTREAM_DNS_RETRY_BACKOFF) {
                    map.insert(
                        self.upstream.to_string(),
                        HostLookupState::Ready { addrs, expires_at },
                    );
                } else {
                    map.remove(self.upstream);
                }
            } else {
                map.remove(self.upstream);
            }
            self.cache.ready.notify_all();
        }
    }
}

/// Resolver state: config, leases, blocklist, upstream_file, upstream DNS cache, and response cache.
pub struct Resolver {
    config: Config,
    leases: Mutex<FileState<HashMap<String, Lease>>>,
    blocklist: Mutex<FileState<Blocklist>>,
    upstreams: Mutex<FileState<Vec<String>>>,
    resolved_upstreams: UpstreamDnsCache,
    cache: Mutex<Cache>,
    router_fqdn: String,
    domain_suffix: String,
    background_reload: AtomicBool,
}

impl Resolver {
    /// Build a resolver; missing lease/blocklist/upstream files are non-fatal.
    pub fn new(config: Config) -> Self {
        let leases = load_initial_state(
            config.lease_file.clone(),
            "leases",
            leases::parse,
            HashMap::new,
        );
        let blocklist = load_initial_state(
            config.block_file.clone(),
            "blocklist",
            blocklist::parse,
            Blocklist::default,
        );
        {
            let list = &blocklist.lock().unwrap().data;
            if !list.is_empty() {
                log_info!("blocklist: loaded {} rules", list.len());
            }
        }
        let upstreams = load_initial_state(
            config.upstream_file.clone(),
            "upstream",
            parse_upstreams,
            Vec::new,
        );
        let resolved_upstreams = UpstreamDnsCache::new();

        let cache = Mutex::new(Cache::new(
            config.cache,
            config.cache_max_entries,
            config.cache_ttl,
        ));
        let router_fqdn = config.router_fqdn();
        let domain_suffix = format!(".{}", config.domain);
        Resolver {
            config,
            leases,
            blocklist,
            upstreams,
            resolved_upstreams,
            cache,
            router_fqdn,
            domain_suffix,
            background_reload: AtomicBool::new(false),
        }
    }

    /// Start a background thread to hot-reload dynamic files off the UDP fast path.
    pub fn start_reload_thread(self: &Arc<Self>) {
        let has_files = self.config.lease_file.is_some()
            || self.config.block_file.is_some()
            || self.config.upstream_file.is_some();
        if !has_files {
            return;
        }
        let weak = Arc::downgrade(self);
        match std::thread::Builder::new()
            .name("dns-reload".into())
            .spawn(move || {
                loop {
                    std::thread::sleep(RELOAD_INTERVAL);
                    let Some(resolver) = weak.upgrade() else {
                        break;
                    };
                    resolver.reload_files(false);
                }
            }) {
            Ok(_) => {
                self.background_reload.store(true, Ordering::Release);
            }
            Err(e) => {
                log_err!(
                    "reload: failed to spawn background thread: {e} (falling back to inline reload)"
                );
            }
        }
    }

    /// Reload all configured dynamic files (`leases`, `blocklist`, `upstream_file`).
    fn reload_files(&self, respect_interval: bool) {
        if self.config.lease_file.is_some() {
            maybe_reload(
                &self.leases,
                "leases",
                None,
                respect_interval,
                leases::parse,
                |path, _| {
                    log_info!("leases: reloaded {}", path);
                },
            );
        }
        if self.config.block_file.is_some() {
            maybe_reload(
                &self.blocklist,
                "blocklist",
                None,
                respect_interval,
                blocklist::parse,
                |path, list| {
                    log_info!("blocklist: reloaded {} ({} rules)", path, list.len());
                },
            );
        }
        if self.config.upstream_file.is_some() {
            maybe_reload(
                &self.upstreams,
                "upstream",
                Some(Vec::new),
                respect_interval,
                parse_upstreams,
                |path, servers| {
                    log_info!("upstream: reloaded {} ({} servers)", path, servers.len());
                },
            );
        }
    }

    fn cache_enabled(&self) -> bool {
        self.config.cache && self.config.cache_ttl > 0
    }

    /// Check whether a domain is blocked (reloading the blocklist file inline if no reload thread runs).
    fn is_blocked(&self, name: &str) -> bool {
        if !self.background_reload.load(Ordering::Acquire) {
            maybe_reload(
                &self.blocklist,
                "blocklist",
                None,
                true,
                blocklist::parse,
                |path, list| {
                    log_info!("blocklist: reloaded {} ({} rules)", path, list.len());
                },
            );
        }
        self.blocklist.lock().unwrap().data.is_blocked(name)
    }

    /// Return active upstreams (`upstream_file` if non-empty, otherwise `config.upstream`).
    fn current_upstreams(&self) -> Vec<String> {
        if !self.background_reload.load(Ordering::Acquire) {
            maybe_reload(
                &self.upstreams,
                "upstream",
                Some(Vec::new),
                true,
                parse_upstreams,
                |path, servers| {
                    log_info!("upstream: reloaded {} ({} servers)", path, servers.len());
                },
            );
        }
        let guard = self.upstreams.lock().unwrap();
        if !guard.data.is_empty() {
            guard.data.clone()
        } else {
            self.config.upstream.clone()
        }
    }

    /// Resolve a single upstream to numeric `SocketAddr` values with single-flight caching
    /// bounded by `deadline` for waiting callers.
    fn resolve_upstream(
        &self,
        upstream: &str,
        deadline: Instant,
    ) -> Result<Vec<SocketAddr>, std::io::Error> {
        if let Ok(Some(addr)) = config::parse_numeric_upstream(upstream) {
            return Ok(vec![addr.parse().map_err(std::io::Error::other)?]);
        }
        let stale = {
            let mut map = self.resolved_upstreams.entries.lock().unwrap();
            loop {
                let now = Instant::now();
                match map.get(upstream) {
                    Some(HostLookupState::Ready { addrs, expires_at }) if *expires_at > now => {
                        return Ok(addrs.clone());
                    }
                    Some(HostLookupState::Failed {
                        message,
                        expires_at,
                    }) if *expires_at > now => {
                        return Err(std::io::Error::other(message.clone()));
                    }
                    Some(HostLookupState::InFlight { stale: Some(addrs) }) => {
                        return Ok(addrs.clone());
                    }
                    Some(HostLookupState::InFlight { stale: None }) => {
                        let remaining = dns::remaining_timeout(
                            deadline,
                            "upstream DNS lookup deadline exceeded",
                        )?;
                        let (next_map, wait_result) = self
                            .resolved_upstreams
                            .ready
                            .wait_timeout(map, remaining)
                            .unwrap();
                        map = next_map;
                        if wait_result.timed_out() {
                            return Err(std::io::Error::new(
                                ErrorKind::TimedOut,
                                "upstream DNS lookup deadline exceeded",
                            ));
                        }
                    }
                    _ => {
                        let stale = match map.remove(upstream) {
                            Some(HostLookupState::Ready { addrs, .. }) => Some(addrs),
                            Some(HostLookupState::InFlight { stale }) => stale,
                            _ => None,
                        };
                        map.insert(
                            upstream.to_string(),
                            HostLookupState::InFlight {
                                stale: stale.clone(),
                            },
                        );
                        break stale;
                    }
                }
            }
        };
        let mut guard = LookupGuard {
            cache: &self.resolved_upstreams,
            upstream,
            stale: stale.clone(),
            active: true,
        };
        let lookup = upstream
            .to_socket_addrs()
            .map(|iter| iter.collect::<Vec<_>>());
        let now = Instant::now();
        let (state, result) = match lookup {
            Ok(addrs) if !addrs.is_empty() => {
                let state = now.checked_add(UPSTREAM_DNS_CACHE_TTL).map(|expires_at| {
                    HostLookupState::Ready {
                        addrs: addrs.clone(),
                        expires_at,
                    }
                });
                (state, Ok(addrs))
            }
            Ok(_) => {
                let message = format!("upstream '{upstream}' resolved to no addresses");
                if let Some(addrs) = stale {
                    let state = now
                        .checked_add(UPSTREAM_DNS_RETRY_BACKOFF)
                        .map(|expires_at| HostLookupState::Ready {
                            addrs: addrs.clone(),
                            expires_at,
                        });
                    (state, Ok(addrs))
                } else {
                    let state = now
                        .checked_add(UPSTREAM_DNS_RETRY_BACKOFF)
                        .map(|expires_at| HostLookupState::Failed {
                            message: message.clone(),
                            expires_at,
                        });
                    (
                        state,
                        Err(std::io::Error::new(ErrorKind::NotFound, message)),
                    )
                }
            }
            Err(e) => {
                if let Some(addrs) = stale {
                    let state = now
                        .checked_add(UPSTREAM_DNS_RETRY_BACKOFF)
                        .map(|expires_at| HostLookupState::Ready {
                            addrs: addrs.clone(),
                            expires_at,
                        });
                    (state, Ok(addrs))
                } else {
                    let state = now
                        .checked_add(UPSTREAM_DNS_RETRY_BACKOFF)
                        .map(|expires_at| HostLookupState::Failed {
                            message: e.to_string(),
                            expires_at,
                        });
                    (state, Err(e))
                }
            }
        };
        {
            let mut map = self.resolved_upstreams.entries.lock().unwrap();
            guard.active = false;
            if let Some(next_state) = state {
                map.insert(upstream.to_string(), next_state);
            } else {
                map.remove(upstream);
            }
            self.resolved_upstreams.ready.notify_all();
        }
        result
    }

    /// Return whether `name` belongs to the local zone (`domain` or `*.domain`).
    fn is_local_zone(&self, name: &str) -> bool {
        name == self.config.domain || name.ends_with(&self.domain_suffix)
    }

    /// Look up a local A record (static / router / leases) bypassing the cache.
    fn local_a(&self, name: &str) -> Option<(Ipv4Addr, u32)> {
        // 2. Static records (may override router_fqdn IP/TTL).
        for rec in &self.config.records {
            if rec.name == name {
                return Some((rec.ip, rec.ttl));
            }
        }
        // 3. Router record.
        if name == self.router_fqdn {
            return Some((self.config.router_ip, 60));
        }
        // 4. Leases: hostname is the name with the ".domain" suffix stripped.
        if let Some(host) = name.strip_suffix(&self.domain_suffix) {
            if !self.background_reload.load(Ordering::Acquire) {
                maybe_reload(
                    &self.leases,
                    "leases",
                    None,
                    true,
                    leases::parse,
                    |path, _| {
                        log_info!("leases: reloaded {}", path);
                    },
                );
            }
            let store = self.leases.lock().unwrap();
            if let Some(lease) = store.data.get(host) {
                let now = leases::unix_now();
                // Skip expired leases (0 = never expires).
                if lease.expires_at == 0 {
                    return Some((lease.ip, 60));
                }
                if lease.expires_at > now {
                    let ttl = lease.expires_at.saturating_sub(now).min(60) as u32;
                    return Some((lease.ip, ttl));
                }
            }
        }
        None
    }

    /// Resolve a query from local data, blocklist, or cache without any upstream network I/O.
    ///
    /// Returns `None` when the query must be forwarded upstream.
    pub fn resolve_local_or_cached(
        &self,
        query: &Query,
        raw: &[u8],
        opt_status: dns::OptStatus,
    ) -> Option<Vec<u8>> {
        let name = query.question.name.as_str();
        let qtype = query.question.qtype;
        let qclass = query.question.qclass;
        let is_in = qclass == dns::CLASS_IN;
        let is_a_in = qtype == dns::TYPE_A && is_in;

        // 1. Captive mode: every A/IN query returns captive_ip;
        // non-A/non-IN queries use cache if enabled, then forward upstream.
        if self.config.captive {
            if is_a_in {
                if self.config.log_queries {
                    log_info!("resolve: captive {} -> {}", name, self.config.captive_ip);
                }
                return Some(finish_local(
                    opt_status,
                    dns::build_a_response(query, self.config.captive_ip, 60, true),
                ));
            }
            return self.lookup_cache(query, raw, opt_status);
        }

        // 2-4. Local records (authoritative). Local entries beat the blocklist
        // so users cannot accidentally block their own services.
        if is_in && let Some((ip, ttl)) = self.local_a(name) {
            if is_a_in {
                if self.config.log_queries {
                    log_info!("resolve: local {} -> {}", name, ip);
                }
                return Some(finish_local(
                    opt_status,
                    dns::build_a_response(query, ip, ttl, true),
                ));
            }
            // Return NODATA for non-A queries on existing local names so
            // AAAA/TXT queries do not leak upstream.
            return Some(finish_local(
                opt_status,
                dns::build_error_response(query, dns::RCODE_NOERROR, true),
            ));
        }

        // 5. Blocklist: blocked names are never forwarded or cached.
        if self.is_blocked(name) {
            if self.config.log_queries {
                log_info!("resolve: blocked {}", name);
            }
            let resp = match self.config.block_response {
                BlockResponse::NxDomain => {
                    dns::build_error_response(query, dns::RCODE_NXDOMAIN, true)
                }
                BlockResponse::Ip(ip) if is_a_in => dns::build_a_response(query, ip, 60, true),
                // Non-A queries for sinkholed domains return NODATA so they do not
                // leak upstream or trigger negative NXDOMAIN caching for A.
                BlockResponse::Ip(_) => dns::build_error_response(query, dns::RCODE_NOERROR, true),
            };
            return Some(finish_local(opt_status, resp));
        }

        // 6. Unknown name in the local zone -> authoritative NXDOMAIN.
        if is_in && self.is_local_zone(name) {
            if self.config.log_queries {
                log_info!("resolve: NXDOMAIN {} (local zone, no record)", name);
            }
            return Some(finish_local(
                opt_status,
                dns::build_error_response(query, dns::RCODE_NXDOMAIN, true),
            ));
        }

        // 7. Cache lookup (only when RD=1 and CD=0).
        self.lookup_cache(query, raw, opt_status)
    }

    /// Resolve a query and return raw wire response bytes.
    ///
    /// `raw` is the original query packet forwarded verbatim to upstreams.
    pub fn resolve(
        &self,
        query: &Query,
        raw: &[u8],
        opt_status: dns::OptStatus,
        transport: Transport,
    ) -> Vec<u8> {
        self.resolve_local_or_cached(query, raw, opt_status)
            .unwrap_or_else(|| self.forward_or_servfail(query, raw, opt_status, transport))
    }

    /// Look up a cacheable query, rewrite ID/RD/AD/qname casing, and echo a bare OPT for EDNS0 clients.
    fn lookup_cache(
        &self,
        query: &Query,
        raw: &[u8],
        opt_status: dns::OptStatus,
    ) -> Option<Vec<u8>> {
        if !self.cache_enabled() || !should_use_cache(query) {
            return None;
        }
        let (query_has_edns, dnssec_ok, has_ecs) = match opt_status {
            dns::OptStatus::Version0 {
                dnssec_ok, has_ecs, ..
            } => (true, dnssec_ok, has_ecs),
            _ => (false, false, false),
        };
        if has_ecs {
            return None;
        }
        let name = query.question.name.as_str();
        let qtype = query.question.qtype;
        let qclass = query.question.qclass;
        let authentic_data = query.header.flags & 0x0020 != 0;
        let mut cached =
            self.cache
                .lock()
                .unwrap()
                .get(name, qtype, qclass, dnssec_ok, authentic_data)?;
        // Rewrite DNS transaction ID, RD bit, AD bit (RFC 6840 §5.7), and question casing.
        if cached.len() >= 4 {
            let id = query.header.id.to_be_bytes();
            cached[0] = id[0];
            cached[1] = id[1];
            let rd = ((query.header.flags >> 8) as u8) & 0x01;
            cached[2] = (cached[2] & !0x01) | rd;
            if !authentic_data && !dnssec_ok {
                cached[3] &= !0x20;
            }
        }
        dns::rewrite_question_name(&mut cached, raw);
        if query_has_edns {
            dns::append_edns_opt(&mut cached, dns::MAX_UDP_EDNS as u16, 0, dnssec_ok);
        }
        if self.config.log_queries {
            log_info!("resolve: cache hit {}", name);
        }
        Some(cached)
    }

    fn maybe_cache_response(&self, query: &Query, opt_status: dns::OptStatus, resp: &[u8]) {
        if !self.cache_enabled() || !should_use_cache(query) {
            return;
        }
        let (dnssec_ok, has_ecs) = match opt_status {
            dns::OptStatus::Version0 {
                dnssec_ok, has_ecs, ..
            } => (dnssec_ok, has_ecs),
            _ => (false, false),
        };
        if has_ecs {
            return;
        }
        let Some(cacheable) = cacheable_response(resp) else {
            return;
        };
        let authentic_data = query.header.flags & 0x0020 != 0;
        self.cache.lock().unwrap().put(
            &query.question.name,
            query.question.qtype,
            query.question.qclass,
            dnssec_ok,
            authentic_data,
            cacheable,
        );
    }

    /// Forward upstream and cache eligible responses; return SERVFAIL on failure.
    ///
    /// Network I/O runs with no locks held; the cache mutex is only acquired for insertion.
    pub fn forward_or_servfail(
        &self,
        query: &Query,
        raw: &[u8],
        opt_status: dns::OptStatus,
        transport: Transport,
    ) -> Vec<u8> {
        let raw_upstreams = self.current_upstreams();
        let result =
            forward::forward_with_resolver(raw, &raw_upstreams, transport, |upstream, deadline| {
                self.resolve_upstream(upstream, deadline)
            });
        match result {
            Ok(resp) => {
                self.maybe_cache_response(query, opt_status, &resp);
                resp
            }
            Err(e) => {
                log_err!("resolve: SERVFAIL {}: {}", query.question.name, e);
                // SERVFAIL is not authoritative.
                finish_local(
                    opt_status,
                    dns::build_error_response(query, dns::RCODE_SERVFAIL, false),
                )
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::StaticRecord;
    use crate::dns::{CLASS_IN, TYPE_A};

    /// Build a Query directly for resolver unit tests.
    fn query(name: &str, qtype: u16) -> Query {
        Query {
            header: dns::Header {
                id: 1,
                flags: 0x0100,
                qdcount: 1,
                ancount: 0,
                nscount: 0,
                arcount: 0,
            },
            question: dns::Question {
                name: name.to_string(),
                qtype,
                qclass: CLASS_IN,
            },
        }
    }

    /// Extract the IPv4 address from the end of an A response.
    fn answer_ip(resp: &[u8]) -> Ipv4Addr {
        let n = resp.len();
        Ipv4Addr::new(resp[n - 4], resp[n - 3], resp[n - 2], resp[n - 1])
    }

    fn rcode(resp: &[u8]) -> u8 {
        (u16::from_be_bytes([resp[2], resp[3]]) & 0x000F) as u8
    }

    fn base_config() -> Config {
        Config {
            domain: "lan".to_string(),
            router_name: "router".to_string(),
            router_ip: Ipv4Addr::new(192, 168, 4, 1),
            records: vec![StaticRecord {
                name: "admin.lan".to_string(),
                ip: Ipv4Addr::new(192, 168, 4, 5),
                ttl: 60,
            }],
            ..Config::default()
        }
    }

    /// Insert a lease directly into the resolver table for tests.
    fn insert_lease(r: &Resolver, host: &str, ip: Ipv4Addr, expires_at: u64) {
        r.leases.lock().unwrap().data.insert(
            host.to_string(),
            Lease {
                ip,
                hostname: host.to_string(),
                expires_at,
            },
        );
    }

    /// Replace the resolver blocklist with parsed text for tests.
    fn set_blocklist(r: &Resolver, text: &str) {
        r.blocklist.lock().unwrap().data = crate::blocklist::parse(text);
    }

    #[test]
    fn resolve_router() {
        let r = Resolver::new(base_config());
        let resp = r.resolve(
            &query("router.lan", TYPE_A),
            &[],
            dns::OptStatus::Absent,
            Transport::Udp,
        );
        assert_eq!(answer_ip(&resp), Ipv4Addr::new(192, 168, 4, 1));
        // Local answer must be authoritative.
        let flags = u16::from_be_bytes([resp[2], resp[3]]);
        assert_eq!(flags & 0x0400, 0x0400);
    }

    #[test]
    fn resolve_static_record() {
        let r = Resolver::new(base_config());
        let resp = r.resolve(
            &query("admin.lan", TYPE_A),
            &[],
            dns::OptStatus::Absent,
            Transport::Udp,
        );
        assert_eq!(answer_ip(&resp), Ipv4Addr::new(192, 168, 4, 5));
    }

    #[test]
    fn resolve_lease_hostname() {
        let r = Resolver::new(base_config());
        insert_lease(&r, "phone", Ipv4Addr::new(192, 168, 4, 23), 0);
        let resp = r.resolve(
            &query("phone.lan", TYPE_A),
            &[],
            dns::OptStatus::Absent,
            Transport::Udp,
        );
        assert_eq!(answer_ip(&resp), Ipv4Addr::new(192, 168, 4, 23));
    }

    #[test]
    fn expired_lease_is_nxdomain() {
        let r = Resolver::new(base_config());
        // expires_at = 1 (in the past) — lease must not resolve.
        insert_lease(&r, "ghostphone", Ipv4Addr::new(192, 168, 4, 99), 1);
        let resp = r.resolve(
            &query("ghostphone.lan", TYPE_A),
            &[],
            dns::OptStatus::Absent,
            Transport::Udp,
        );
        assert_eq!(rcode(&resp), dns::RCODE_NXDOMAIN);
    }

    #[test]
    fn unknown_local_zone_is_nxdomain() {
        let r = Resolver::new(base_config());
        let resp = r.resolve(
            &query("ghost.lan", TYPE_A),
            &[],
            dns::OptStatus::Absent,
            Transport::Udp,
        );
        assert_eq!(rcode(&resp), dns::RCODE_NXDOMAIN);
    }

    #[test]
    fn blocked_domain_returns_sinkhole_ip() {
        let r = Resolver::new(base_config()); // default block_response = 0.0.0.0
        set_blocklist(&r, "ads.doubleclick.net\n");
        let resp = r.resolve(
            &query("ads.doubleclick.net", TYPE_A),
            &[],
            dns::OptStatus::Absent,
            Transport::Udp,
        );
        assert_eq!(answer_ip(&resp), Ipv4Addr::UNSPECIFIED);
    }

    #[test]
    fn blocked_domain_can_return_nxdomain() {
        let mut cfg = base_config();
        cfg.block_response = crate::config::BlockResponse::NxDomain;
        let r = Resolver::new(cfg);
        set_blocklist(&r, "*.adserver.com\n");
        let resp = r.resolve(
            &query("track.adserver.com", TYPE_A),
            &[],
            dns::OptStatus::Absent,
            Transport::Udp,
        );
        assert_eq!(rcode(&resp), dns::RCODE_NXDOMAIN);
    }

    #[test]
    fn local_record_beats_blocklist() {
        let r = Resolver::new(base_config());
        // admin.lan is present in both static records and the blocklist.
        set_blocklist(&r, "admin.lan\n");
        let resp = r.resolve(
            &query("admin.lan", TYPE_A),
            &[],
            dns::OptStatus::Absent,
            Transport::Udp,
        );
        assert_eq!(answer_ip(&resp), Ipv4Addr::new(192, 168, 4, 5));
    }

    #[test]
    fn captive_returns_captive_ip() {
        let mut cfg = base_config();
        cfg.captive = true;
        cfg.captive_ip = Ipv4Addr::new(10, 0, 0, 1);
        let r = Resolver::new(cfg);
        // Even arbitrary external domains return captive_ip in captive mode.
        let resp = r.resolve(
            &query("example.com", TYPE_A),
            &[],
            dns::OptStatus::Absent,
            Transport::Udp,
        );
        assert_eq!(answer_ip(&resp), Ipv4Addr::new(10, 0, 0, 1));
    }

    #[test]
    fn captive_non_a_uses_cache_when_enabled() {
        let mut cfg = base_config();
        cfg.captive = true;
        cfg.cache = true;
        cfg.upstream = vec![];
        let r = Resolver::new(cfg);
        let type_aaaa = 28;
        let mut cached = vec![0u8; 12];
        cached[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
        cached[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        r.cache
            .lock()
            .unwrap()
            .put("example.com", type_aaaa, CLASS_IN, false, false, cached);
        let mut q = query("example.com", type_aaaa);
        q.header.id = 0x1234;
        let resp = r.resolve(&q, &[], dns::OptStatus::Absent, Transport::Udp);
        assert_eq!(u16::from_be_bytes([resp[0], resp[1]]), 0x1234);
        assert_eq!(rcode(&resp), dns::RCODE_NOERROR);
    }

    #[test]
    fn cache_lookup_respects_rd_cd_and_do_flags() {
        let mut cfg = base_config();
        cfg.cache = true;
        let r = Resolver::new(cfg);
        let mut cached = vec![0u8; 12];
        cached[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
        cached[2..4].copy_from_slice(&0x8080u16.to_be_bytes()); // RD=0 in stored reply
        r.cache
            .lock()
            .unwrap()
            .put("example.com", TYPE_A, CLASS_IN, false, false, cached);

        let mut rd_zero = query("example.com", TYPE_A);
        rd_zero.header.flags = 0x0000; // RD=0
        assert!(
            r.lookup_cache(&rd_zero, &[], dns::OptStatus::Absent)
                .is_none()
        );

        let mut cd_one = query("example.com", TYPE_A);
        cd_one.header.flags = 0x0110; // RD=1, CD=1
        assert!(
            r.lookup_cache(&cd_one, &[], dns::OptStatus::Absent)
                .is_none()
        );

        // EDNS0 DO=1 must miss the DO=0 entry.
        let mut do_query = vec![0u8; 12];
        do_query[10..12].copy_from_slice(&1u16.to_be_bytes());
        do_query.push(0);
        do_query.extend_from_slice(&41u16.to_be_bytes());
        do_query.extend_from_slice(&1232u16.to_be_bytes());
        do_query.extend_from_slice(&[0, 0, 0x80, 0]);
        do_query.extend_from_slice(&0u16.to_be_bytes());
        let q = query("example.com", TYPE_A);
        assert!(
            r.lookup_cache(&q, &do_query, dns::inspect_opt(&do_query))
                .is_none()
        );

        // Normal RD=1, CD=0, DO=0 query hits cache and gets RD=1 rewritten.
        let hit = r.lookup_cache(&q, &[], dns::OptStatus::Absent).unwrap();
        assert_eq!(hit[2] & 0x01, 0x01);
    }

    #[test]
    fn lease_ttl_is_capped_to_remaining_lifetime() {
        let r = Resolver::new(base_config());
        let expires_at = leases::unix_now() + 15;
        insert_lease(&r, "short", Ipv4Addr::new(192, 168, 4, 33), expires_at);
        let (_, ttl) = r.local_a("short.lan").unwrap();
        assert!(ttl > 0 && ttl <= 15);
    }

    #[test]
    fn local_zone_non_a_does_not_leak_upstream() {
        let r = Resolver::new(base_config());
        let type_aaaa = 28;
        // Existing local name -> authoritative NODATA.
        let existing = r.resolve(
            &query("router.lan", type_aaaa),
            &[],
            dns::OptStatus::Absent,
            Transport::Udp,
        );
        assert_eq!(rcode(&existing), dns::RCODE_NOERROR);
        assert_eq!(u16::from_be_bytes([existing[6], existing[7]]), 0);
        assert_eq!(existing[2] & 0x04, 0x04);
        // Missing name in local zone -> authoritative NXDOMAIN.
        let missing = r.resolve(
            &query("ghost.lan", type_aaaa),
            &[],
            dns::OptStatus::Absent,
            Transport::Udp,
        );
        assert_eq!(rcode(&missing), dns::RCODE_NXDOMAIN);
        assert_eq!(missing[2] & 0x04, 0x04);
    }

    #[test]
    fn blocked_non_a_with_sinkhole_ip_returns_nodata() {
        let r = Resolver::new(base_config());
        set_blocklist(&r, "ads.example.com\n");
        let resp = r.resolve(
            &query("ads.example.com", 28),
            &[],
            dns::OptStatus::Absent,
            Transport::Udp,
        );
        assert_eq!(rcode(&resp), dns::RCODE_NOERROR);
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 0);
        assert_eq!(resp[2] & 0x04, 0x04);
    }

    #[test]
    fn parse_upstreams_accepts_bare_ips_and_socket_addrs() {
        let parsed = parse_upstreams(
            "# dhcp\n1.1.1.1\n1.1.1.1:0\n8.8.4.4:5353\n2001:4860:4860::8888\n[::1]:5353\n[::1]:0\nbad\n",
        );
        assert_eq!(
            parsed,
            vec![
                "1.1.1.1:53",
                "8.8.4.4:5353",
                "[2001:4860:4860::8888]:53",
                "[::1]:5353",
            ]
        );
    }

    #[test]
    fn should_cache_only_non_truncated_noerror_or_nxdomain() {
        let make = |flags: u16| {
            let mut resp = vec![0u8; 12];
            resp[2..4].copy_from_slice(&flags.to_be_bytes());
            resp
        };
        assert!(should_cache_response(&make(0x8180))); // NOERROR
        assert!(should_cache_response(&make(0x8183))); // NXDOMAIN
        assert!(!should_cache_response(&make(0x0180))); // QR=0
        assert!(!should_cache_response(&make(0x8380))); // TC=1
        assert!(!should_cache_response(&make(0x8182))); // SERVFAIL
        assert!(!should_cache_response(&make(0x8185))); // REFUSED
        assert!(!should_cache_response(&make(0x8100))); // referral: RA=0, AA=0, ANCOUNT=0
        assert!(!should_cache_response(&[0, 1, 0x81, 0x80])); // too short

        // Malformed Additional section (ARCOUNT=1 with truncated RR) must not be cached.
        let mut malformed_ar = make(0x8180);
        malformed_ar[10..12].copy_from_slice(&1u16.to_be_bytes());
        assert!(!should_cache_response(&malformed_ar));

        // EDNS0 extended RCODE BADVERS (16) has low bits == 0 and must not be cached.
        let mut badvers = make(0x8180);
        badvers[10..12].copy_from_slice(&1u16.to_be_bytes()); // ARCOUNT=1
        badvers.push(0); // root owner
        badvers.extend_from_slice(&41u16.to_be_bytes()); // OPT
        badvers.extend_from_slice(&1232u16.to_be_bytes());
        badvers.extend_from_slice(&[1, 0, 0, 0]); // ext_rcode=1 -> RCODE=16
        badvers.extend_from_slice(&0u16.to_be_bytes()); // RDLENGTH=0
        assert!(!should_cache_response(&badvers));
    }

    struct TempFileGuard(std::path::PathBuf);

    impl Drop for TempFileGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    #[test]
    fn blocklist_reload_keeps_previous_data_when_file_deleted() {
        let path = std::env::temp_dir().join(format!(
            "nanodns-blocklist-test-{}-{}.txt",
            std::process::id(),
            leases::unix_now()
        ));
        let _guard = TempFileGuard(path.clone());
        std::fs::write(&path, "ads.example.com\n").unwrap();
        let cfg = Config {
            block_file: Some(path.to_string_lossy().into_owned()),
            ..base_config()
        };
        let r = Resolver::new(cfg);
        assert!(r.is_blocked("ads.example.com"));

        std::fs::remove_file(&path).unwrap();
        // Force RELOAD_INTERVAL to elapse.
        r.blocklist.lock().unwrap().last_reload = Instant::now() - RELOAD_INTERVAL * 2;
        assert!(r.is_blocked("ads.example.com"));
    }

    #[test]
    fn upstream_file_reload_falls_back_when_file_deleted() {
        let path = std::env::temp_dir().join(format!(
            "nanodns-upstream-test-{}-{}.dns",
            std::process::id(),
            leases::unix_now()
        ));
        let _guard = TempFileGuard(path.clone());
        std::fs::write(&path, "9.9.9.9\n").unwrap();
        let cfg = Config {
            upstream: vec!["1.1.1.1:53".to_string()],
            upstream_file: Some(path.to_string_lossy().into_owned()),
            ..base_config()
        };
        let r = Resolver::new(cfg);
        assert_eq!(r.current_upstreams(), vec!["9.9.9.9:53"]);

        std::fs::remove_file(&path).unwrap();
        r.upstreams.lock().unwrap().last_reload = Instant::now() - RELOAD_INTERVAL * 2;
        assert_eq!(r.current_upstreams(), vec!["1.1.1.1:53"]);
    }

    #[test]
    fn reload_skips_when_in_progress_and_retries_after_initial_miss() {
        let path = std::env::temp_dir().join(format!(
            "nanodns-reload-guard-test-{}-{}.txt",
            std::process::id(),
            leases::unix_now()
        ));
        let _guard = TempFileGuard(path.clone());
        let cfg = Config {
            block_file: Some(path.to_string_lossy().into_owned()),
            ..base_config()
        };
        let r = Resolver::new(cfg);
        assert!(r.blocklist.lock().unwrap().last_stat.is_none());

        std::fs::write(&path, "ads.example.com\n").unwrap();
        {
            let mut state = r.blocklist.lock().unwrap();
            state.last_reload = Instant::now() - RELOAD_INTERVAL * 2;
            state.in_progress = true;
        }
        assert!(!r.is_blocked("ads.example.com"));

        {
            let mut state = r.blocklist.lock().unwrap();
            state.in_progress = false;
            state.last_reload = Instant::now() - RELOAD_INTERVAL * 2;
        }
        assert!(r.is_blocked("ads.example.com"));
        assert!(!r.blocklist.lock().unwrap().in_progress);
        assert!(r.blocklist.lock().unwrap().last_stat.is_some());

        // Same mtime with a different recorded file length still triggers reload.
        std::fs::write(&path, "tracker.example.com\n").unwrap();
        {
            let mut state = r.blocklist.lock().unwrap();
            if let Some(stat) = state.last_stat.as_mut() {
                stat.1 = 999;
            }
            state.last_reload = Instant::now() - RELOAD_INTERVAL * 2;
        }
        assert!(r.is_blocked("tracker.example.com"));
    }

    #[test]
    fn static_record_overrides_router_default() {
        let mut cfg = base_config();
        cfg.records.push(StaticRecord {
            name: "router.lan".to_string(),
            ip: Ipv4Addr::new(10, 0, 0, 1),
            ttl: 120,
        });
        let r = Resolver::new(cfg);
        assert_eq!(
            r.local_a("router.lan"),
            Some((Ipv4Addr::new(10, 0, 0, 1), 120))
        );
    }

    #[test]
    fn cache_strips_upstream_opt_and_matches_client_edns() {
        let mut cfg = base_config();
        cfg.cache = true;
        let r = Resolver::new(cfg);
        let q = query("example.com", TYPE_A);

        // Upstream reply with trailing OPT carrying arbitrary per-client option bytes.
        let mut upstream_reply = vec![0u8; 12];
        upstream_reply[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        upstream_reply[10..12].copy_from_slice(&1u16.to_be_bytes());
        upstream_reply.push(0);
        upstream_reply.extend_from_slice(&41u16.to_be_bytes());
        upstream_reply.extend_from_slice(&1232u16.to_be_bytes());
        upstream_reply.extend_from_slice(&[0, 0, 0, 0]);
        upstream_reply.extend_from_slice(&8u16.to_be_bytes());
        upstream_reply.extend_from_slice(&[0, 10, 0, 4, 0xDE, 0xAD, 0xBE, 0xEF]); // valid EDNS Cookie TLV

        r.maybe_cache_response(&q, dns::OptStatus::Absent, &upstream_reply);

        // Non-EDNS0 client receives no OPT record.
        let plain_hit = r.lookup_cache(&q, &[], dns::OptStatus::Absent).unwrap();
        assert_eq!(u16::from_be_bytes([plain_hit[10], plain_hit[11]]), 0);
        assert!(!dns::has_edns(&plain_hit));

        // EDNS0 (DO=0) client receives a bare OPT record without leaked option bytes.
        let mut edns_query = vec![0u8; 12];
        edns_query[10..12].copy_from_slice(&1u16.to_be_bytes());
        edns_query.push(0);
        edns_query.extend_from_slice(&41u16.to_be_bytes());
        edns_query.extend_from_slice(&1232u16.to_be_bytes());
        edns_query.extend_from_slice(&[0, 0, 0, 0]);
        edns_query.extend_from_slice(&0u16.to_be_bytes());
        let edns_hit = r
            .lookup_cache(&q, &edns_query, dns::inspect_opt(&edns_query))
            .unwrap();
        assert_eq!(u16::from_be_bytes([edns_hit[10], edns_hit[11]]), 1);
        assert!(dns::has_edns(&edns_hit));
        assert!(!edns_hit.windows(4).any(|w| w == [0xDE, 0xAD, 0xBE, 0xEF]));
    }

    #[test]
    fn reload_handles_invalid_utf8_and_forced_reload() {
        let path = std::env::temp_dir().join(format!(
            "nanodns-utf8-test-{}-{}.txt",
            std::process::id(),
            leases::unix_now()
        ));
        let _guard = TempFileGuard(path.clone());
        std::fs::write(&path, b"bad\xffdomain.test\nads.example.com\n").unwrap();
        let cfg = Config {
            block_file: Some(path.to_string_lossy().into_owned()),
            ..base_config()
        };
        let r = Resolver::new(cfg);
        assert!(r.is_blocked("ads.example.com"));
        assert_eq!(r.blocklist.lock().unwrap().data.len(), 1);

        std::fs::write(&path, b"fresh.example.com\n").unwrap();
        {
            let mut state = r.blocklist.lock().unwrap();
            if let Some(stat) = state.last_stat.as_mut() {
                stat.1 = 999;
            }
        }
        r.reload_files(false);
        assert!(r.is_blocked("fresh.example.com"));
    }

    #[test]
    fn cache_rewrites_question_casing_and_isolates_ad_bit() {
        let mut cfg = base_config();
        cfg.cache = true;
        let r = Resolver::new(cfg);

        let mut raw_mixed = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for label in ["ExAmPlE", "CoM"] {
            raw_mixed.push(label.len() as u8);
            raw_mixed.extend_from_slice(label.as_bytes());
        }
        raw_mixed.push(0);
        raw_mixed.extend_from_slice(&TYPE_A.to_be_bytes());
        raw_mixed.extend_from_slice(&CLASS_IN.to_be_bytes());

        let mut reply_mixed = raw_mixed.clone();
        reply_mixed[2] = 0x81;
        reply_mixed[3] = 0xA0; // RA=1, AD=1
        let q = query("example.com", TYPE_A);
        r.maybe_cache_response(&q, dns::inspect_opt(&raw_mixed), &reply_mixed);

        let mut raw_lower = raw_mixed.clone();
        raw_lower[12..25].copy_from_slice(b"\x07example\x03com\x00");
        let hit = r
            .lookup_cache(&q, &raw_lower, dns::inspect_opt(&raw_lower))
            .unwrap();
        assert_eq!(&hit[12..25], b"\x07example\x03com\x00");
        assert_eq!(hit[3] & 0x20, 0); // AD cleared for AD=0 query

        let mut q_ad = query("example.com", TYPE_A);
        q_ad.header.flags = 0x0120; // RD=1, AD=1
        assert!(
            r.lookup_cache(&q_ad, &raw_lower, dns::inspect_opt(&raw_lower))
                .is_none()
        );

        // For DO=1, AD=0 queries, preserve AD=1 from the cached upstream response (RFC 6840 §5.7).
        let mut raw_do = raw_lower.clone();
        raw_do[10..12].copy_from_slice(&1u16.to_be_bytes());
        raw_do.push(0);
        raw_do.extend_from_slice(&41u16.to_be_bytes());
        raw_do.extend_from_slice(&1232u16.to_be_bytes());
        raw_do.extend_from_slice(&[0, 0, 0x80, 0]); // DO=1
        raw_do.extend_from_slice(&0u16.to_be_bytes());
        let mut reply_do = reply_mixed.clone();
        reply_do[10..12].copy_from_slice(&1u16.to_be_bytes());
        reply_do.push(0);
        reply_do.extend_from_slice(&41u16.to_be_bytes());
        reply_do.extend_from_slice(&1232u16.to_be_bytes());
        reply_do.extend_from_slice(&[0, 0, 0x80, 0]);
        reply_do.extend_from_slice(&0u16.to_be_bytes());
        let do_opt = dns::inspect_opt(&raw_do);
        r.maybe_cache_response(&q, do_opt, &reply_do);
        let hit_do = r.lookup_cache(&q, &raw_do, do_opt).unwrap();
        assert_eq!(hit_do[3] & 0x20, 0x20);
    }

    #[test]
    fn resolve_upstream_serves_stale_while_in_flight() {
        let r = Resolver::new(base_config());
        let stale_addr: SocketAddr = "9.9.9.9:53".parse().unwrap();
        r.resolved_upstreams.entries.lock().unwrap().insert(
            "dns.example:53".to_string(),
            HostLookupState::InFlight {
                stale: Some(vec![stale_addr]),
            },
        );
        let deadline = Instant::now() + Duration::from_secs(4);
        assert_eq!(
            r.resolve_upstream("dns.example:53", deadline).unwrap(),
            vec![stale_addr]
        );
    }

    #[test]
    fn resolve_upstream_wait_respects_deadline_when_no_stale() {
        let r = Resolver::new(base_config());
        r.resolved_upstreams.entries.lock().unwrap().insert(
            "slow.example:53".to_string(),
            HostLookupState::InFlight { stale: None },
        );
        let deadline = Instant::now() + Duration::from_millis(20);
        let err = r.resolve_upstream("slow.example:53", deadline).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::TimedOut);
    }

    #[test]
    fn cache_bypasses_ecs_queries_but_allows_cookie_option() {
        let mut cfg = base_config();
        cfg.cache = true;
        let r = Resolver::new(cfg);
        let q = query("example.com", TYPE_A);

        let build_edns_query = |opt_code: u16, opt_data: &[u8]| {
            let mut buf = vec![0u8; 12];
            buf[2..4].copy_from_slice(&0x0100u16.to_be_bytes());
            buf[10..12].copy_from_slice(&1u16.to_be_bytes());
            buf.push(0); // root owner
            buf.extend_from_slice(&41u16.to_be_bytes());
            buf.extend_from_slice(&1232u16.to_be_bytes());
            buf.extend_from_slice(&[0, 0, 0, 0]);
            buf.extend_from_slice(&((4 + opt_data.len()) as u16).to_be_bytes());
            buf.extend_from_slice(&opt_code.to_be_bytes());
            buf.extend_from_slice(&(opt_data.len() as u16).to_be_bytes());
            buf.extend_from_slice(opt_data);
            buf
        };

        let mut reply = vec![0u8; 12];
        reply[2..4].copy_from_slice(&0x8180u16.to_be_bytes());

        // ECS (option 8) must neither populate nor hit the shared cache.
        let ecs_query = build_edns_query(8, &[0, 1, 24, 0, 192, 0, 2]);
        let ecs_opt = dns::inspect_opt(&ecs_query);
        r.maybe_cache_response(&q, ecs_opt, &reply);
        assert!(r.lookup_cache(&q, &[], dns::OptStatus::Absent).is_none());

        // An upstream response carrying ECS must not be cached even for a non-ECS query.
        let mut ecs_reply = ecs_query.clone();
        ecs_reply[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        r.maybe_cache_response(&q, dns::OptStatus::Absent, &ecs_reply);
        assert!(r.lookup_cache(&q, &[], dns::OptStatus::Absent).is_none());

        // DNS Cookie (option 10) still populates and hits the cache (stripped of OPT).
        let cookie_query = build_edns_query(10, &[1, 2, 3, 4, 5, 6, 7, 8]);
        let cookie_opt = dns::inspect_opt(&cookie_query);
        r.maybe_cache_response(&q, cookie_opt, &reply);
        assert!(r.lookup_cache(&q, &cookie_query, cookie_opt).is_some());
        assert!(r.lookup_cache(&q, &ecs_query, ecs_opt).is_none());
    }
}
