//! Resolver: принимает разобранный запрос и решает, как на него ответить.
//!
//! Порядок обработки (строго):
//!   1. captive mode (если включён)
//!   2. статические записи из конфига
//!   3. router_name.domain (fallback, если не переопределён статической записью)
//!   4. leases из lease_file
//!   5. blocklist (если задан block_file)
//!   6. локальная зона без записи (authoritative NXDOMAIN)
//!   7. cache (если включён)
//!   8. форвард на upstream (из upstream_file, если задан и непуст, иначе config.upstream)
//!   9. SERVFAIL (если upstream недоступен)
//!
//! Resolver сознательно отделён от парсинга пакетов (модуль `dns`).
//!
//! Все методы берут `&self` (внутренняя изменяемость через `Mutex`), чтобы
//! резолвер можно было шарить между потоками в `Arc`. Форвард на upstream
//! выполняется БЕЗ удержания блокировок, чтобы медленный upstream не блокировал
//! локальный резолвинг других запросов.

use std::collections::HashMap;
use std::fs::File;
use std::io::{ErrorKind, Read};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

use crate::blocklist::{self, Blocklist};
use crate::cache::Cache;
use crate::config::{BlockResponse, Config};
use crate::dns::{self, Query};
use crate::forward::{self, Transport};
use crate::leases::{self, Lease};

/// Как часто разрешено проверять mtime файлов (не чаще, чем раз в N).
const RELOAD_INTERVAL: Duration = Duration::from_secs(2);

/// Общее состояние перезагружаемого по mtime файла.
struct FileState<T> {
    path: Option<String>,
    data: T,
    last_reload: Instant,
    last_mtime: Option<SystemTime>,
    in_progress: bool,
}

/// Сбрасывает `in_progress`, даже если парсинг или callback завершились паникой.
struct ReloadGuard<'a, T>(&'a Mutex<FileState<T>>);

impl<T> Drop for ReloadGuard<'_, T> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.0.lock() {
            state.in_progress = false;
        }
    }
}

/// Открыть файл один раз и прочитать содержимое вместе с `mtime` того же inode (без TOCTOU).
fn read_file_with_mtime(path: &str) -> std::io::Result<(String, SystemTime)> {
    let mut file = File::open(path)?;
    let mtime = file.metadata()?.modified()?;
    let mut text = String::new();
    file.read_to_string(&mut text)?;
    Ok((text, mtime))
}

/// Загрузить начальное состояние файла; `last_mtime` запоминаем только при успешном чтении.
fn load_initial_state<T>(
    path: Option<String>,
    label: &str,
    parse_fn: fn(&str) -> T,
    empty_fn: fn() -> T,
) -> Mutex<FileState<T>> {
    let (data, last_mtime) = match &path {
        Some(p) => match read_file_with_mtime(p) {
            Ok((text, mtime)) => (parse_fn(&text), Some(mtime)),
            Err(e) => {
                eprintln!("{label}: failed to read {p}: {e} (skipping)");
                (empty_fn(), None)
            }
        },
        None => (empty_fn(), None),
    };
    Mutex::new(FileState {
        path,
        data,
        last_reload: Instant::now(),
        last_mtime,
        in_progress: false,
    })
}

/// Перезагрузить файл без удержания блокировки на время дискового I/O и парсинга.
/// Флаг `in_progress` не допускает перекрывающихся загрузок и перезаписи свежих данных старыми.
/// При временной ошибке чтения сохраняем прежнее рабочее состояние.
fn maybe_reload<T>(
    mutex: &Mutex<FileState<T>>,
    label: &str,
    clear_on_not_found: Option<fn() -> T>,
    parse_fn: fn(&str) -> T,
    on_reloaded: impl FnOnce(&str, &T),
) {
    let (path, last_mtime) = {
        let mut state = mutex.lock().unwrap();
        let Some(path) = state.path.clone() else {
            return;
        };
        if state.in_progress || state.last_reload.elapsed() < RELOAD_INTERVAL {
            return;
        }
        state.last_reload = Instant::now();
        state.in_progress = true;
        (path, state.last_mtime)
    };
    let _reload_guard = ReloadGuard(mutex);

    let stat_mtime = match std::fs::metadata(&path).and_then(|m| m.modified()) {
        Ok(mtime) => mtime,
        Err(e) => {
            if e.kind() == ErrorKind::NotFound
                && last_mtime.is_some()
                && let Some(empty) = clear_on_not_found
            {
                let mut state = mutex.lock().unwrap();
                state.data = empty();
                state.last_mtime = None;
                eprintln!("{label}: file {path} removed, clearing cached entries");
            }
            return;
        }
    };
    if Some(stat_mtime) == last_mtime {
        return;
    }

    match read_file_with_mtime(&path) {
        Ok((text, mtime)) => {
            if Some(mtime) == last_mtime {
                return;
            }
            let new_data = parse_fn(&text);
            on_reloaded(&path, &new_data);
            let mut state = mutex.lock().unwrap();
            state.data = new_data;
            state.last_mtime = Some(mtime);
        }
        Err(e) => {
            if e.kind() == ErrorKind::NotFound
                && let Some(empty) = clear_on_not_found
            {
                let mut state = mutex.lock().unwrap();
                state.data = empty();
                state.last_mtime = None;
            }
            eprintln!("{label}: failed to reload {path}: {e} (keeping previous data)");
        }
    }
}

/// Разобрать `upstream_file`: поддерживаются как `ip:port`, так и голые IP (порт 53).
fn parse_upstreams(text: &str) -> Vec<String> {
    let mut servers = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Ok(addr) = line.parse::<SocketAddr>() {
            servers.push(addr.to_string());
        } else if let Ok(ip) = line.parse::<IpAddr>() {
            servers.push(SocketAddr::new(ip, 53).to_string());
        }
    }
    servers
}

/// Стоит ли кэшировать ответ upstream (QR=1, не усечённый и только NOERROR/NXDOMAIN с учётом EDNS0).
fn should_cache_response(resp: &[u8]) -> bool {
    if resp.len() < 12 || resp[2] & 0x80 == 0 || resp[2] & 2 != 0 {
        return false;
    }
    matches!(
        dns::response_rcode(resp),
        Some(rcode)
            if rcode == u16::from(dns::RCODE_NOERROR)
                || rcode == u16::from(dns::RCODE_NXDOMAIN)
    )
}

/// Состояние резолвера: конфиг, leases, blocklist, upstream_file и кэш.
pub struct Resolver {
    config: Config,
    leases: Mutex<FileState<HashMap<String, Lease>>>,
    blocklist: Mutex<FileState<Blocklist>>,
    upstreams: Mutex<FileState<Vec<String>>>,
    cache: Mutex<Cache>,
    router_fqdn: String,
    domain_suffix: String,
}

impl Resolver {
    /// Собрать резолвер. Leases/blocklist/upstream_file читаются здесь же (отсутствие не фатально).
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
                println!("blocklist: loaded {} rules", list.len());
            }
        }
        let upstreams = load_initial_state(
            config.upstream_file.clone(),
            "upstream",
            parse_upstreams,
            Vec::new,
        );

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
            cache,
            router_fqdn,
            domain_suffix,
        }
    }

    /// Заблокирован ли домен (с учётом возможной перезагрузки файла).
    fn is_blocked(&self, name: &str) -> bool {
        maybe_reload(
            &self.blocklist,
            "blocklist",
            None,
            blocklist::parse,
            |path, list| {
                println!("blocklist: reloaded {} ({} rules)", path, list.len());
            },
        );
        self.blocklist.lock().unwrap().data.is_blocked(name)
    }

    /// Вернуть актуальный список upstream (из `upstream_file` либо из конфига).
    fn current_upstreams(&self) -> Vec<String> {
        maybe_reload(
            &self.upstreams,
            "upstream",
            Some(Vec::new),
            parse_upstreams,
            |path, servers| {
                println!("upstream: reloaded {} ({} servers)", path, servers.len());
            },
        );
        let guard = self.upstreams.lock().unwrap();
        if !guard.data.is_empty() {
            guard.data.clone()
        } else {
            self.config.upstream.clone()
        }
    }

    /// Является ли имя частью локальной зоны (domain или *.domain).
    fn is_local_zone(&self, name: &str) -> bool {
        name == self.config.domain || name.ends_with(&self.domain_suffix)
    }

    /// Найти локальную A-запись (static / router / leases) без учёта кэша.
    fn local_a(&self, name: &str) -> Option<(Ipv4Addr, u32)> {
        // 2. статические записи (могут переопределить TTL/IP router_fqdn)
        for rec in &self.config.records {
            if rec.name == name {
                return Some((rec.ip, rec.ttl));
            }
        }
        // 3. router
        if name == self.router_fqdn {
            return Some((self.config.router_ip, 60));
        }
        // 4. leases: hostname = имя без суффикса ".domain"
        if let Some(host) = name.strip_suffix(&self.domain_suffix) {
            maybe_reload(&self.leases, "leases", None, leases::parse, |path, _| {
                println!("leases: reloaded {}", path);
            });
            let store = self.leases.lock().unwrap();
            if let Some(lease) = store.data.get(host) {
                let now = leases::unix_now();
                // Истёкшие аренды не резолвим (0 = бессрочно).
                if lease.expires_at == 0 || lease.expires_at > now {
                    return Some((lease.ip, 60));
                }
            }
        }
        None
    }

    /// Разрешить запрос и вернуть сырые байты ответа клиенту.
    ///
    /// `raw` — оригинальный пакет (нужен для форвардинга без потерь).
    pub fn resolve(&self, query: &Query, raw: &[u8], transport: Transport) -> Vec<u8> {
        let name = query.question.name.as_str();
        let qtype = query.question.qtype;
        let qclass = query.question.qclass;
        let is_in = qclass == dns::CLASS_IN;
        let is_a_in = qtype == dns::TYPE_A && is_in;

        // 1. captive mode: любой A/IN-запрос получает captive_ip.
        // Не-A/не-IN в captive форвардим наружу (с использованием кэша, если он включён).
        if self.config.captive {
            if is_a_in {
                println!("resolve: captive {} -> {}", name, self.config.captive_ip);
                return dns::build_a_response(query, self.config.captive_ip, 60, true);
            }
            return self.cached_or_forward(query, raw, transport);
        }

        // 2-4. локальные записи (authoritative). Локальные имена приоритетнее
        // блок-листа, чтобы случайно не заблокировать собственные сервисы.
        if is_in && let Some((ip, ttl)) = self.local_a(name) {
            if is_a_in {
                println!("resolve: local {} -> {}", name, ip);
                return dns::build_a_response(query, ip, ttl, true);
            }
            // Для существующего локального имени на не-A запрос отдаём NODATA,
            // чтобы AAAA/TXT и т.п. не утекали во внешний DNS.
            return dns::build_error_response(query, dns::RCODE_NOERROR, true);
        }

        // Блок-лист: заблокированный домен не форвардим и не кэшируем.
        if self.is_blocked(name) {
            println!("resolve: blocked {}", name);
            return match self.config.block_response {
                BlockResponse::NxDomain => {
                    dns::build_error_response(query, dns::RCODE_NXDOMAIN, true)
                }
                BlockResponse::Ip(ip) if is_a_in => dns::build_a_response(query, ip, 60, true),
                // Не-A запрос к заблокированному домену — NODATA, чтобы не
                // утекал наружу и не вызывал негативное кэширование NXDOMAIN для A.
                BlockResponse::Ip(_) => dns::build_error_response(query, dns::RCODE_NOERROR, true),
            };
        }

        // Локальная зона без записи — NXDOMAIN (authoritative), наружу и в кэш не ходим.
        if is_in && self.is_local_zone(name) {
            println!("resolve: NXDOMAIN {} (local zone, no record)", name);
            return dns::build_error_response(query, dns::RCODE_NXDOMAIN, true);
        }

        // 5-7. cache, иначе форвард на upstream или SERVFAIL.
        self.cached_or_forward(query, raw, transport)
    }

    /// Проверить кэш; при промахе переслать запрос наружу.
    fn cached_or_forward(&self, query: &Query, raw: &[u8], transport: Transport) -> Vec<u8> {
        let name = query.question.name.as_str();
        let qtype = query.question.qtype;
        let qclass = query.question.qclass;
        if let Some(mut cached) = self.cache.lock().unwrap().get(name, qtype, qclass) {
            // Подменяем DNS-id под текущий запрос.
            let id = query.header.id.to_be_bytes();
            if cached.len() >= 2 {
                cached[0] = id[0];
                cached[1] = id[1];
            }
            println!("resolve: cache hit {}", name);
            return cached;
        }
        self.forward_or_servfail(query, raw, transport)
    }

    /// Переслать запрос наружу; при успехе кэшировать, при неудаче — SERVFAIL.
    ///
    /// Сетевой форвард выполняется без удержания блокировок; кэш лочим только
    /// на короткую вставку результата.
    fn forward_or_servfail(&self, query: &Query, raw: &[u8], transport: Transport) -> Vec<u8> {
        let upstreams = self.current_upstreams();
        match forward::forward(raw, &upstreams, transport) {
            Ok(resp) => {
                if should_cache_response(&resp) {
                    self.cache.lock().unwrap().put(
                        &query.question.name,
                        query.question.qtype,
                        query.question.qclass,
                        resp.clone(),
                    );
                }
                resp
            }
            Err(e) => {
                eprintln!("resolve: SERVFAIL {}: {}", query.question.name, e);
                // SERVFAIL не authoritative.
                dns::build_error_response(query, dns::RCODE_SERVFAIL, false)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::StaticRecord;
    use crate::dns::{CLASS_IN, TYPE_A};

    /// Собрать query-структуру напрямую для тестов резолва.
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

    /// Достать IPv4 из хвоста A-ответа.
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

    /// Вставить аренду в leases-таблицу резолвера (для тестов).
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

    /// Заменить blocklist резолвера разобранным из текста (для тестов).
    fn set_blocklist(r: &Resolver, text: &str) {
        r.blocklist.lock().unwrap().data = crate::blocklist::parse(text);
    }

    #[test]
    fn resolve_router() {
        let r = Resolver::new(base_config());
        let resp = r.resolve(&query("router.lan", TYPE_A), &[], Transport::Udp);
        assert_eq!(answer_ip(&resp), Ipv4Addr::new(192, 168, 4, 1));
        // Локальный ответ — authoritative.
        let flags = u16::from_be_bytes([resp[2], resp[3]]);
        assert_eq!(flags & 0x0400, 0x0400);
    }

    #[test]
    fn resolve_static_record() {
        let r = Resolver::new(base_config());
        let resp = r.resolve(&query("admin.lan", TYPE_A), &[], Transport::Udp);
        assert_eq!(answer_ip(&resp), Ipv4Addr::new(192, 168, 4, 5));
    }

    #[test]
    fn resolve_lease_hostname() {
        let r = Resolver::new(base_config());
        insert_lease(&r, "phone", Ipv4Addr::new(192, 168, 4, 23), 0);
        let resp = r.resolve(&query("phone.lan", TYPE_A), &[], Transport::Udp);
        assert_eq!(answer_ip(&resp), Ipv4Addr::new(192, 168, 4, 23));
    }

    #[test]
    fn expired_lease_is_nxdomain() {
        let r = Resolver::new(base_config());
        // expires_at = 1 (в прошлом) — аренда не должна резолвиться.
        insert_lease(&r, "ghostphone", Ipv4Addr::new(192, 168, 4, 99), 1);
        let resp = r.resolve(&query("ghostphone.lan", TYPE_A), &[], Transport::Udp);
        assert_eq!(rcode(&resp), dns::RCODE_NXDOMAIN);
    }

    #[test]
    fn unknown_local_zone_is_nxdomain() {
        let r = Resolver::new(base_config());
        let resp = r.resolve(&query("ghost.lan", TYPE_A), &[], Transport::Udp);
        assert_eq!(rcode(&resp), dns::RCODE_NXDOMAIN);
    }

    #[test]
    fn blocked_domain_returns_sinkhole_ip() {
        let r = Resolver::new(base_config()); // block_response по умолчанию = 0.0.0.0
        set_blocklist(&r, "ads.doubleclick.net\n");
        let resp = r.resolve(&query("ads.doubleclick.net", TYPE_A), &[], Transport::Udp);
        assert_eq!(answer_ip(&resp), Ipv4Addr::UNSPECIFIED);
    }

    #[test]
    fn blocked_domain_can_return_nxdomain() {
        let mut cfg = base_config();
        cfg.block_response = crate::config::BlockResponse::NxDomain;
        let r = Resolver::new(cfg);
        set_blocklist(&r, "*.adserver.com\n");
        let resp = r.resolve(&query("track.adserver.com", TYPE_A), &[], Transport::Udp);
        assert_eq!(rcode(&resp), dns::RCODE_NXDOMAIN);
    }

    #[test]
    fn local_record_beats_blocklist() {
        let r = Resolver::new(base_config());
        // admin.lan есть в static records и одновременно в блок-листе.
        set_blocklist(&r, "admin.lan\n");
        let resp = r.resolve(&query("admin.lan", TYPE_A), &[], Transport::Udp);
        assert_eq!(answer_ip(&resp), Ipv4Addr::new(192, 168, 4, 5));
    }

    #[test]
    fn captive_returns_captive_ip() {
        let mut cfg = base_config();
        cfg.captive = true;
        cfg.captive_ip = Ipv4Addr::new(10, 0, 0, 1);
        let r = Resolver::new(cfg);
        // Даже для произвольного внешнего домена в captive — captive_ip.
        let resp = r.resolve(&query("example.com", TYPE_A), &[], Transport::Udp);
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
            .put("example.com", type_aaaa, CLASS_IN, cached);
        let mut q = query("example.com", type_aaaa);
        q.header.id = 0x1234;
        let resp = r.resolve(&q, &[], Transport::Udp);
        assert_eq!(u16::from_be_bytes([resp[0], resp[1]]), 0x1234);
        assert_eq!(rcode(&resp), dns::RCODE_NOERROR);
    }

    #[test]
    fn local_zone_non_a_does_not_leak_upstream() {
        let r = Resolver::new(base_config());
        let type_aaaa = 28;
        // Существующее локальное имя -> authoritative NODATA.
        let existing = r.resolve(&query("router.lan", type_aaaa), &[], Transport::Udp);
        assert_eq!(rcode(&existing), dns::RCODE_NOERROR);
        assert_eq!(u16::from_be_bytes([existing[6], existing[7]]), 0);
        assert_eq!(existing[2] & 0x04, 0x04);
        // Несуществующее имя в локальной зоне -> authoritative NXDOMAIN.
        let missing = r.resolve(&query("ghost.lan", type_aaaa), &[], Transport::Udp);
        assert_eq!(rcode(&missing), dns::RCODE_NXDOMAIN);
        assert_eq!(missing[2] & 0x04, 0x04);
    }

    #[test]
    fn blocked_non_a_with_sinkhole_ip_returns_nodata() {
        let r = Resolver::new(base_config());
        set_blocklist(&r, "ads.example.com\n");
        let resp = r.resolve(&query("ads.example.com", 28), &[], Transport::Udp);
        assert_eq!(rcode(&resp), dns::RCODE_NOERROR);
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 0);
        assert_eq!(resp[2] & 0x04, 0x04);
    }

    #[test]
    fn parse_upstreams_accepts_bare_ips_and_socket_addrs() {
        let parsed = parse_upstreams(
            "# dhcp\n1.1.1.1\n8.8.4.4:5353\n2001:4860:4860::8888\n[::1]:5353\nbad\n",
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
        assert!(!should_cache_response(&[0, 1, 0x81, 0x80])); // too short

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
        // Принудительно истекаем RELOAD_INTERVAL.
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
        assert!(r.blocklist.lock().unwrap().last_mtime.is_none());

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
        assert!(r.blocklist.lock().unwrap().last_mtime.is_some());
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
}
