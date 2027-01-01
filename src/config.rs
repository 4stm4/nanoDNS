//! Чтение конфигурации в формате key=value (без TOML/JSON).
//!
//! Неизвестные ключи и пустые строки игнорируются, строки с `#` — комментарии.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// Статическая A-запись из конфига.
#[derive(Debug, Clone, PartialEq)]
pub struct StaticRecord {
    pub name: String,
    pub ip: Ipv4Addr,
    pub ttl: u32,
}

/// Что отдавать на заблокированный домен.
#[derive(Debug, Clone, PartialEq)]
pub enum BlockResponse {
    /// Вернуть A-запись с заданным IP (sinkhole, например 0.0.0.0).
    Ip(Ipv4Addr),
    /// Вернуть NXDOMAIN.
    NxDomain,
}

/// Полная конфигурация сервера.
#[derive(Debug, Clone)]
pub struct Config {
    pub listen: String,
    pub domain: String,
    pub router_name: String,
    pub router_ip: Ipv4Addr,
    pub upstream: Vec<String>,
    pub upstream_file: Option<String>,
    pub lease_file: Option<String>,
    pub cache: bool,
    pub cache_max_entries: usize,
    pub cache_ttl: u64,
    pub max_inflight: usize,
    pub captive: bool,
    pub captive_ip: Ipv4Addr,
    pub records: Vec<StaticRecord>,
    pub block_file: Option<String>,
    pub block_response: BlockResponse,
}

impl Default for Config {
    /// Дефолты на случай отсутствия файла конфига.
    fn default() -> Self {
        Config {
            listen: "0.0.0.0:5353".to_string(),
            domain: "lan".to_string(),
            router_name: "router".to_string(),
            router_ip: Ipv4Addr::new(192, 168, 4, 1),
            upstream: vec!["1.1.1.1:53".to_string()],
            upstream_file: None,
            lease_file: None,
            cache: false,
            cache_max_entries: 1024,
            cache_ttl: 60,
            max_inflight: 64,
            captive: false,
            captive_ip: Ipv4Addr::new(192, 168, 4, 1),
            records: Vec::new(),
            block_file: None,
            block_response: BlockResponse::Ip(Ipv4Addr::UNSPECIFIED),
        }
    }
}

/// Нормализовать доменное имя: нижний регистр и без завершающей точки.
fn normalize_name(s: &str) -> String {
    s.trim().trim_end_matches('.').to_ascii_lowercase()
}

impl Config {
    /// Полное доменное имя роутера, например "router.lan".
    pub fn router_fqdn(&self) -> String {
        format!("{}.{}", self.router_name, self.domain)
    }

    /// Прочитать и разобрать конфиг из файла.
    pub fn from_file(path: &str) -> Result<Config, Box<dyn std::error::Error>> {
        let text = std::fs::read_to_string(path)?;
        Config::parse(&text)
    }

    /// Разобрать конфиг из строки. Поверх дефолтов накладываются заданные ключи.
    pub fn parse(text: &str) -> Result<Config, Box<dyn std::error::Error>> {
        let mut cfg = Config::default();
        // upstream накапливаем сами, поэтому начинаем с пустого списка,
        // если в конфиге встретится хотя бы один upstream.
        let mut upstream: Vec<String> = Vec::new();
        let mut records: Vec<StaticRecord> = Vec::new();
        // Простые ключи складываем в map, чтобы последнее значение побеждало.
        let mut simple: HashMap<String, String> = HashMap::new();

        for (lineno, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                eprintln!(
                    "config: line {}: missing '=', skipping: {}",
                    lineno + 1,
                    line
                );
                continue;
            };
            let key = key.trim();
            let value = value.trim();
            match key {
                "upstream" => {
                    if value.is_empty() {
                        eprintln!("config: line {}: empty upstream, skipping", lineno + 1);
                    } else {
                        match normalize_upstream(value) {
                            Ok((addr, uses_hostname)) => {
                                if uses_hostname {
                                    eprintln!(
                                        "config: line {}: hostname upstream '{}' uses blocking system DNS without timeout",
                                        lineno + 1,
                                        value
                                    );
                                }
                                upstream.push(addr);
                            }
                            Err(e) => {
                                return Err(format!(
                                    "line {}: invalid upstream '{}': {}",
                                    lineno + 1,
                                    value,
                                    e
                                )
                                .into());
                            }
                        }
                    }
                }
                "record" => match parse_record(value) {
                    Ok(rec) => {
                        if records.iter().any(|existing| existing.name == rec.name) {
                            eprintln!(
                                "config: line {}: duplicate record '{}', keeping first entry",
                                lineno + 1,
                                rec.name
                            );
                        } else {
                            records.push(rec);
                        }
                    }
                    Err(e) => eprintln!(
                        "config: line {}: invalid record '{}': {}",
                        lineno + 1,
                        value,
                        e
                    ),
                },
                _ => {
                    simple.insert(key.to_string(), value.to_string());
                }
            }
        }

        if let Some(v) = simple.get("listen") {
            cfg.listen = v.clone();
        }
        if let Some(v) = simple.get("domain") {
            let domain = normalize_name(v);
            if domain.is_empty() {
                return Err("domain must not be empty".into());
            }
            cfg.domain = domain;
        }
        if let Some(v) = simple.get("router_name") {
            let router_name = normalize_name(v);
            if router_name.is_empty() {
                return Err("router_name must not be empty".into());
            }
            cfg.router_name = router_name;
        }
        if let Some(v) = simple.get("router_ip") {
            cfg.router_ip = v.parse()?;
        }
        cfg.upstream_file = non_empty(simple.get("upstream_file"));
        cfg.lease_file = non_empty(simple.get("lease_file"));
        if let Some(v) = simple.get("cache") {
            cfg.cache = parse_bool(v).map_err(|e| format!("invalid cache value '{v}': {e}"))?;
        }
        if let Some(v) = simple.get("cache_max_entries") {
            let max_entries: usize = v.parse()?;
            if max_entries == 0 {
                return Err("cache_max_entries must be greater than 0".into());
            }
            cfg.cache_max_entries = max_entries;
        }
        if let Some(v) = simple.get("cache_ttl") {
            let cache_ttl: u64 = v.parse()?;
            if cache_ttl > MAX_CACHE_TTL_SECS {
                return Err(format!("cache_ttl must be <= {MAX_CACHE_TTL_SECS}").into());
            }
            cfg.cache_ttl = cache_ttl;
        }
        if let Some(v) = simple.get("max_inflight") {
            let max_inflight: usize = v.parse()?;
            if max_inflight == 0 {
                return Err("max_inflight must be greater than 0".into());
            }
            cfg.max_inflight = max_inflight;
        }
        cfg.block_file = non_empty(simple.get("block_file"));
        if let Some(v) = simple.get("block_response") {
            cfg.block_response = if v.eq_ignore_ascii_case("nxdomain") {
                BlockResponse::NxDomain
            } else {
                BlockResponse::Ip(v.parse()?)
            };
        }
        if let Some(v) = simple.get("captive") {
            cfg.captive = parse_bool(v).map_err(|e| format!("invalid captive value '{v}': {e}"))?;
        }
        if let Some(v) = simple.get("captive_ip") {
            cfg.captive_ip = v.parse()?;
        }
        if !upstream.is_empty() {
            cfg.upstream = upstream;
        }
        cfg.records = records;

        Ok(cfg)
    }
}

fn non_empty(value: Option<&String>) -> Option<String> {
    value.filter(|v| !v.is_empty()).cloned()
}

/// Максимальный допустимый TTL кэша (1 год), чтобы избежать переполнения `Instant`.
const MAX_CACHE_TTL_SECS: u64 = 86_400 * 365;

/// Проверить и нормализовать upstream (`ip:port`, голый `ip` -> порт 53, либо `host:port`).
/// Возвращает `(normalized, uses_hostname)`.
fn normalize_upstream(value: &str) -> Result<(String, bool), &'static str> {
    if let Ok(addr) = value.parse::<SocketAddr>() {
        if addr.port() == 0 {
            return Err("port must be greater than 0");
        }
        return Ok((addr.to_string(), false));
    }
    if let Ok(ip) = value.parse::<IpAddr>() {
        return Ok((SocketAddr::new(ip, 53).to_string(), false));
    }
    if let Some((host, port)) = value.rsplit_once(':')
        && !host.is_empty()
        && let Ok(port_num) = port.parse::<u16>()
    {
        if port_num == 0 {
            return Err("port must be greater than 0");
        }
        return Ok((value.to_string(), true));
    }
    Err("expected ip, ip:port, or host:port")
}

/// Разобрать булево значение ("true"/"1"/"yes"/"on" или "false"/"0"/"no"/"off").
fn parse_bool(v: &str) -> Result<bool, &'static str> {
    match v.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        _ => Err("expected true/false/yes/no/on/off/1/0"),
    }
}

/// Разобрать одну запись формата `name,A,ip,ttl`.
fn parse_record(value: &str) -> Result<StaticRecord, Box<dyn std::error::Error>> {
    let parts: Vec<&str> = value.split(',').map(|s| s.trim()).collect();
    if parts.len() != 4 {
        return Err("expected format name,A,ip,ttl".into());
    }
    let name = normalize_name(parts[0]);
    if name.is_empty() {
        return Err("record name must not be empty".into());
    }
    if !parts[1].eq_ignore_ascii_case("A") {
        return Err("only record type A is supported".into());
    }
    let ip: Ipv4Addr = parts[2].parse()?;
    let ttl: u32 = parts[3].parse()?;
    Ok(StaticRecord { name, ip, ttl })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_when_empty() {
        let cfg = Config::parse("").unwrap();
        assert_eq!(cfg.listen, "0.0.0.0:5353");
        assert_eq!(cfg.domain, "lan");
        assert_eq!(cfg.upstream, vec!["1.1.1.1:53".to_string()]);
        assert!(!cfg.cache);
        assert_eq!(cfg.cache_max_entries, 1024);
        assert_eq!(cfg.cache_ttl, 60);
        assert_eq!(cfg.max_inflight, 64);
    }

    #[test]
    fn trailing_dot_is_normalized() {
        let text = "domain=LAN.\nrecord=Admin.lan.,A,10.0.0.1,30\n";
        let cfg = Config::parse(text).unwrap();
        assert_eq!(cfg.domain, "lan");
        assert_eq!(cfg.records[0].name, "admin.lan");
    }

    #[test]
    fn parse_cache_and_inflight_limits() {
        let text = "cache_max_entries=256\ncache_ttl=120\nmax_inflight=8\n";
        let cfg = Config::parse(text).unwrap();
        assert_eq!(cfg.cache_max_entries, 256);
        assert_eq!(cfg.cache_ttl, 120);
        assert_eq!(cfg.max_inflight, 8);
    }

    #[test]
    fn block_response_defaults_to_unspecified_ip() {
        let cfg = Config::parse("").unwrap();
        assert_eq!(cfg.block_file, None);
        assert_eq!(cfg.block_response, BlockResponse::Ip(Ipv4Addr::UNSPECIFIED));
    }

    #[test]
    fn parse_block_settings() {
        let ip = Config::parse("block_file=/etc/bl\nblock_response=0.0.0.0\n").unwrap();
        assert_eq!(ip.block_file.as_deref(), Some("/etc/bl"));
        assert_eq!(ip.block_response, BlockResponse::Ip(Ipv4Addr::UNSPECIFIED));

        let nx = Config::parse("block_response=NXDOMAIN\n").unwrap();
        assert_eq!(nx.block_response, BlockResponse::NxDomain);
    }

    #[test]
    fn parse_full_config() {
        let text = "\
listen=0.0.0.0:5353
domain=lan
router_name=router
router_ip=192.168.4.1
upstream=1.1.1.1:53
upstream=8.8.8.8:53
lease_file=/var/lib/nanodhcp/leases.txt
cache=true
captive=false
captive_ip=192.168.4.1
record=admin.lan,A,192.168.4.1,60
record=router.lan,A,192.168.4.1,60
";
        let cfg = Config::parse(text).unwrap();
        assert_eq!(cfg.domain, "lan");
        assert_eq!(cfg.router_fqdn(), "router.lan");
        assert_eq!(cfg.upstream, vec!["1.1.1.1:53", "8.8.8.8:53"]);
        assert_eq!(
            cfg.lease_file.as_deref(),
            Some("/var/lib/nanodhcp/leases.txt")
        );
        assert!(cfg.cache);
        assert!(!cfg.captive);
        assert_eq!(cfg.records.len(), 2);
        assert_eq!(
            cfg.records[0],
            StaticRecord {
                name: "admin.lan".to_string(),
                ip: Ipv4Addr::new(192, 168, 4, 1),
                ttl: 60,
            }
        );
    }

    #[test]
    fn comments_and_blank_lines_ignored() {
        let text = "# комментарий\n\n   \ndomain=home\n";
        let cfg = Config::parse(text).unwrap();
        assert_eq!(cfg.domain, "home");
    }

    #[test]
    fn bad_record_does_not_fail_parse() {
        // Плохая запись логируется и пропускается, конфиг остаётся валидным.
        let text = "record=broken\nrecord=,A,10.0.0.2,30\nrecord=ok.lan,A,10.0.0.1,30\n";
        let cfg = Config::parse(text).unwrap();
        assert_eq!(cfg.records.len(), 1);
        assert_eq!(cfg.records[0].name, "ok.lan");
    }

    #[test]
    fn empty_file_paths_and_upstream_are_ignored() {
        let text = "upstream=\nupstream_file=\nlease_file=\nblock_file=\n";
        let cfg = Config::parse(text).unwrap();
        assert_eq!(cfg.upstream, vec!["1.1.1.1:53".to_string()]);
        assert_eq!(cfg.upstream_file, None);
        assert_eq!(cfg.lease_file, None);
        assert_eq!(cfg.block_file, None);
    }

    #[test]
    fn upstream_validation_and_bare_ip() {
        let cfg = Config::parse("upstream=9.9.9.9\nupstream=dns.example:5353\n").unwrap();
        assert_eq!(cfg.upstream, vec!["9.9.9.9:53", "dns.example:5353"]);
        assert!(Config::parse("upstream=not-an-address\n").is_err());
        assert!(Config::parse("upstream=1.1.1.1:notaport\n").is_err());
    }

    #[test]
    fn invalid_bool_fails_parse() {
        assert!(Config::parse("cache=treu\n").is_err());
        assert!(Config::parse("captive=maybe\n").is_err());
        assert!(!Config::parse("cache=off\n").unwrap().cache);
    }

    #[test]
    fn duplicate_record_keeps_first_entry() {
        let text = "record=app.lan,A,10.0.0.1,30\nrecord=app.lan,A,10.0.0.2,60\n";
        let cfg = Config::parse(text).unwrap();
        assert_eq!(cfg.records.len(), 1);
        assert_eq!(cfg.records[0].ip, Ipv4Addr::new(10, 0, 0, 1));
    }

    #[test]
    fn invalid_domain_router_limits_and_port_zero_fail_parse() {
        assert!(Config::parse("domain=\n").is_err());
        assert!(Config::parse("domain=.\n").is_err());
        assert!(Config::parse("router_name=\n").is_err());
        assert!(Config::parse("cache_max_entries=0\n").is_err());
        assert!(Config::parse("max_inflight=0\n").is_err());
        assert!(Config::parse("upstream=1.1.1.1:0\n").is_err());
        assert!(Config::parse("upstream=dns.example:0\n").is_err());
        assert!(Config::parse(&format!("cache_ttl={}\n", MAX_CACHE_TTL_SECS + 1)).is_err());
        assert_eq!(Config::parse("cache_ttl=86400\n").unwrap().cache_ttl, 86400);
    }
}
