//! Configuration parser for simple `key=value` format (no TOML/JSON).
//!
//! Unknown keys and blank lines are ignored; lines starting with `#` are comments.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// Static A record defined in the config.
#[derive(Debug, Clone, PartialEq)]
pub struct StaticRecord {
    pub name: String,
    pub ip: Ipv4Addr,
    pub ttl: u32,
}

/// Response action for blocked domains.
#[derive(Debug, Clone, PartialEq)]
pub enum BlockResponse {
    /// Reply with an A record containing the given sinkhole IP (e.g. 0.0.0.0).
    Ip(Ipv4Addr),
    /// Reply with NXDOMAIN.
    NxDomain,
}

/// Full server configuration.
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
    pub log_queries: bool,
    pub captive: bool,
    pub captive_ip: Ipv4Addr,
    pub records: Vec<StaticRecord>,
    pub block_file: Option<String>,
    pub block_response: BlockResponse,
}

impl Default for Config {
    /// Built-in defaults used when the default config file is missing.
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
            log_queries: false,
            captive: false,
            captive_ip: Ipv4Addr::new(192, 168, 4, 1),
            records: Vec::new(),
            block_file: None,
            block_response: BlockResponse::Ip(Ipv4Addr::UNSPECIFIED),
        }
    }
}

/// Normalize a domain name: lowercase and strip trailing dots.
fn normalize_name(s: &str) -> String {
    s.trim().trim_end_matches('.').to_ascii_lowercase()
}

impl Config {
    /// Full router domain name, e.g. "router.lan".
    pub fn router_fqdn(&self) -> String {
        format!("{}.{}", self.router_name, self.domain)
    }

    /// Read and parse config from a file.
    pub fn from_file(path: &str) -> Result<Config, Box<dyn std::error::Error>> {
        let text = std::fs::read_to_string(path)?;
        Config::parse(&text)
    }

    /// Parse config text, overriding built-in defaults with provided keys.
    pub fn parse(text: &str) -> Result<Config, Box<dyn std::error::Error>> {
        let mut cfg = Config::default();
        // Accumulate upstream entries separately; replace default only if at least one is provided.
        let mut upstream: Vec<String> = Vec::new();
        let mut records: Vec<StaticRecord> = Vec::new();

        for (lineno, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                return Err(format!("line {}: missing '=': {}", lineno + 1, line).into());
            };
            let key = key.trim();
            let value = value.trim();
            match key {
                "upstream" => {
                    if value.is_empty() {
                        log_err!("config: line {}: empty upstream, skipping", lineno + 1);
                    } else {
                        match normalize_upstream(value) {
                            Ok((addr, uses_hostname)) => {
                                if uses_hostname {
                                    log_err!(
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
                            log_err!(
                                "config: line {}: duplicate record '{}', keeping first entry",
                                lineno + 1,
                                rec.name
                            );
                        } else {
                            records.push(rec);
                        }
                    }
                    Err(e) => log_err!(
                        "config: line {}: invalid record '{}': {}",
                        lineno + 1,
                        value,
                        e
                    ),
                },
                "listen" => {
                    validate_listen(value).map_err(|e| {
                        format!("line {}: invalid listen value '{value}': {e}", lineno + 1)
                    })?;
                    cfg.listen = value.to_string();
                }
                "domain" => {
                    let domain = normalize_name(value);
                    if !crate::dns::is_valid_domain_name(&domain) {
                        return Err(
                            format!("line {}: invalid domain '{domain}'", lineno + 1).into()
                        );
                    }
                    cfg.domain = domain;
                }
                "router_name" => {
                    let router_name = normalize_name(value);
                    if !crate::dns::is_valid_domain_name(&router_name) {
                        return Err(format!(
                            "line {}: invalid router_name '{router_name}'",
                            lineno + 1
                        )
                        .into());
                    }
                    cfg.router_name = router_name;
                }
                "router_ip" => {
                    cfg.router_ip = value.parse().map_err(|e| {
                        format!("line {}: invalid router_ip '{value}': {e}", lineno + 1)
                    })?;
                }
                "upstream_file" => cfg.upstream_file = non_empty(value),
                "lease_file" => cfg.lease_file = non_empty(value),
                "cache" => {
                    cfg.cache = parse_bool(value).map_err(|e| {
                        format!("line {}: invalid cache value '{value}': {e}", lineno + 1)
                    })?;
                }
                "cache_max_entries" => {
                    let max_entries: usize = value.parse().map_err(|e| {
                        format!(
                            "line {}: invalid cache_max_entries '{value}': {e}",
                            lineno + 1
                        )
                    })?;
                    if max_entries == 0 {
                        return Err(format!(
                            "line {}: cache_max_entries must be greater than 0",
                            lineno + 1
                        )
                        .into());
                    }
                    cfg.cache_max_entries = max_entries;
                }
                "cache_ttl" => {
                    let cache_ttl: u64 = value.parse().map_err(|e| {
                        format!("line {}: invalid cache_ttl '{value}': {e}", lineno + 1)
                    })?;
                    if cache_ttl > MAX_CACHE_TTL_SECS {
                        return Err(format!(
                            "line {}: cache_ttl must be <= {MAX_CACHE_TTL_SECS}",
                            lineno + 1
                        )
                        .into());
                    }
                    cfg.cache_ttl = cache_ttl;
                }
                "max_inflight" => {
                    let max_inflight: usize = value.parse().map_err(|e| {
                        format!("line {}: invalid max_inflight '{value}': {e}", lineno + 1)
                    })?;
                    if max_inflight == 0 {
                        return Err(format!(
                            "line {}: max_inflight must be greater than 0",
                            lineno + 1
                        )
                        .into());
                    }
                    cfg.max_inflight = max_inflight;
                }
                "log_queries" => {
                    cfg.log_queries = parse_bool(value).map_err(|e| {
                        format!(
                            "line {}: invalid log_queries value '{value}': {e}",
                            lineno + 1
                        )
                    })?;
                }
                "block_file" => cfg.block_file = non_empty(value),
                "block_response" => {
                    cfg.block_response = if value.eq_ignore_ascii_case("nxdomain") {
                        BlockResponse::NxDomain
                    } else {
                        BlockResponse::Ip(value.parse().map_err(|e| {
                            format!("line {}: invalid block_response '{value}': {e}", lineno + 1)
                        })?)
                    };
                }
                "captive" => {
                    cfg.captive = parse_bool(value).map_err(|e| {
                        format!("line {}: invalid captive value '{value}': {e}", lineno + 1)
                    })?;
                }
                "captive_ip" => {
                    cfg.captive_ip = value.parse().map_err(|e| {
                        format!("line {}: invalid captive_ip '{value}': {e}", lineno + 1)
                    })?;
                }
                _ => {}
            }
        }

        if !upstream.is_empty() {
            cfg.upstream = upstream;
        }
        cfg.records = records;
        if cfg.router_fqdn().len() > 253 {
            return Err("router_name.domain exceeds maximum DNS name length (253)".into());
        }

        Ok(cfg)
    }
}

fn non_empty(value: &str) -> Option<String> {
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

/// Maximum allowed cache TTL (1 year) to avoid `Instant` overflow.
const MAX_CACHE_TTL_SECS: u64 = 86_400 * 365;

/// Validate and normalize a numeric upstream (`ip:port` with port > 0, or bare `ip` -> port 53).
///
/// Returns `Ok(None)` when `value` is neither a `SocketAddr` nor an `IpAddr`.
pub fn parse_numeric_upstream(value: &str) -> Result<Option<String>, &'static str> {
    if let Ok(addr) = value.parse::<SocketAddr>() {
        if addr.port() == 0 {
            return Err("port must be greater than 0");
        }
        return Ok(Some(addr.to_string()));
    }
    if let Ok(ip) = value.parse::<IpAddr>() {
        return Ok(Some(SocketAddr::new(ip, 53).to_string()));
    }
    Ok(None)
}

/// Return true if a normalized host looks like a malformed numeric IPv4 address (digits and dots only).
fn is_malformed_ipv4_like(host: &str) -> bool {
    !host.is_empty() && host.bytes().all(|b| b.is_ascii_digit() || b == b'.')
}

/// Validate a listen address (`ip:port` or `host:port`; port 0 allowed for ephemeral binding).
fn validate_listen(value: &str) -> Result<(), &'static str> {
    if value.parse::<SocketAddr>().is_ok() {
        return Ok(());
    }
    if let Some((host, port)) = value.rsplit_once(':')
        && port.parse::<u16>().is_ok()
    {
        let norm_host = normalize_name(host);
        if crate::dns::is_valid_domain_name(&norm_host) && !is_malformed_ipv4_like(&norm_host) {
            return Ok(());
        }
    }
    Err("expected ip:port or host:port")
}

/// Validate and normalize an upstream (`ip:port`, bare `ip` -> port 53, or `host:port`).
/// Returns `(normalized, uses_hostname)`.
fn normalize_upstream(value: &str) -> Result<(String, bool), &'static str> {
    if let Some(addr) = parse_numeric_upstream(value)? {
        return Ok((addr, false));
    }
    if let Some((host, port)) = value.rsplit_once(':')
        && let Ok(port_num) = port.parse::<u16>()
    {
        if port_num == 0 {
            return Err("port must be greater than 0");
        }
        let norm_host = normalize_name(host);
        if crate::dns::is_valid_domain_name(&norm_host) && !is_malformed_ipv4_like(&norm_host) {
            return Ok((format!("{norm_host}:{port_num}"), true));
        }
    }
    Err("expected ip, ip:port, or host:port")
}

/// Parse a boolean value ("true"/"1"/"yes"/"on" or "false"/"0"/"no"/"off").
fn parse_bool(v: &str) -> Result<bool, &'static str> {
    match v.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        _ => Err("expected true/false/yes/no/on/off/1/0"),
    }
}

/// Parse a single static record formatted as `name,A,ip,ttl`.
fn parse_record(value: &str) -> Result<StaticRecord, Box<dyn std::error::Error>> {
    let parts: Vec<&str> = value.split(',').map(|s| s.trim()).collect();
    if parts.len() != 4 {
        return Err("expected format name,A,ip,ttl".into());
    }
    let name = normalize_name(parts[0]);
    if !crate::dns::is_valid_domain_name(&name) {
        return Err("invalid record name".into());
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
        let text = "# comment\n\n   \ndomain=home\n";
        let cfg = Config::parse(text).unwrap();
        assert_eq!(cfg.domain, "home");
    }

    #[test]
    fn bad_record_does_not_fail_parse() {
        // Invalid records are logged and skipped while keeping the config valid.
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
        assert!(Config::parse("cache=treu\ncache=true\n").is_err());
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
        assert!(Config::parse("upstream=bad host:53\n").is_err());
        assert!(Config::parse("upstream=192.168.1.999:53\n").is_err());
        assert!(Config::parse("listen=\n").is_err());
        assert!(Config::parse("listen=0.0.0.0\n").is_err());
        assert!(Config::parse("listen=bad host:5353\n").is_err());
        assert!(Config::parse("listen=192.168.1.999:5353\n").is_err());
        assert!(Config::parse("domain=a..b\n").is_err());
        assert!(Config::parse("router_name=bad host\n").is_err());
        let long_label = "a".repeat(63);
        let long_part = format!("{long_label}.{long_label}.aa");
        assert!(Config::parse(&format!("domain={long_part}\nrouter_name={long_part}\n")).is_err());
        assert!(Config::parse("cache true\n").is_err());
        assert!(Config::parse(&format!("cache_ttl={}\n", MAX_CACHE_TTL_SECS + 1)).is_err());
        assert_eq!(Config::parse("cache_ttl=86400\n").unwrap().cache_ttl, 86400);
        assert!(Config::parse("log_queries=true\n").unwrap().log_queries);
        assert!(Config::parse("log_queries=maybe\n").is_err());
    }

    #[test]
    fn parse_numeric_upstream_rejects_port_zero() {
        assert_eq!(
            parse_numeric_upstream("1.1.1.1").unwrap(),
            Some("1.1.1.1:53".to_string())
        );
        assert_eq!(
            parse_numeric_upstream("[::1]:5353").unwrap(),
            Some("[::1]:5353".to_string())
        );
        assert!(parse_numeric_upstream("1.1.1.1:0").is_err());
        assert!(parse_numeric_upstream("[::1]:0").is_err());
        assert_eq!(parse_numeric_upstream("dns.example:53").unwrap(), None);
    }
}
