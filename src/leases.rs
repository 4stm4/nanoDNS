//! DHCP lease file parsing.
//!
//! File format (one lease per line):
//!
//! ```text
//! aa:bb:cc:dd:ee:ff 192.168.4.23 phone 1780310000
//! 11:22:33:44:55:66 192.168.4.42 laptop 1780310000
//! ```
//!
//! Fields: MAC, IP, hostname, expiry (optional unix timestamp).
//! `expiry == 0` means the lease never expires (static lease).

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::{SystemTime, UNIX_EPOCH};

/// Single DHCP lease: IPv4 address, hostname, and expiry (unix seconds; 0 = never).
#[derive(Debug, Clone, PartialEq)]
pub struct Lease {
    pub ip: Ipv4Addr,
    pub hostname: String,
    pub expires_at: u64,
}

/// Current unix timestamp in seconds.
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Parse lease file contents; malformed and expired lines are skipped.
pub fn parse(text: &str) -> HashMap<String, Lease> {
    let now = unix_now();
    let mut map = HashMap::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.contains('\u{FFFD}') {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        // Require at least MAC, IP, and hostname.
        if fields.len() < 3 {
            continue;
        }
        let Ok(ip) = fields[1].parse::<Ipv4Addr>() else {
            continue;
        };
        let hostname = fields[2].trim_end_matches('.').to_ascii_lowercase();
        if hostname.is_empty()
            || hostname == "*"
            || hostname.contains('.')
            || !crate::dns::is_valid_domain_name(&hostname)
        {
            continue;
        }
        // expiry is optional (omitted = 0 / never); skip malformed values.
        let expires_at = match fields.get(3) {
            None => 0,
            Some(s) => match s.parse::<u64>() {
                Ok(ts) => ts,
                Err(_) => continue,
            },
        };
        // Skip already expired leases.
        if expires_at != 0 && expires_at <= now {
            continue;
        }
        map.insert(
            hostname.clone(),
            Lease {
                ip,
                hostname,
                expires_at,
            },
        );
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_leases() {
        let text = "\
aa:bb:cc:dd:ee:ff 192.168.4.23 phone 0
11:22:33:44:55:66 192.168.4.42 laptop 0
";
        let map = parse(text);
        assert_eq!(map.get("phone").unwrap().ip, Ipv4Addr::new(192, 168, 4, 23));
        assert_eq!(
            map.get("laptop").unwrap().ip,
            Ipv4Addr::new(192, 168, 4, 42)
        );
    }

    #[test]
    fn skip_broken_lines() {
        let text = "\
garbage
aa:bb:cc:dd:ee:ff not-an-ip phone 0
11:22:33:44:55:66 192.168.4.42 laptop 0
";
        let map = parse(text);
        assert_eq!(map.len(), 1);
        assert_eq!(
            map.get("laptop").unwrap().ip,
            Ipv4Addr::new(192, 168, 4, 42)
        );
    }

    #[test]
    fn skip_expired_lease() {
        // expires_at in the past — lease is skipped.
        let text = "aa:bb:cc:dd:ee:ff 192.168.4.23 phone 1\n";
        assert!(parse(text).is_empty());
    }

    #[test]
    fn keep_future_and_infinite() {
        let future = unix_now() + 3600;
        let text = format!(
            "aa:bb:cc:dd:ee:ff 192.168.4.23 phone {future}\n\
             11:22:33:44:55:66 192.168.4.42 laptop 0\n"
        );
        let map = parse(&text);
        assert_eq!(map.len(), 2);
    }

    #[test]
    fn skip_invalid_expiry_and_normalize_trailing_dot() {
        let text = "\
aa:bb:cc:dd:ee:ff 192.168.4.10 badexp not-a-timestamp
11:22:33:44:55:66 192.168.4.20 phone.
";
        let map = parse(text);
        assert_eq!(map.len(), 1);
        assert_eq!(map.get("phone").unwrap().ip, Ipv4Addr::new(192, 168, 4, 20));
        assert_eq!(map.get("phone").unwrap().expires_at, 0);
    }

    #[test]
    fn replacement_char_lines_skipped() {
        let text = "aa:bb:cc:dd:ee:ff 192.168.4.10 bad\u{FFFD}host 0\n\
                    11:22:33:44:55:66 192.168.4.20 good 0\n";
        let map = parse(text);
        assert_eq!(map.len(), 1);
        assert!(map.contains_key("good"));
    }

    #[test]
    fn invalid_and_dotted_hostnames_skipped() {
        let text = "\
aa:bb:cc:dd:ee:ff 192.168.4.10 sub.host 0
11:22:33:44:55:66 192.168.4.11 -bad 0
22:33:44:55:66:77 192.168.4.12 bad_name! 0
33:44:55:66:77:88 192.168.4.13 valid-host 0
";
        let map = parse(text);
        assert_eq!(map.len(), 1);
        assert!(map.contains_key("valid-host"));
    }
}
