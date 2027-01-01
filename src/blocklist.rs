//! Domain blocklist (ad/tracking blocking).
//!
//! File format — one domain per line:
//!
//! ```text
//! ads.doubleclick.net
//! tracking.example.com
//! *.adserver.com
//! ```
//!
//! Wildcard `*.domain` blocks both `domain` itself and any subdomain.
//! Blank lines and lines starting with `#` are ignored.
//!
//! Lists can be large (~150k domains), so both exact entries and wildcard
//! base domains are stored in `HashSet`.

use std::collections::HashSet;

/// Parsed blocklist.
#[derive(Debug, Default)]
pub struct Blocklist {
    /// Exact domains.
    exact: HashSet<String>,
    /// Base domains for `*.domain` wildcard rules (match base domain and subdomains).
    wildcards: HashSet<String>,
}

impl Blocklist {
    /// Return whether a domain is blocked (expected lowercased, without trailing dot).
    pub fn is_blocked(&self, name: &str) -> bool {
        if self.exact.contains(name) || self.wildcards.contains(name) {
            return true;
        }
        let mut rest = name;
        while let Some((_, parent)) = rest.split_once('.') {
            if self.wildcards.contains(parent) {
                return true;
            }
            rest = parent;
        }
        false
    }

    /// Number of unique rules in the list (exact + wildcard).
    pub fn len(&self) -> usize {
        self.exact.len() + self.wildcards.len()
    }

    /// Return whether the list is empty.
    pub fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.wildcards.is_empty()
    }
}

/// Parse blocklist text.
pub fn parse(text: &str) -> Blocklist {
    let mut list = Blocklist::default();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.contains('\u{FFFD}') {
            continue;
        }
        let domain = line.trim_end_matches('.').to_ascii_lowercase();
        if let Some(base) = domain.strip_prefix("*.") {
            let base = base.trim_start_matches('.');
            if base.is_empty() {
                continue;
            }
            list.exact.remove(base);
            list.wildcards.insert(base.to_string());
        } else if !domain.is_empty() && !list.wildcards.contains(&domain) {
            list.exact.insert(domain);
        }
    }
    list
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_match() {
        let list = parse("ads.doubleclick.net\ntracking.example.com\n");
        assert!(list.is_blocked("ads.doubleclick.net"));
        assert!(list.is_blocked("tracking.example.com"));
        assert!(!list.is_blocked("example.com"));
        assert!(!list.is_blocked("doubleclick.net"));
    }

    #[test]
    fn wildcard_match() {
        let list = parse("*.adserver.com\n");
        assert_eq!(list.len(), 1);
        assert!(list.is_blocked("adserver.com")); // base domain
        assert!(list.is_blocked("a.adserver.com")); // subdomain
        assert!(list.is_blocked("x.y.adserver.com")); // nested subdomain
        assert!(!list.is_blocked("notadserver.com")); // not a label suffix
        assert!(!list.is_blocked("adserver.com.evil.net"));
    }

    #[test]
    fn wildcard_dedup_and_overrides_exact() {
        let list = parse("adserver.com\n*.adserver.com\n*.adserver.com\n*..dup.com\n");
        assert_eq!(list.len(), 2);
        assert!(list.is_blocked("adserver.com"));
        assert!(list.is_blocked("sub.adserver.com"));
        assert!(list.is_blocked("a.dup.com"));
    }

    #[test]
    fn comments_and_blanks_ignored() {
        let list = parse("# comment\n\n   \nads.test\n");
        assert_eq!(list.len(), 1);
        assert!(list.is_blocked("ads.test"));
    }

    #[test]
    fn case_and_trailing_dot_normalized() {
        let list = parse("Ads.Example.COM.\n");
        assert!(list.is_blocked("ads.example.com"));
    }

    #[test]
    fn replacement_char_lines_skipped() {
        let list = parse("bad\u{FFFD}.example\nads.example.com\n");
        assert_eq!(list.len(), 1);
        assert!(list.is_blocked("ads.example.com"));
    }
}
