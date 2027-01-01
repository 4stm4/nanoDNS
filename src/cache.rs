//! Simple bounded DNS response cache without LRU.
//!
//! Key: `name:qtype:qclass:do`. Value: raw upstream response bytes plus expiry
//! timestamp. TTL and maximum entry count are configured in the config file.

use std::collections::HashMap;
use std::time::{Duration, Instant};

/// Upper bound on a single cached response so large TCP answers cannot bloat memory.
const MAX_CACHED_RESPONSE_BYTES: usize = 4096;

/// Cached entry: raw response bytes and expiration instant.
struct CacheEntry {
    response: Vec<u8>,
    expires_at: Instant,
}

/// Response cache, toggled by the config flag.
pub struct Cache {
    enabled: bool,
    max_entries: usize,
    ttl: Duration,
    entries: HashMap<String, CacheEntry>,
}

impl Cache {
    /// Create a cache. When `enabled = false`, all operations are no-ops.
    pub fn new(enabled: bool, max_entries: usize, ttl_secs: u64) -> Self {
        Cache {
            enabled,
            max_entries: max_entries.max(1),
            ttl: Duration::from_secs(ttl_secs),
            entries: HashMap::new(),
        }
    }

    /// Build the cache key from query name, type, class, and EDNS0 DO flag.
    fn key(name: &str, qtype: u16, qclass: u16, dnssec_ok: bool) -> String {
        format!("{}:{}:{}:{}", name, qtype, qclass, u8::from(dnssec_ok))
    }

    /// Fetch a raw response if present and not expired.
    ///
    /// Returns the bytes without rewriting the DNS ID or RD flag (the caller does that).
    pub fn get(&self, name: &str, qtype: u16, qclass: u16, dnssec_ok: bool) -> Option<Vec<u8>> {
        if !self.enabled || self.ttl.is_zero() {
            return None;
        }
        let entry = self
            .entries
            .get(&Self::key(name, qtype, qclass, dnssec_ok))?;
        if entry.expires_at <= Instant::now() {
            // Expired — ignore now (removed physically on the next full insert).
            return None;
        }
        Some(entry.response.clone())
    }

    /// Store a raw response with the configured TTL.
    ///
    /// Responses larger than `MAX_CACHED_RESPONSE_BYTES` are skipped.
    /// Expired entries are swept only when full; if still at capacity,
    /// arbitrary entries are evicted (no LRU needed for a small router).
    pub fn put(&mut self, name: &str, qtype: u16, qclass: u16, dnssec_ok: bool, response: Vec<u8>) {
        if !self.enabled || self.ttl.is_zero() || response.len() > MAX_CACHED_RESPONSE_BYTES {
            return;
        }
        let Some(expires_at) = Instant::now().checked_add(self.ttl) else {
            return;
        };
        let key = Self::key(name, qtype, qclass, dnssec_ok);
        if !self.entries.contains_key(&key) && self.entries.len() >= self.max_entries {
            self.cleanup_expired();
            while self.entries.len() >= self.max_entries {
                // Drop an arbitrary entry to stay within the limit.
                let Some(evict) = self.entries.keys().next().cloned() else {
                    break;
                };
                self.entries.remove(&evict);
            }
        }
        self.entries.insert(
            key,
            CacheEntry {
                response,
                expires_at,
            },
        );
    }

    /// Remove all expired entries.
    fn cleanup_expired(&mut self) {
        let now = Instant::now();
        self.entries.retain(|_, e| e.expires_at > now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_cache_returns_nothing() {
        let mut c = Cache::new(false, 1024, 60);
        c.put("a.lan", 1, 1, false, vec![1, 2, 3]);
        assert!(c.get("a.lan", 1, 1, false).is_none());
    }

    #[test]
    fn put_then_get() {
        let mut c = Cache::new(true, 1024, 60);
        c.put("a.lan", 1, 1, false, vec![1, 2, 3]);
        assert_eq!(c.get("a.lan", 1, 1, false), Some(vec![1, 2, 3]));
        assert!(c.get("a.lan", 1, 1, true).is_none()); // different DO bit -> miss
        assert!(c.get("a.lan", 28, 1, false).is_none()); // different type -> miss
        assert!(c.get("a.lan", 1, 3, false).is_none()); // different class -> miss
    }

    #[test]
    fn expired_entry_ignored() {
        let mut c = Cache::new(true, 1024, 60);
        c.entries.insert(
            Cache::key("old.lan", 1, 1, false),
            CacheEntry {
                response: vec![9],
                expires_at: Instant::now() - Duration::from_secs(1),
            },
        );
        assert!(c.get("old.lan", 1, 1, false).is_none());
    }

    #[test]
    fn respects_max_entries() {
        let mut c = Cache::new(true, 2, 60);
        c.put("a.lan", 1, 1, false, vec![1]);
        c.put("b.lan", 1, 1, false, vec![2]);
        c.put("c.lan", 1, 1, false, vec![3]);
        // Limit is 2, so at most two entries remain.
        assert!(c.entries.len() <= 2);
    }

    #[test]
    fn updating_existing_key_at_capacity_does_not_evict_other() {
        let mut c = Cache::new(true, 2, 60);
        c.put("a.lan", 1, 1, false, vec![1]);
        c.put("b.lan", 1, 1, false, vec![2]);
        c.put("a.lan", 1, 1, false, vec![10]);
        assert_eq!(c.get("a.lan", 1, 1, false), Some(vec![10]));
        assert_eq!(c.get("b.lan", 1, 1, false), Some(vec![2]));
    }

    #[test]
    fn zero_and_overflow_ttl_do_not_panic() {
        let mut zero = Cache::new(true, 4, 0);
        zero.put("a.lan", 1, 1, false, vec![1]);
        assert!(zero.get("a.lan", 1, 1, false).is_none());
        assert!(zero.entries.is_empty());

        let mut huge = Cache::new(true, 4, u64::MAX);
        huge.put("a.lan", 1, 1, false, vec![1]);
        assert!(huge.get("a.lan", 1, 1, false).is_none());
    }

    #[test]
    fn oversized_response_is_not_cached() {
        let mut c = Cache::new(true, 4, 60);
        c.put(
            "big.example",
            16,
            1,
            false,
            vec![0; MAX_CACHED_RESPONSE_BYTES + 1],
        );
        assert!(c.get("big.example", 16, 1, false).is_none());
        assert!(c.entries.is_empty());
    }
}
