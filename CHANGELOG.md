# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- DNS over TCP listener and upstream TCP forwarding with automatic fallback on
  truncated (`TC=1`) UDP replies and oversized UDP replies (`> 4096` bytes).
- `upstream_file` support for DHCP-provided DNS servers (bare IPs or `ip:port`,
  hot-reloaded by `mtime`, falling back to `upstream` when missing or empty).
- EDNS0 OPT payload size parsing for UDP responses (512 bytes without EDNS0,
  clamped to `[512, 4096]` with EDNS0).

### Changed
- Hot-reload of `leases`, `blocklist`, and `upstream_file` now reads and parses
  files outside mutex locks and preserves previous state on transient read errors.
- Local-zone non-A queries return authoritative `NODATA` / `NXDOMAIN` instead of
  leaking upstream; blocked non-A queries with a sinkhole IP return `NODATA`.
- Only non-truncated `NOERROR`/`NXDOMAIN` upstream responses are cached.
- Static `record` entries now override `router_name.domain` IP/TTL; duplicate
  record names keep the first entry with a warning.
- `blocklist` wildcards use a `HashSet` with O(labels) lookup and deduplicated
  rule counts.
- `config` validates `upstream` entries and booleans strictly, ignores empty
  `*_file=`/`upstream=` values, and rejects empty record names.
- `leases` skips malformed `expiry` timestamps instead of treating them as
  never-expiring and strips trailing dots from hostnames.
- Runtime logs unified in English; `--config=<path>` and trailing CLI flags are
  handled cleanly.

### Fixed
- Fixed off-by-one in max DNS name length validation (now accounts for the root
  zero byte, max 255 octets on the wire).
- Validate UDP reply header/ID before retrying over TCP on `TC=1`.
- Guard `inflight` counters with `Drop`, handle spawn/accept errors safely, add
  TCP connection lifetime deadline, return `SERVFAIL` on UDP overload instead of
  blocking the receive loop, return `FORMERR` when `QDCOUNT != 1`, and preserve
  `AA` when truncating UDP responses.
- Avoid evicting unrelated cache entries when updating an existing key at
  capacity, and only sweep expired entries when full.
- Avoid blocking system DNS lookups for numeric `upstream` entries.

## [0.4.0]

### Added
- Domain blocking (ad/tracking sinkhole): new `block_file` option points to a
  list of domains (one per line, `#` comments, `*.domain` wildcards). Blocked
  names are answered with `block_response` — either a sinkhole IP (default
  `0.0.0.0`) or `NXDOMAIN` — and are never forwarded or cached.
- The block file is hot-reloaded by mtime (same mechanism as leases), so lists
  updated by an external tool are picked up without a restart. Large lists
  (StevenBlack/AdGuard, ~150k domains) are stored in a `HashSet` for O(1) lookup.

### Changed
- Resolution order: blocklist is checked after local records (so your own
  services can never be blocked) and before cache/forwarding.

## [0.3.0]

### Added
- Hot-reload of the lease file: leases are re-read when the file's mtime changes
  (checked at most once every 2 seconds), so clients that join after startup are
  resolved without restarting the service.
- Lease expiry handling: a `Lease` now carries `expires_at`; expired leases are
  skipped both on load and on lookup (`expires_at == 0` means never expires).
- Bounded response cache: new `cache_max_entries` and `cache_ttl` options. On
  insertion the cache drops expired entries and evicts entries once the limit is
  reached.
- Concurrent request handling: each request is served on its own thread so a slow
  upstream no longer blocks the whole server. New `max_inflight` option caps the
  number of concurrent worker threads (requests over the cap run inline).
- Authoritative answer flag: local A answers and local NXDOMAIN responses now set
  the `AA` bit; forwarded responses are passed through unchanged.

### Changed
- Cache key now includes the query class (`name:qtype:qclass`).
- Configured `domain`, `router_name` and static record names are normalized
  (lower-cased, trailing dot stripped).

### Fixed
- Stricter DNS name parsing: per-label length is limited to 63 octets, labels are
  restricted to `a-z 0-9 - _`, and a leading/trailing hyphen is rejected.

## [0.2.0]

### Added
- README rewritten in English; project documented as a standalone product.
- Status badges (CI, coverage, version, license, dependencies).
- GitHub Actions CI workflow (fmt + build + test).
- `license` field (AGPL-3.0) in `Cargo.toml`.

## [0.1.0]

### Added
- Initial minimal UDP DNS server: header/question parsing, A record responses,
  local `.lan` zone, static records, DHCP lease resolution, upstream forwarding,
  a simple cache and a captive mode.
- Zero external dependencies (Rust `std` only).
