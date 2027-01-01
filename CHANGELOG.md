# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.5.0]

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
- `config` validates `upstream` entries (including port > 0), non-empty
  `domain`/`router_name`, positive `cache_max_entries`/`max_inflight`,
  `cache_ttl` (<= 1 year), and booleans strictly; ignores empty
  `*_file=`/`upstream=` values; and rejects empty record names.
- `leases` skips malformed `expiry` timestamps instead of treating them as
  never-expiring and strips trailing dots from hostnames.
- Unified comments (source and `config.example`) and runtime logs in English;
  logging ignores broken-pipe/write errors; `--config=<path>` and trailing CLI
  flags are handled cleanly.
- CI now runs `cargo clippy --all-targets -- -D warnings`.
- Startup now exits non-zero on invalid config values, malformed lines missing
  `=`, invalid `listen`/domain/record names, invalid or missing `--config`
  values, or unknown CLI flags; uses defaults only when the default config file
  is absent; and reports built-in defaults and `cache_ttl=0s` accurately.
- Per-query resolution logs are now opt-in via `log_queries=true` (default
  `false`) to avoid stdout contention on small routers.
- `README.md` updated to clarify config error handling, blocklist format,
  resolution order (with `UDP and TCP` moved above `License`), `log_queries`,
  and cache behavior; removed the stale hardcoded coverage badge.

### Fixed
- Fixed off-by-one in max DNS name length validation (now accounts for the root
  zero byte, max 255 octets on the wire).
- Validate UDP reply header, ID, opcode, and question before retrying over TCP
  on `TC=1` or oversized (`> 4096` bytes) replies; loop UDP `recv` and enforce
  a total deadline on upstream TCP reads.
- Do not cache `QR=0` or EDNS0 extended RCODE replies (such as `BADVERS`).
- Avoid TOCTOU and overlapping hot-reloads by reading file content and `mtime`
  from one handle, leaving `last_mtime` unset on startup read errors, and
  guarding reloads with `ReloadGuard`; remove unused `load`/`load_result`
  wrappers from `leases` and `blocklist`.
- Precompute `domain_suffix`, check local-zone `NXDOMAIN` before cache lookups,
  and reuse the cache for non-A/non-IN queries in captive mode when enabled.
- Guard `inflight` counters with `Drop`, check `inflight` before allocating UDP
  request buffers, handle spawn/accept errors safely, log unexpected TCP
  listener exit, add TCP connection lifetime deadline, return `SERVFAIL` on UDP
  overload, return header-only `FORMERR` (`QDCOUNT=0`) when `QDCOUNT != 1`,
  align `skip_name` max length to 254, and preserve `AA` when truncating UDP
  responses.
- Avoid evicting unrelated cache entries when updating an existing key at
  capacity, sweep expired entries only when full, and guard cache `ttl` against
  zero and `Instant` overflow.
- Avoid blocking system DNS lookups for numeric `upstream` entries, reject
  port `0` in `upstream_file`, validate `host:port` hostnames strictly, and
  cache resolved hostname upstream addresses for 60 seconds.
- Prevent cache poisoning across `RD`, `CD`, and EDNS0 `DO` flags and skip
  caching referrals (`RA=0`, `AA=0`, `ANCOUNT=0`) or responses larger than
  4096 bytes; rewrite `RD` alongside transaction ID on cache hits.
- Return `None` from `response_rcode` on malformed Additional/OPT sections
  (including non-root owner or duplicate OPT records), echo EDNS0 OPT on
  locally synthesized responses, and preserve extended RCODE when truncating
  UDP responses.
- Serve local, blocked, and cached UDP queries inline so slow or unreachable
  upstreams cannot exhaust `max_inflight` and starve them; apply a single
  deadline across upstream TCP connect/write/read and fail over to the next
  upstream on `SERVFAIL` or `TC=1` with failed TCP fallback.
- Detect hot-reload changes via `(mtime, size)` (and inode on Unix), move
  file reloads onto a background thread off the UDP fast path, fix the removal
  log message when `clear_on_not_found` runs after `read_file_with_stat` fails
  with `NotFound`, cap expiring DHCP lease TTLs to the remaining lifetime, and
  skip invalid or multi-label DHCP hostnames.
- Enforce TCP read/write deadlines, isolate EDNS0 OPT records in the cache
  (with a 4085-byte cap so appending an 11-byte OPT stays within 4096 bytes),
  bypass the cache when EDNS Client Subnet (ECS) appears in queries or
  responses, keep `CacheKey` equality/hashing aligned via `CacheKeyView`, and
  preserve `DO`/`AD`/`RA`/`CD` flags consistently across local responses, cache
  hits, and truncated UDP replies.
- Tighten EDNS0 OPT TLV validation and backward compression pointer target
  checks, reject UDP queries larger than 4096 bytes with `FORMERR`, validate
  `router_name.domain` length (<= 253), and inspect OPT once per query.
- Resolve hostname upstreams lazily with per-upstream wait deadlines, check
  Additional/OPT validity inside the UDP receive loop, prefer complete
  `SERVFAIL` over truncated `SERVFAIL` on failover, and replace
  thread-per-request spawning with independent lazy bounded UDP/TCP worker
  pools and rate-limited TCP overload logging.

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
