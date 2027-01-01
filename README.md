# nanoDNS

[![CI](https://github.com/4stm4/nanoDNS/actions/workflows/ci.yml/badge.svg)](https://github.com/4stm4/nanoDNS/actions/workflows/ci.yml)
[![version](https://img.shields.io/badge/version-0.5.0-blue)](https://github.com/4stm4/nanoDNS/releases)
[![license](https://img.shields.io/badge/license-AGPL--3.0-blue)](LICENSE)
[![dependencies](https://img.shields.io/badge/dependencies-std%20only-success)](Cargo.toml)

`nanodns` is a minimal DNS server for small local networks.

A single binary, written in pure Rust `std`, with **zero external dependencies**.

## What it does

`nanodns` listens for UDP and TCP DNS queries and:

- serves A records for a configurable local zone (e.g. `.lan`);
- resolves the router/gateway name (e.g. `router.lan`);
- serves static records defined in the config;
- reads DHCP leases from a plain text file and resolves `hostname.lan` → IP;
- forwards unknown domains to upstream DNS servers;
- supports a simple captive mode and an optional response cache.

## Why

Small routers, home labs, and single-board computers (down to a Raspberry Pi
Zero 2 W) need a tiny DNS that:

- knows local device names coming from DHCP (`phone.lan`, `laptop.lan`);
- provides friendly names for local services (`router.lan`, `admin.lan`);
- forwards everything else to the internet;
- fits into one binary and uses almost no memory or CPU.

## Why zero dependencies

- predictable, fast builds on weak hardware;
- a tiny binary with no crate tree and no transitive vulnerabilities;
- easy to audit and maintain;
- `std` is enough: UDP sockets, byte parsing, `HashMap`.

No `tokio`, `axum`, `serde`, `toml`, `hickory`, `anyhow`, `log`, etc.

## Build

```sh
cargo build --release
```

> Requires a Rust toolchain (edition 2024) and a system linker.

## Run

```sh
# with a config file
cargo run -- --config ./config.example

# or the built binary
./target/release/nanodns --config ./config.example
```

If `--config` is not passed, `/etc/nanodns/config` is used.
If that default file is missing, built-in defaults apply (listen `0.0.0.0:5353`,
zone `lan`, router `router`/`192.168.4.1`, upstream `1.1.1.1:53`).
An explicitly passed missing `--config` file, read error, invalid config
value (invalid `record=` lines are logged and skipped), missing `--config`
value, or unknown CLI flag exits with a non-zero status.

> Development uses port **5353** because port 53 requires root.
> Note that on systems running mDNS (`avahi-daemon`), port 5353 may already be
> taken — pick another port via `listen=` in that case.

## Verify

```sh
cargo build
cargo test
cargo run -- --config ./config.example
```

In another terminal:

```sh
dig @127.0.0.1 -p 5353 router.lan A
dig @127.0.0.1 -p 5353 admin.lan A
dig @127.0.0.1 -p 5353 google.com A
```

`router.lan` and `admin.lan` are answered from local data; `google.com` is
forwarded to an upstream server.

## Config format

Simple `key=value`, no TOML/JSON. Lines starting with `#` are comments, blank
lines are ignored. See [`config.example`](config.example).

| Key           | Purpose                                                           |
|---------------|-------------------------------------------------------------------|
| `listen`      | UDP and TCP address and port (`0.0.0.0:5353`)                     |
| `domain`      | local zone (`lan`)                                                |
| `router_name` | router name; `router_name.domain` resolves to `router_ip`         |
| `router_ip`   | router IPv4                                                        |
| `upstream`    | upstream DNS (multiple lines allowed, tried in order)             |
| `upstream_file` | optional file with DHCP-provided DNS IPs or `ip:port` (hot-reloaded) |
| `lease_file`  | path to the DHCP lease file                                       |
| `cache`       | `true`/`false` — enable the response cache                        |
| `cache_max_entries` | max number of cached entries (default 1024)                 |
| `cache_ttl`   | cache entry TTL in seconds (default 60)                           |
| `max_inflight`| max concurrent upstream UDP workers / TCP connections (default 64) |
| `log_queries` | `true`/`false` — log each resolved query to stdout (default `false`) |
| `block_file`  | path to a domain blocklist (ad/tracking blocking)                 |
| `block_response` | answer for blocked domains: an IP (default `0.0.0.0`) or `NXDOMAIN` |
| `captive`     | `true`/`false` — captive mode                                     |
| `captive_ip`  | IPv4 returned in captive mode                                     |
| `record`      | static record: `record=name,A,ip,ttl`                            |

## Lease file format

A plain text file, one lease per line:

```text
aa:bb:cc:dd:ee:ff 192.168.4.23 phone 1780310000
11:22:33:44:55:66 192.168.4.42 laptop 1780310000
```

Fields: `MAC IP hostname expiry`. `nanodns` resolves:

```text
phone.lan  -> 192.168.4.23
laptop.lan -> 192.168.4.42
```

The lease file is **hot-reloaded** when its mtime, size, or inode (on Unix) changes (checked at
most once every 2 seconds), so clients that join after startup are picked up
without a restart. `expiry` is a unix timestamp; expired leases are not resolved
(`expiry == 0` means it never expires). Response TTL for expiring leases is
capped to the remaining lifetime (up to 60s).

If the lease file is missing or a line is malformed, the server does not crash —
it simply skips it.

## Domain blocking

Set `block_file` to a list of domains to sinkhole (ads/trackers):

```text
# one domain per line, '#' comments, '*.domain' wildcards
ads.doubleclick.net
tracking.example.com
*.adserver.com
```

A wildcard `*.adserver.com` blocks both `adserver.com` and any subdomain.
Blocked names are answered with `block_response` (a sinkhole IP such as `0.0.0.0`,
or `NXDOMAIN`) and are never forwarded or cached. Local records always win over
the blocklist, so you cannot accidentally block your own services.

The block file is **hot-reloaded** when its mtime, size, or inode (on Unix) changes (checked at
most once every 2 seconds), so an external updater can refresh the list without
a restart.
Large lists (~150k domains) are kept in a hash set for O(1) lookups. Note that
only one bare domain or `*.domain` wildcard per line is parsed; lists in
hosts-file (`0.0.0.0 domain`) or AdGuard (`||domain^`) syntax must be converted
first.

## Resolution order

1. captive mode (if enabled; non-A/non-IN queries use cache if enabled, then forward);
2. static records from the config (can override `router_name.domain` IP/TTL);
3. `router_name.domain`;
4. leases from the lease file;
5. blocklist (blocked → sinkhole IP / NXDOMAIN; non-A with sinkhole IP → NODATA);
6. local zone with no matching record → authoritative `NXDOMAIN`;
7. cache (if enabled);
8. forward to upstream (`upstream_file` if present and non-empty, else `upstream`);
9. otherwise `SERVFAIL` (upstream unreachable).

## Captive mode

When `captive=true`, **every** A/IN query returns `captive_ip` (handy for a
captive portal page). Queries that are **not A** or **not IN** are served from
the cache when enabled, otherwise **forwarded** to upstream (a simple choice
instead of returning NOTIMP).

## Current limitations (v0.5)

- one question per packet only (`FORMERR` otherwise);
- only A records are served locally (other IN queries in the local zone return
  `NODATA` / `NXDOMAIN` locally without forwarding);
- name compression is **not** supported in the question; upstream responses are
  proxied as-is (we do not parse their compression);
- no DNSSEC;
- no DoH/DoT;
- no local IPv6/AAAA (non-local AAAA is forwarded upstream);
- the cache is simple (no LRU): bounded by `cache_max_entries` (evicting
  arbitrary entries when full), with a fixed `cache_ttl` and a 4085-byte cap per
  cached response (so appending an 11-byte EDNS0 OPT stays within 4096 bytes);
  queries with `RD=0` or `CD=1` bypass the cache, and the
  EDNS0 `DO` and header `AD` bits are part of the cache key;
- the config is `key=value`, not TOML/JSON.

See [CHANGELOG.md](CHANGELOG.md) for the full version history.

## Layout

```
nanodns/
├─ Cargo.toml
├─ README.md
├─ config.example
└─ src/
   ├─ main.rs      # CLI, config loading, startup
   ├─ config.rs    # key=value parser
   ├─ dns.rs       # DNS packet parsing/building
   ├─ server.rs    # UDP/TCP listeners
   ├─ resolver.rs  # answer-selection logic
   ├─ leases.rs    # DHCP lease reading
   ├─ blocklist.rs # domain blocking (ad/tracking)
   ├─ forward.rs   # upstream forwarding
   └─ cache.rs     # simple cache
```

## UDP and TCP

nanoDNS listens on the configured address and port using both transports.
It also forwards TCP queries and retries truncated UDP upstream replies over
TCP. Set `upstream_file=/run/nanodhcp/eth0.dns` to use DHCP-provided resolvers
(IP addresses or `ip:port`, one per line; hot-reloaded when mtime, size, or inode on Unix changes). The configured
`upstream` values are used when the file is missing or empty.

## License

[AGPL-3.0](LICENSE).
