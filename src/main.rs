//! nanodns — minimal DNS server for small local networks.
//!
//! Usage:
//!   nanodns --config ./config.example
//!
//! If --config is omitted, /etc/nanodns/config is used.
//! If that default file is missing, built-in defaults apply.

/// Write an informational line to stdout, ignoring write/broken-pipe errors.
#[cfg(not(test))]
macro_rules! log_info {
    ($($arg:tt)*) => {{
        use std::io::Write;
        let _ = writeln!(std::io::stdout(), $($arg)*);
    }};
}

#[cfg(test)]
macro_rules! log_info {
    ($($arg:tt)*) => {{
        println!($($arg)*);
    }};
}

/// Write an error line to stderr, ignoring write/broken-pipe errors.
#[cfg(not(test))]
macro_rules! log_err {
    ($($arg:tt)*) => {{
        use std::io::Write;
        let _ = writeln!(std::io::stderr(), $($arg)*);
    }};
}

#[cfg(test)]
macro_rules! log_err {
    ($($arg:tt)*) => {{
        eprintln!($($arg)*);
    }};
}

mod blocklist;
mod cache;
mod config;
mod dns;
mod forward;
mod leases;
mod resolver;
mod server;

use config::{BlockResponse, Config};

/// Default config file path.
const DEFAULT_CONFIG_PATH: &str = "/etc/nanodns/config";

fn main() {
    let (config_path, explicit_config) = parse_args(std::env::args().skip(1));

    let config = match load_config(&config_path, explicit_config) {
        Ok(cfg) => cfg,
        Err(e) => {
            log_err!("nanodns: failed to load config {}: {}", config_path, e);
            std::process::exit(1);
        }
    };

    // Startup summary (the bound address and port are logged by server::run).
    log_info!("nanodns: starting");
    log_info!("nanodns: config: {}", config_path);
    log_info!("nanodns: local zone: {}", config.domain);
    log_info!("nanodns: upstream: {}", config.upstream.join(", "));
    if let Some(path) = &config.upstream_file {
        log_info!("nanodns: upstream_file: {}", path);
    }
    if config.cache {
        log_info!(
            "nanodns: cache: on (max_entries={}, ttl={}s)",
            config.cache_max_entries,
            config.cache_ttl
        );
    } else {
        log_info!("nanodns: cache: off");
    }
    log_info!("nanodns: max_inflight: {}", config.max_inflight);
    if let Some(path) = &config.block_file {
        let what = match config.block_response {
            BlockResponse::NxDomain => "NXDOMAIN".to_string(),
            BlockResponse::Ip(ip) => ip.to_string(),
        };
        log_info!("nanodns: blocklist: {} -> {}", path, what);
    }
    if config.captive {
        log_info!("nanodns: captive mode ON -> {}", config.captive_ip);
    }

    if let Err(e) = server::run(config) {
        log_err!("nanodns: fatal server error: {}", e);
        std::process::exit(1);
    }
}

/// Parse CLI arguments and return `(config_path, was_config_explicit)`.
fn parse_args(args: impl Iterator<Item = String>) -> (String, bool) {
    let mut args = args;
    let mut config_path = DEFAULT_CONFIG_PATH.to_string();
    let mut explicit = false;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" => {
                if let Some(path) = args.next() {
                    config_path = path;
                    explicit = true;
                } else {
                    log_err!(
                        "nanodns: --config requires a value, keeping {}",
                        config_path
                    );
                }
            }
            "-h" | "--help" => {
                log_info!("Usage: nanodns [--config <path>]");
                std::process::exit(0);
            }
            other => {
                if let Some(path) = other.strip_prefix("--config=") {
                    if path.is_empty() {
                        log_err!(
                            "nanodns: --config= requires a value, keeping {}",
                            config_path
                        );
                    } else {
                        config_path = path.to_string();
                        explicit = true;
                    }
                } else {
                    log_err!("nanodns: unknown argument: {}", other);
                }
            }
        }
    }
    (config_path, explicit)
}

/// Load config from disk; built-in defaults apply only when the default file is missing.
fn load_config(path: &str, explicit: bool) -> Result<Config, Box<dyn std::error::Error>> {
    match Config::from_file(path) {
        Ok(cfg) => Ok(cfg),
        Err(e) => {
            let is_not_found = e
                .downcast_ref::<std::io::Error>()
                .is_some_and(|io_err| io_err.kind() == std::io::ErrorKind::NotFound);
            if is_not_found && !explicit {
                log_err!("nanodns: config {} not found, using defaults", path);
                Ok(Config::default())
            } else {
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempFileGuard(std::path::PathBuf);

    impl Drop for TempFileGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    #[test]
    fn parse_args_handles_config_variants_and_trailing_flags() {
        let args = ["--config", "/tmp/a.conf", "--unknown"]
            .into_iter()
            .map(String::from);
        assert_eq!(parse_args(args), ("/tmp/a.conf".to_string(), true));

        let args = ["--config=/tmp/b.conf"].into_iter().map(String::from);
        assert_eq!(parse_args(args), ("/tmp/b.conf".to_string(), true));

        let args = ["--config="].into_iter().map(String::from);
        assert_eq!(parse_args(args), (DEFAULT_CONFIG_PATH.to_string(), false));

        let args = std::iter::empty::<String>();
        assert_eq!(parse_args(args), (DEFAULT_CONFIG_PATH.to_string(), false));
    }

    #[test]
    fn load_config_handles_missing_and_invalid_files() {
        let missing = std::env::temp_dir().join(format!(
            "nanodns-missing-config-{}.conf",
            std::process::id()
        ));
        let missing_str = missing.to_string_lossy().into_owned();
        assert!(load_config(&missing_str, false).is_ok());
        assert!(load_config(&missing_str, true).is_err());

        let invalid_path = std::env::temp_dir().join(format!(
            "nanodns-invalid-config-{}.conf",
            std::process::id()
        ));
        let _invalid_guard = TempFileGuard(invalid_path.clone());
        std::fs::write(&invalid_path, "cache=treu\n").unwrap();
        let invalid_str = invalid_path.to_string_lossy().into_owned();
        assert!(load_config(&invalid_str, false).is_err());
        assert!(load_config(&invalid_str, true).is_err());

        let valid_path =
            std::env::temp_dir().join(format!("nanodns-valid-config-{}.conf", std::process::id()));
        let _valid_guard = TempFileGuard(valid_path.clone());
        std::fs::write(&valid_path, "domain=home\n").unwrap();
        let cfg = load_config(&valid_path.to_string_lossy(), true).unwrap();
        assert_eq!(cfg.domain, "home");
    }
}
