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

enum CliAction {
    Help,
    Run { config_path: String, explicit: bool },
}

fn main() {
    let (config_path, explicit_config) = match parse_args(std::env::args().skip(1)) {
        Ok(CliAction::Help) => {
            log_info!("Usage: nanodns [--config <path>]");
            std::process::exit(0);
        }
        Ok(CliAction::Run {
            config_path,
            explicit,
        }) => (config_path, explicit),
        Err(e) => {
            log_err!("nanodns: {e}");
            log_err!("Usage: nanodns [--config <path>]");
            std::process::exit(1);
        }
    };

    let (config, loaded_from_file) = match load_config(&config_path, explicit_config) {
        Ok(res) => res,
        Err(e) => {
            log_err!("nanodns: failed to load config {}: {}", config_path, e);
            std::process::exit(1);
        }
    };

    // Startup summary (the bound address and port are logged by server::run).
    log_info!("nanodns: starting");
    if loaded_from_file {
        log_info!("nanodns: config: {}", config_path);
    } else {
        log_info!(
            "nanodns: config: built-in defaults ({} not found)",
            config_path
        );
    }
    log_info!("nanodns: local zone: {}", config.domain);
    log_info!("nanodns: upstream: {}", config.upstream.join(", "));
    if let Some(path) = &config.upstream_file {
        log_info!("nanodns: upstream_file: {}", path);
    }
    if config.cache && config.cache_ttl > 0 {
        log_info!(
            "nanodns: cache: on (max_entries={}, ttl={}s)",
            config.cache_max_entries,
            config.cache_ttl
        );
    } else if config.cache {
        log_info!("nanodns: cache: off (cache_ttl=0s)");
    } else {
        log_info!("nanodns: cache: off");
    }
    log_info!("nanodns: max_inflight: {}", config.max_inflight);
    if config.log_queries {
        log_info!("nanodns: log_queries: on");
    }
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

/// Parse CLI arguments strictly; invalid or unknown flags return an error.
fn parse_args(args: impl Iterator<Item = String>) -> Result<CliAction, String> {
    let mut args = args;
    let mut config_path = DEFAULT_CONFIG_PATH.to_string();
    let mut explicit = false;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" => {
                let path = args
                    .next()
                    .ok_or_else(|| "--config requires a value".to_string())?;
                if path.is_empty() {
                    return Err("--config requires a non-empty value".to_string());
                }
                config_path = path;
                explicit = true;
            }
            "-h" | "--help" => return Ok(CliAction::Help),
            other => {
                if let Some(path) = other.strip_prefix("--config=") {
                    if path.is_empty() {
                        return Err("--config= requires a value".to_string());
                    }
                    config_path = path.to_string();
                    explicit = true;
                } else {
                    return Err(format!("unknown argument: {other}"));
                }
            }
        }
    }
    Ok(CliAction::Run {
        config_path,
        explicit,
    })
}

/// Load config from disk; built-in defaults apply only when the default file is missing.
///
/// Returns `(config, loaded_from_file)`.
fn load_config(path: &str, explicit: bool) -> Result<(Config, bool), Box<dyn std::error::Error>> {
    match Config::from_file(path) {
        Ok(cfg) => Ok((cfg, true)),
        Err(e) => {
            let is_not_found = e
                .downcast_ref::<std::io::Error>()
                .is_some_and(|io_err| io_err.kind() == std::io::ErrorKind::NotFound);
            if is_not_found && !explicit {
                log_err!("nanodns: config {} not found, using defaults", path);
                Ok((Config::default(), false))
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
    fn parse_args_handles_config_variants_and_rejects_errors() {
        let args = ["--config", "/tmp/a.conf"].into_iter().map(String::from);
        assert!(matches!(
            parse_args(args),
            Ok(CliAction::Run { config_path, explicit: true }) if config_path == "/tmp/a.conf"
        ));

        let args = ["--config=/tmp/b.conf"].into_iter().map(String::from);
        assert!(matches!(
            parse_args(args),
            Ok(CliAction::Run { config_path, explicit: true }) if config_path == "/tmp/b.conf"
        ));

        let args = std::iter::empty::<String>();
        assert!(matches!(
            parse_args(args),
            Ok(CliAction::Run { config_path, explicit: false }) if config_path == DEFAULT_CONFIG_PATH
        ));

        assert!(matches!(
            parse_args(["--help"].into_iter().map(String::from)),
            Ok(CliAction::Help)
        ));
        assert!(parse_args(["--config"].into_iter().map(String::from)).is_err());
        assert!(parse_args(["--config="].into_iter().map(String::from)).is_err());
        assert!(parse_args(["--unknown"].into_iter().map(String::from)).is_err());
    }

    #[test]
    fn load_config_handles_missing_and_invalid_files() {
        let missing = std::env::temp_dir().join(format!(
            "nanodns-missing-config-{}.conf",
            std::process::id()
        ));
        let missing_str = missing.to_string_lossy().into_owned();
        let (_, loaded) = load_config(&missing_str, false).unwrap();
        assert!(!loaded);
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
        let (cfg, loaded) = load_config(&valid_path.to_string_lossy(), true).unwrap();
        assert!(loaded);
        assert_eq!(cfg.domain, "home");
    }
}
