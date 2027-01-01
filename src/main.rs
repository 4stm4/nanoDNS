//! nanodns — минимальный DNS-сервер для локальной Wi-Fi сети TinyWifi.
//!
//! Запуск:
//!   nanodns --config ./config.example
//!
//! Если --config не передан, используется /etc/nanodns/config.
//! Если файла нет — применяются встроенные дефолты.

mod blocklist;
mod cache;
mod config;
mod dns;
mod forward;
mod leases;
mod resolver;
mod server;

use config::{BlockResponse, Config};

/// Путь к конфигу по умолчанию.
const DEFAULT_CONFIG_PATH: &str = "/etc/nanodns/config";

fn main() {
    let config_path = parse_args(std::env::args().skip(1));

    let config = load_config(&config_path);

    // Стартовый лог (адрес и фактически привязанный порт логирует server::run).
    println!("nanodns: starting");
    println!("nanodns: config: {}", config_path);
    println!("nanodns: local zone: {}", config.domain);
    println!("nanodns: upstream: {}", config.upstream.join(", "));
    if let Some(path) = &config.upstream_file {
        println!("nanodns: upstream_file: {}", path);
    }
    if config.cache {
        println!(
            "nanodns: cache: on (max_entries={}, ttl={}s)",
            config.cache_max_entries, config.cache_ttl
        );
    } else {
        println!("nanodns: cache: off");
    }
    println!("nanodns: max_inflight: {}", config.max_inflight);
    if let Some(path) = &config.block_file {
        let what = match config.block_response {
            BlockResponse::NxDomain => "NXDOMAIN".to_string(),
            BlockResponse::Ip(ip) => ip.to_string(),
        };
        println!("nanodns: blocklist: {} -> {}", path, what);
    }
    if config.captive {
        println!("nanodns: captive mode ON -> {}", config.captive_ip);
    }

    if let Err(e) = server::run(config) {
        eprintln!("nanodns: fatal server error: {}", e);
        std::process::exit(1);
    }
}

/// Разобрать аргументы и вернуть путь к конфигу.
fn parse_args(args: impl Iterator<Item = String>) -> String {
    let mut args = args;
    let mut config_path = DEFAULT_CONFIG_PATH.to_string();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" => {
                if let Some(path) = args.next() {
                    config_path = path;
                } else {
                    eprintln!(
                        "nanodns: --config requires a value, keeping {}",
                        config_path
                    );
                }
            }
            "-h" | "--help" => {
                println!("Usage: nanodns [--config <path>]");
                std::process::exit(0);
            }
            other => {
                if let Some(path) = other.strip_prefix("--config=") {
                    if path.is_empty() {
                        eprintln!(
                            "nanodns: --config= requires a value, keeping {}",
                            config_path
                        );
                    } else {
                        config_path = path.to_string();
                    }
                } else {
                    eprintln!("nanodns: unknown argument: {}", other);
                }
            }
        }
    }
    config_path
}

/// Загрузить конфиг из файла; при ошибке вернуть дефолты.
fn load_config(path: &str) -> Config {
    match Config::from_file(path) {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!(
                "nanodns: failed to read config {} ({}), using defaults",
                path, e
            );
            Config::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_args_handles_config_variants_and_trailing_flags() {
        let args = ["--config", "/tmp/a.conf", "--unknown"]
            .into_iter()
            .map(String::from);
        assert_eq!(parse_args(args), "/tmp/a.conf");

        let args = ["--config=/tmp/b.conf"].into_iter().map(String::from);
        assert_eq!(parse_args(args), "/tmp/b.conf");

        let args = ["--config="].into_iter().map(String::from);
        assert_eq!(parse_args(args), DEFAULT_CONFIG_PATH);

        let args = std::iter::empty::<String>();
        assert_eq!(parse_args(args), DEFAULT_CONFIG_PATH);
    }
}
