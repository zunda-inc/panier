use clap::Parser;
use panier::commands::PanierCommands;
use panier::config_file::{PanierConfig, Proxy};
use panier::config_file_tools::{merge_config, parse_config_file};
use panier::listen_address::{ListenAddress, ListenAddressError};
use rstest::rstest;
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use tempfile::NamedTempFile;
use tracing::level_filters::LevelFilter;

fn write_temp_config(contents: &str) -> NamedTempFile {
    let mut file = NamedTempFile::new().unwrap();
    file.write_all(contents.as_bytes()).unwrap();
    file
}

fn make_command(
    listen: Option<&str>,
    log_level: Option<LevelFilter>,
    json_log: Option<bool>,
) -> PanierCommands {
    PanierCommands {
        config: "panier.yml".to_string(),
        listen: listen.map(str::to_string),
        log_level,
        json_log,
        check_config: false,
    }
}

#[tokio::test]
async fn test_parse_config_file_valid() {
    let temp = write_temp_config("listen: \"127.0.0.1:9090\"\nlog_level: warn\n");
    let config = parse_config_file(temp.path().to_str().unwrap())
        .await
        .unwrap();
    assert_eq!(config.listen, ListenAddress::new("127.0.0.1:9090").unwrap());
    assert_eq!(config.log_level, LevelFilter::WARN);
}

#[test]
fn test_merge_config_priority_and_invalid_listen() {
    let file_config = PanierConfig {
        proxies: HashMap::from([("primary".to_string(), Proxy::default())]),
        listen: ListenAddress::new("192.168.1.10:8000").unwrap(),
        log_level: LevelFilter::WARN,
        json_log: true,
        trusted_proxies: vec!["10.0.0.0/8".parse().unwrap()],
    };

    let preserved = merge_config(&make_command(None, None, None), &file_config).unwrap();
    assert_eq!(preserved, file_config);

    let overridden = merge_config(
        &make_command(Some("[::1]:8443"), Some(LevelFilter::DEBUG), Some(false)),
        &file_config,
    )
    .unwrap();
    assert_eq!(overridden.listen, ListenAddress::new("[::1]:8443").unwrap());
    assert_eq!(overridden.log_level, LevelFilter::DEBUG);
    assert!(!overridden.json_log);
    assert_eq!(overridden.proxies, file_config.proxies);

    let err = merge_config(
        &make_command(Some("localhost:8080"), None, None),
        &file_config,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ListenAddressError::InvalidFormat {
            listen_address: "localhost:8080".to_string(),
        }
    );
}

#[rstest]
#[case::bare_flag(&["panier", "--json-log"], Some(true))]
#[case::explicit_value(&["panier", "--json-log", "false"], Some(false))]
fn test_cli_json_log_value_is_optional(#[case] args: &[&str], #[case] expected: Option<bool>) {
    let command = PanierCommands::try_parse_from(args).unwrap();
    assert_eq!(command.json_log, expected);
}

#[test]
fn test_cli_check_config_outputs_valid_even_with_warn_log_level() {
    let valid_warn_cfg = write_temp_config("log_level: warn\nproxies:\n  api: {}\n");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_panier"))
        .args(["--check-config", "--config"])
        .arg(valid_warn_cfg.path())
        .output()
        .unwrap();
    assert!(output.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(combined.contains("Your configuration is valid."));
}

#[test]
fn test_cli_starts_listening_after_applying_configured_logger() {
    let config = write_temp_config("json_log: true\n");
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_panier"))
        .args(["--listen", "127.0.0.1:0", "--config"])
        .arg(config.path())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    // The stream ends without this line if the server dies while starting.
    let started = BufReader::new(child.stderr.take().unwrap())
        .lines()
        .map_while(Result::ok)
        .any(|line| {
            line.contains(r#""message":"Listening""#) && line.contains(r#""listen":"127.0.0.1:0""#)
        });
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(started);
}
