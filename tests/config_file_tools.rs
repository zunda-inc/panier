use log::LevelFilter;
use panier::commands::PanierCommands;
use panier::config_file::{PanierConfig, Protocol, Proxy};
use panier::config_file_tools::{merge_config, parse_config_file};
use panier::listen_address::{ListenAddress, ListenAddressError};
use rstest::rstest;
use std::collections::HashMap;
use std::io::{ErrorKind, Write};
use std::process::Command;
use tempfile::{NamedTempFile, tempdir};

fn write_temp_config(contents: &str) -> NamedTempFile {
    let mut file = NamedTempFile::new().unwrap();
    file.write_all(contents.as_bytes()).unwrap();
    file
}

fn make_command(listen: Option<&str>, log_level: Option<LevelFilter>) -> PanierCommands {
    PanierCommands {
        config: "panier.yml".to_string(),
        listen: listen.map(str::to_string),
        log_level,
        check_config: false,
    }
}

#[tokio::test]
async fn test_parse_config_file_valid() {
    let yaml = r#"
listen: "127.0.0.1:9090"
log_level: warn
proxies:
  default:
    allow_protocols: [https]
    allow_ports: [443]
"#;
    let temp = write_temp_config(yaml);
    let path_str = temp.path().to_str().unwrap();

    let config = parse_config_file(path_str).await.unwrap();
    assert_eq!(config.listen, ListenAddress::new("127.0.0.1:9090").unwrap());
    assert_eq!(config.log_level, LevelFilter::Warn);
    assert_eq!(
        config.proxies.get("default"),
        Some(&Proxy {
            allow_protocols: Some(vec![Protocol::Https]),
            allow_ports: Some(vec![443]),
            ..Proxy::default()
        })
    );

    // Owned `String` via `impl Into<String>`
    let config_from_owned = parse_config_file(path_str.to_string()).await.unwrap();
    assert_eq!(config_from_owned, config);
}

#[tokio::test]
async fn test_parse_config_file_nonexistent_returns_io_error() {
    let dir = tempdir().unwrap();
    let nonexistent = dir.path().join("missing.yml");

    let err = parse_config_file(nonexistent.to_str().unwrap())
        .await
        .unwrap_err();
    let io_err = err.downcast_ref::<std::io::Error>().unwrap();
    assert_eq!(io_err.kind(), ErrorKind::NotFound);
}

#[rstest]
#[case::malformed_yaml("proxies: [\n")]
#[case::schema_error("listen: \"invalid-address\"\n")]
#[tokio::test]
async fn test_parse_config_file_invalid_contents_returns_error(#[case] contents: &str) {
    let temp = write_temp_config(contents);
    assert!(
        parse_config_file(temp.path().to_str().unwrap())
            .await
            .is_err()
    );
}

#[rstest]
#[case::no_cli_overrides(None, None, "192.168.1.10:8000", LevelFilter::Warn)]
#[case::cli_overrides_listen(Some("127.0.0.1:9000"), None, "127.0.0.1:9000", LevelFilter::Warn)]
#[case::cli_overrides_log_level(
    None,
    Some(LevelFilter::Debug),
    "192.168.1.10:8000",
    LevelFilter::Debug
)]
#[case::cli_overrides_both(
    Some("[::1]:8443"),
    Some(LevelFilter::Trace),
    "[::1]:8443",
    LevelFilter::Trace
)]
fn test_merge_config_priority_and_preserves_proxies(
    #[case] cli_listen: Option<&str>,
    #[case] cli_log_level: Option<LevelFilter>,
    #[case] expected_listen: &str,
    #[case] expected_log_level: LevelFilter,
) {
    let file_config = PanierConfig {
        proxies: HashMap::from([(
            "primary".to_string(),
            Proxy {
                allow_ports: Some(vec![80, 443]),
                ..Proxy::default()
            },
        )]),
        listen: ListenAddress::new("192.168.1.10:8000").unwrap(),
        log_level: LevelFilter::Warn,
    };
    let command = make_command(cli_listen, cli_log_level);

    let merged = merge_config(&command, &file_config).unwrap();

    assert_eq!(merged.listen, ListenAddress::new(expected_listen).unwrap());
    assert_eq!(merged.log_level, expected_log_level);
    assert_eq!(merged.proxies, file_config.proxies);
}

#[test]
fn test_merge_config_invalid_cli_listen_returns_error() {
    let command = make_command(Some("localhost:8080"), None);
    let err = merge_config(&command, &PanierConfig::default()).unwrap_err();
    assert_eq!(
        err,
        ListenAddressError::InvalidFormat {
            listen_address: "localhost:8080".to_string(),
        }
    );
}

#[test]
fn test_cli_check_config_outputs_valid_even_with_warn_log_level_and_rejects_invalid_settings() {
    let bin = env!("CARGO_BIN_EXE_panier");

    let valid_warn_cfg = write_temp_config(
        r#"
log_level: warn
proxies:
  api:
    allow_hosts: ["_mta-sts.example.com"]
    http_response_allow_status_codes: [200]
    http_request_pass_headers: ["Accept"]
"#,
    );
    let ok_output = Command::new(bin)
        .args(["--check-config", "--config"])
        .arg(valid_warn_cfg.path())
        .output()
        .unwrap();
    assert!(ok_output.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&ok_output.stdout),
        String::from_utf8_lossy(&ok_output.stderr)
    );
    assert!(
        combined.contains("Your configuration is valid."),
        "expected check-config confirmation output, got: {combined}"
    );

    for invalid_yaml in [
        "proxies:\n  \"bad/name\": {}\n",
        "proxies:\n  api:\n    http_response_allow_status_codes: [999]\n",
        "proxies:\n  api:\n    http_request_pass_headers: [\"Bad Header\"]\n",
    ] {
        let invalid_cfg = write_temp_config(invalid_yaml);
        let err_output = Command::new(bin)
            .args(["--check-config", "--config"])
            .arg(invalid_cfg.path())
            .output()
            .unwrap();
        assert!(
            !err_output.status.success(),
            "expected --check-config failure for:\n{invalid_yaml}"
        );
    }
}
