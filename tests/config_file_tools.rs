use bytesize::ByteSize;
use log::LevelFilter;
use panier::commands::PanierCommands;
use panier::config_file::{HttpMethods, PanierConfig, Protocol};
use panier::config_file_tools::{merge_config, parse_config_file};
use panier::config_host::{ConfigHost, ConfigHostName};
use panier::listen_address::{ListenAddress, ListenAddressError};
use rstest::rstest;
use std::fs;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

static TEMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TempConfigFile {
    path: PathBuf,
}

impl TempConfigFile {
    fn new(contents: &str) -> Self {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let file_name = format!("panier_test_{}_{}.yml", std::process::id(), id);
        let path = std::env::temp_dir().join(file_name);
        fs::write(&path, contents).expect("failed to write temporary config file");
        Self { path }
    }

    fn path_str(&self) -> &str {
        self.path.to_str().expect("temp path should be valid UTF-8")
    }
}

impl Drop for TempConfigFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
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
async fn test_parse_config_file_valid_full() {
    let yaml = r#"
listen: "127.0.0.1:9090"
log_level: warn
proxies:
  default:
    allow_protocols:
      - https
    allow_ports:
      - 443
    allow_hosts:
      - "example.com"
    http_allow_methods:
      - get
    http_request_size_limit: "1MB"
"#;
    let temp = TempConfigFile::new(yaml);

    // Test with `&str`
    let config = parse_config_file(temp.path_str())
        .await
        .expect("should parse valid config file from &str");
    assert_eq!(config.listen, ListenAddress::new("127.0.0.1:9090").unwrap());
    assert_eq!(config.log_level, LevelFilter::Warn);

    let proxy = config
        .proxies
        .get("default")
        .expect("default proxy should exist");
    let protocols = proxy.allow_protocols.as_ref().unwrap();
    assert_eq!(protocols.len(), 1);
    assert!(matches!(protocols[0], Protocol::Https));
    assert_eq!(proxy.allow_ports.as_deref(), Some(&[443][..]));
    assert_eq!(
        proxy.allow_hosts.as_ref().unwrap()[0],
        ConfigHost::HostName(ConfigHostName::new("example.com").unwrap())
    );
    assert!(matches!(
        proxy.http_allow_methods.as_ref().unwrap()[0],
        HttpMethods::GET
    ));
    assert_eq!(proxy.http_request_size_limit, Some(ByteSize::mb(1)));

    // Test with owned `String` via `impl Into<String>`
    let config_from_owned = parse_config_file(temp.path_str().to_string())
        .await
        .expect("should parse valid config file from String");
    assert_eq!(config_from_owned.listen, config.listen);
    assert_eq!(config_from_owned.log_level, config.log_level);
    assert_eq!(config_from_owned.proxies.len(), 1);
}

#[rstest]
#[case::empty_file("")]
#[case::comment_only("# only comments\n")]
#[case::empty_mapping("{}\n")]
#[tokio::test]
async fn test_parse_config_file_empty_or_minimal_uses_defaults(#[case] contents: &str) {
    let temp = TempConfigFile::new(contents);

    let config = parse_config_file(temp.path_str())
        .await
        .expect("should parse minimal config file with defaults");

    assert!(config.proxies.is_empty());
    assert_eq!(config.listen, ListenAddress::new("0.0.0.0:8080").unwrap());
    assert_eq!(config.log_level, LevelFilter::Info);
}

#[tokio::test]
async fn test_parse_config_file_nonexistent_returns_io_error() {
    let nonexistent = std::env::temp_dir().join(format!(
        "panier_nonexistent_{}_missing.yml",
        std::process::id()
    ));

    let err = parse_config_file(nonexistent.to_str().unwrap())
        .await
        .expect_err("missing config file should return an error");

    let io_err = err
        .downcast_ref::<std::io::Error>()
        .expect("error should be std::io::Error");
    assert_eq!(io_err.kind(), ErrorKind::NotFound);
}

#[tokio::test]
async fn test_parse_config_file_directory_returns_error() {
    let dir = std::env::temp_dir();
    let result = parse_config_file(dir.to_str().unwrap()).await;
    assert!(
        result.is_err(),
        "reading a directory should return an error"
    );
}

#[rstest]
#[case::root_sequence_instead_of_map("- item1\n- item2\n")]
#[case::malformed_yaml_unclosed_bracket("proxies: [\n")]
#[case::malformed_yaml_bad_indentation("listen: \"127.0.0.1:8080\"\n  log_level: info\n")]
#[case::invalid_listen_address("listen: \"invalid-address\"\n")]
#[case::invalid_log_level("log_level: invalid_level\n")]
#[case::invalid_protocol("proxies:\n  p:\n    allow_protocols: [ftp]\n")]
#[case::uppercase_http_method("proxies:\n  p:\n    http_allow_methods: [GET]\n")]
#[case::invalid_host("proxies:\n  p:\n    allow_hosts: [\"https://example.com\"]\n")]
#[case::invalid_byte_size("proxies:\n  p:\n    http_request_size_limit: \"not-a-size\"\n")]
#[tokio::test]
async fn test_parse_config_file_invalid_contents_returns_error(#[case] contents: &str) {
    let temp = TempConfigFile::new(contents);
    let result = parse_config_file(temp.path_str()).await;
    assert!(
        result.is_err(),
        "expected parse_config_file to fail for:\n{contents}"
    );
}

#[rstest]
#[case::no_cli_overrides(
    None,
    None,
    "192.168.1.10:8000",
    LevelFilter::Warn,
    "192.168.1.10:8000",
    LevelFilter::Warn
)]
#[case::cli_overrides_listen_ipv4(
    Some("127.0.0.1:9000"),
    None,
    "192.168.1.10:8000",
    LevelFilter::Warn,
    "127.0.0.1:9000",
    LevelFilter::Warn
)]
#[case::cli_overrides_listen_ipv6(
    Some("[::1]:8443"),
    None,
    "192.168.1.10:8000",
    LevelFilter::Info,
    "[::1]:8443",
    LevelFilter::Info
)]
#[case::cli_overrides_log_level_debug(
    None,
    Some(LevelFilter::Debug),
    "192.168.1.10:8000",
    LevelFilter::Info,
    "192.168.1.10:8000",
    LevelFilter::Debug
)]
#[case::cli_overrides_log_level_off(
    None,
    Some(LevelFilter::Off),
    "192.168.1.10:8000",
    LevelFilter::Error,
    "192.168.1.10:8000",
    LevelFilter::Off
)]
#[case::cli_overrides_both_listen_and_log_level(
    Some("10.0.0.1:3000"),
    Some(LevelFilter::Trace),
    "192.168.1.10:8000",
    LevelFilter::Error,
    "10.0.0.1:3000",
    LevelFilter::Trace
)]
fn test_merge_config_priority(
    #[case] cli_listen: Option<&str>,
    #[case] cli_log_level: Option<LevelFilter>,
    #[case] file_listen: &str,
    #[case] file_log_level: LevelFilter,
    #[case] expected_listen: &str,
    #[case] expected_log_level: LevelFilter,
) {
    let file_config = PanierConfig {
        proxies: Default::default(),
        listen: ListenAddress::new(file_listen).unwrap(),
        log_level: file_log_level,
    };
    let command = make_command(cli_listen, cli_log_level);

    let merged = merge_config(&command, &file_config).expect("merge_config should succeed");

    assert_eq!(merged.listen, ListenAddress::new(expected_listen).unwrap());
    assert_eq!(merged.log_level, expected_log_level);
}

#[test]
fn test_merge_config_preserves_proxies() {
    let yaml = r#"
listen: "0.0.0.0:8080"
log_level: info
proxies:
  primary:
    allow_ports: [80, 443]
    http_max_redirects: 5
  secondary:
    deny_ports: [22]
"#;
    let file_config: PanierConfig = yaml_serde::from_str(yaml).unwrap();
    let command = make_command(Some("127.0.0.1:9999"), Some(LevelFilter::Debug));

    let merged = merge_config(&command, &file_config).expect("merge_config should succeed");

    assert_eq!(merged.listen, ListenAddress::new("127.0.0.1:9999").unwrap());
    assert_eq!(merged.log_level, LevelFilter::Debug);
    assert_eq!(merged.proxies.len(), 2);
    assert_eq!(
        merged
            .proxies
            .get("primary")
            .unwrap()
            .allow_ports
            .as_deref(),
        Some(&[80, 443][..])
    );
    assert_eq!(
        merged.proxies.get("primary").unwrap().http_max_redirects,
        Some(5)
    );
    assert_eq!(
        merged
            .proxies
            .get("secondary")
            .unwrap()
            .deny_ports
            .as_deref(),
        Some(&[22][..])
    );
}

#[rstest]
#[case::empty("")]
#[case::hostname("localhost:8080")]
#[case::missing_port("127.0.0.1")]
#[case::unbracketed_ipv6("::1:8080")]
#[case::bracketed_ipv4("[127.0.0.1]:8080")]
#[case::port_overflow("127.0.0.1:65536")]
#[case::port_plus_sign("127.0.0.1:+8080")]
fn test_merge_config_invalid_cli_listen_returns_error(#[case] invalid_listen: &str) {
    let file_config = PanierConfig::default();
    let command = make_command(Some(invalid_listen), None);

    let err = merge_config(&command, &file_config)
        .expect_err("invalid CLI listen address should return ListenAddressError");

    assert_eq!(
        err,
        ListenAddressError::InvalidFormat {
            listen_address: invalid_listen.to_string(),
        }
    );
}
