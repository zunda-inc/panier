mod common;

use axum::Router;
use axum::http::StatusCode;
use axum::routing::get;
use common::{
    build_proxy_with_hosts, proxy_url, spawn_panier_server, spawn_panier_server_with_config,
};
use panier::config_file::PanierConfig;
use rstest::rstest;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use tracing::level_filters::LevelFilter;
use tracing_subscriber::fmt::format::FmtSpan;

const HOSTS_CONF: &str = "127.0.0.1 allowed.example.test\n";

#[derive(Clone, Default)]
struct SharedLogBuffer(Arc<Mutex<Vec<u8>>>);

impl SharedLogBuffer {
    fn contents(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

struct MutexGuardWriter(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for MutexGuardWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn extract_req_id(line: &str) -> String {
    let start = line.find("req_id=").expect("log line missing req_id=") + "req_id=".len();
    let rest = &line[start..];
    let end = rest.find([' ', '}']).expect("malformed span fields");
    rest[..end].to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_concurrent_request_logs_carry_isolated_per_request_span_attributes() {
    let buffer = SharedLogBuffer::default();
    let writer_buf = buffer.0.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::level_filters::LevelFilter::INFO)
        .with_ansi(false)
        .with_writer(move || MutexGuardWriter(writer_buf.clone()))
        .finish();
    tracing::subscriber::set_global_default(subscriber).unwrap();

    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin_listener.local_addr().unwrap().port();
    let origin_app = Router::new().route("/ok", get(|| async { (StatusCode::OK, "ok") }));
    tokio::spawn(async move {
        axum::serve(origin_listener, origin_app).await.unwrap();
    });

    let proxy = build_proxy_with_hosts(Some(vec!["*.example.test"]), Some(vec!["10.0.0.0/8"]));
    let panier_port =
        spawn_panier_server(HashMap::from([("api".to_string(), proxy)]), HOSTS_CONF).await;

    let client = reqwest::Client::new();
    let allowed_target = format!("http://allowed.example.test:{origin_port}/ok?foo=bar");
    let denied_target = format!("http://10.0.0.5:{origin_port}/ok?secret=1");

    let (ok_resp, denied_resp) = tokio::join!(
        client
            .get(proxy_url(panier_port, "api", &allowed_target))
            .send(),
        client
            .get(proxy_url(panier_port, "api", &denied_target))
            .send(),
    );
    assert_eq!(ok_resp.unwrap().status(), StatusCode::OK);
    assert_eq!(denied_resp.unwrap().status(), StatusCode::FORBIDDEN);

    let logs = buffer.contents();
    let panier_lines: Vec<&str> = logs
        .lines()
        .filter(|line| line.contains("panier::request_handler:"))
        .collect();
    assert_eq!(panier_lines.len(), 4, "unexpected logs:\n{logs}");

    let allowed_lines: Vec<&&str> = panier_lines
        .iter()
        .filter(|line| line.contains(&allowed_target))
        .collect();
    assert_eq!(allowed_lines.len(), 2, "unexpected logs:\n{logs}");
    assert!(allowed_lines[0].contains("Request started"));
    assert!(allowed_lines[0].contains("method=GET"));
    assert!(allowed_lines[0].contains("proxy=api"));
    assert!(allowed_lines[1].contains("Request completed"));
    assert!(allowed_lines[1].contains("status=200"));
    let allowed_req_id = extract_req_id(allowed_lines[0]);
    assert_eq!(allowed_req_id, extract_req_id(allowed_lines[1]));

    let denied_lines: Vec<&&str> = panier_lines
        .iter()
        .filter(|line| line.contains(&denied_target))
        .collect();
    assert_eq!(denied_lines.len(), 2, "unexpected logs:\n{logs}");
    assert!(denied_lines[0].contains("Request started"));
    assert!(denied_lines[1].contains("WARN"));
    assert!(denied_lines[1].contains("Request rejected error="));
    let denied_req_id = extract_req_id(denied_lines[0]);
    assert_eq!(denied_req_id, extract_req_id(denied_lines[1]));

    assert_ne!(allowed_req_id, denied_req_id);
}

#[rstest]
#[case::warn_event(LevelFilter::WARN, FmtSpan::NONE)]
// The handler logs nothing at `ERROR`, so the span's creation is logged to observe it.
#[case::error_span(LevelFilter::ERROR, FmtSpan::NEW)]
#[tokio::test]
async fn test_restrictive_log_levels_keep_per_request_span_attributes(
    #[case] max_level: LevelFilter,
    #[case] span_events: FmtSpan,
) {
    let buffer = SharedLogBuffer::default();
    let writer_buf = buffer.0.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(max_level)
        .with_span_events(span_events)
        .with_ansi(false)
        .with_writer(move || MutexGuardWriter(writer_buf.clone()))
        .finish();
    // Thread-local to avoid the global default above; the server task runs on this same thread.
    let _guard = tracing::subscriber::set_default(subscriber);

    let proxy = build_proxy_with_hosts(None, Some(vec!["10.0.0.0/8"]));
    let panier_port =
        spawn_panier_server(HashMap::from([("api".to_string(), proxy)]), HOSTS_CONF).await;
    let denied_target = "http://10.0.0.5/ok?secret=1";

    let resp = reqwest::get(proxy_url(panier_port, "api", denied_target))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    let logs = buffer.contents();
    let panier_lines: Vec<&str> = logs
        .lines()
        .filter(|line| line.contains("panier::request_handler:"))
        .collect();
    assert_eq!(panier_lines.len(), 1, "unexpected logs:\n{logs}");
    assert!(panier_lines[0].contains("proxy=api"));
    assert!(panier_lines[0].contains(denied_target));
}

#[rstest]
#[case::trusted_peer(&["127.0.0.1"], "client_ip=203.0.113.10")]
#[case::untrusted_peer(&[], "client_ip=127.0.0.1")]
#[tokio::test]
async fn test_client_ip_reads_x_forwarded_for_only_from_trusted_proxies(
    #[case] trusted_proxies: &[&str],
    #[case] expected_field: &str,
) {
    let buffer = SharedLogBuffer::default();
    let writer_buf = buffer.0.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || MutexGuardWriter(writer_buf.clone()))
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let proxy = build_proxy_with_hosts(None, Some(vec!["10.0.0.0/8"]));
    let config = PanierConfig {
        proxies: HashMap::from([("api".to_string(), proxy)]),
        trusted_proxies: trusted_proxies
            .iter()
            .map(|cidr| cidr.parse().unwrap())
            .collect(),
        ..PanierConfig::default()
    };
    let panier_port = spawn_panier_server_with_config(config, HOSTS_CONF).await;

    let resp = reqwest::Client::new()
        .get(proxy_url(panier_port, "api", "http://10.0.0.5/"))
        .header("X-Forwarded-For", "203.0.113.10")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    let logs = buffer.contents();
    assert!(logs.contains(expected_field), "unexpected logs:\n{logs}");
}
