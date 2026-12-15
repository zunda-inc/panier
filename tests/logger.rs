mod common;

use axum::Router;
use axum::http::StatusCode;
use axum::routing::get;
use common::{build_offline_resolver, build_proxy_with_hosts};
use panier::config_file::PanierConfig;
use panier::server::{AppState, build_router};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;

const HOSTS_CONF: &str = "\
127.0.0.1 allowed.example.test
";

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

    // Spawn mock upstream origin
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin_listener.local_addr().unwrap().port();
    let origin_app = Router::new().route("/ok", get(|| async { (StatusCode::OK, "ok") }));
    tokio::spawn(async move {
        axum::serve(origin_listener, origin_app).await.unwrap();
    });

    // Spawn panier proxy server
    let proxy = build_proxy_with_hosts(Some(vec!["*.example.test"]), Some(vec!["10.0.0.0/8"]));
    let config = PanierConfig {
        proxies: HashMap::from([("api".to_string(), proxy)]),
        ..PanierConfig::default()
    };
    let panier_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let panier_port = panier_listener.local_addr().unwrap().port();
    let app = build_router(AppState {
        config: Arc::new(config),
        resolver: build_offline_resolver(HOSTS_CONF),
    });
    tokio::spawn(async move {
        axum::serve(panier_listener, app).await.unwrap();
    });

    let client = reqwest::Client::new();
    let allowed_target = format!("http://allowed.example.test:{origin_port}/ok?foo=bar");
    let mut allowed_url =
        url::Url::parse(&format!("http://127.0.0.1:{panier_port}/proxy/api")).unwrap();
    allowed_url
        .query_pairs_mut()
        .append_pair("req", &allowed_target);

    let denied_target = format!("http://10.0.0.5:{origin_port}/ok?secret=1");
    let mut denied_url =
        url::Url::parse(&format!("http://127.0.0.1:{panier_port}/proxy/api")).unwrap();
    denied_url
        .query_pairs_mut()
        .append_pair("req", &denied_target);

    let (ok_resp, denied_resp) = tokio::join!(
        client.get(allowed_url).send(),
        client.get(denied_url).send(),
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
    let denied_req_id = extract_req_id(denied_lines[0]);
    assert_eq!(denied_req_id, extract_req_id(denied_lines[1]));

    assert_ne!(allowed_req_id, denied_req_id);
}
