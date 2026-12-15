# Security and Bugfix Resolution History

This document records the security audits, bug fixes, and architectural simplifications carried out across `panier`'s development history (PRs #1–#6). For behaviors deliberately settled as specifications or trade-offs rather than code changes, see [design_tradeoffs.md](./design_tradeoffs.md).

---

## PR #1 — Initial Proxy Pipeline & Baseline Hardening

- Established the multi-stage inspection pipeline around `/proxy/{proxy_name}?req=<url>`:
  - **Before-request inspection** (`src/before_request_inspection.rs`): protocol, port, host/IP pattern, HTTP method, and declared `Content-Length` checks.
  - **During-request filtering & inspection** (`src/during_request_filter.rs`, `src/during_request_inspection.rs`, `src/reqwest_dns_resolver.rs`, `src/reqwest_redirect_policy.rs`): request/response header filtering, streaming request body size enforcement (`http_body_util::Limited`), custom DNS resolution IP checks, and per-hop redirect inspection (`http_max_redirects`, defaulting to `10`).
  - **After-request inspection** (`src/after_request_inspection.rs`, `src/json_depth_visitor.rs`): status code allow/deny rules, response size limits, and JSON (`jiter` + `serde_stacker`) / XML (`roxmltree`) payload validation.

## PR #2 — Redirect Method Enforcement, Canonical IP Matching, and Query Strictness

- **HTTP method re-validation across redirects** (`7a5293d`): Tracked effective method transitions across redirect hops (`POST` -> `GET` on `301`/`302`, non-`HEAD` -> `GET` on `303`) so `http_allow_methods` and `http_deny_methods` cannot be bypassed via `3xx` redirects.
- **IPv4-mapped IPv6 SSRF prevention** (`edacfef`): Normalized IP addresses with `IpAddr::to_canonical()` in `ConfigIpAddress` and `ConfigHost` so `[::ffff:127.0.0.1]` and `AAAA ::ffff:x.x.x.x` DNS records cannot bypass IPv4 `deny_hosts` / `allow_hosts` CIDRs.
- **Multiple trailing dots in hostnames** (`edacfef`): Replaced single `strip_suffix('.')` with `trim_end_matches('.')` (and rejected empty roots) so URLs like `http://denied.example.com../` cannot evade `deny_hosts`.
- **Case-insensitive DNS cache keys & strict query parsing** (`edacfef`): Normalized configured hostname lookup keys to lowercase and added `#[serde(deny_unknown_fields)]` on `ProxyRequestQuery` so unencoded `&` parameters in `?req=...` fail with `400 Bad Request` instead of silently truncating the target URL.

## PR #3 — Wildcard Host Pattern Support During DNS Resolution

- **Wildcard `allow_hosts` / `deny_hosts` enforcement after DNS lookup** (`51d7d32`): Passed the target hostname into `check_is_allowed_ip_address_and_host` and evaluated all `deny_hosts` rules (both hostname patterns and resolved IPs/CIDRs) before permitting wildcard `allow_hosts` matches (`*.trusted.example.org`), fixing false `403` rejections on wildcard-allowed domains while documenting the wildcard IP verification trade-off.

## PR #4 — IP-Literal Host Policy Enforcement & Up-Front Host Resolution

- **Blocked IP-literal bypass of hostname-based `deny_hosts`** (`a6f760c`): Introduced `ResolvedHostPolicy` (`src/resolved_host_policy.rs`) to resolve configured hostnames once up front per request and added `check_is_allowed_url_ip_literal` on both the initial request URL and every redirect `Location`, closing the bypass where direct IP URLs (`http://10.0.0.5/`) skipped `reqwest`'s custom `Resolve` hook.
- **Eliminated CDN / round-robin DNS self-mismatch and TOCTOU** (`31607fd`, `6f2d158`): Reused pre-resolved IP sets from `ResolvedHostPolicy::resolved_ips_for_host` inside `PanierReqwestDnsResolver` instead of resolving configured target hostnames a second time, preventing false `403` mismatches on short-TTL round-robin/CDN records and deduplicating case-insensitive configured hostnames.

## PR #5 — URL Userinfo Authorization Filter Bypass Prevention

- **Stripped URL `userinfo` when `Authorization` forwarding is disallowed** (`c840cfd`, `db4b59e`): Added `filter_request_url` in `src/during_request_filter.rs` so `http://user:secret@host/` credentials cannot cause `reqwest` to synthesize an `Authorization: Basic ...` header when `Authorization` is blocked by `http_request_drop_headers` or omitted from `http_request_pass_headers`, and verified redirect `Location` userinfo never synthesizes upstream `Authorization` headers.

## PR #6 — Protocol Compliance, Decompression Safety, Timeouts, Error Sanitization, and Minimal Logging

- **Hop-by-hop header stripping** (`src/during_request_filter.rs`): Always strip RFC 9110 §7.6.1 / RFC 9113 §8.2.2 hop-by-hop headers (`connection`, `keep-alive`, `proxy-authenticate`, `proxy-authorization`, `proxy-connection`, `te`, `trailer`, `transfer-encoding`, `upgrade`) and any headers nominated by `Connection` on both requests and responses, preventing HTTP/2 upstream `h2` protocol errors (`502`) and `Proxy-Authorization` credential leaks.
- **Decompression bomb OOM protection & `2xx`-only validation** (`src/request_handler.rs`): Unified validated response buffering under `http_body_util::Limited` with a 10 MiB default cap (`DEFAULT_VALIDATE_CONTENT_MAX_SIZE_BYTES`) when `http_response_size_limit` is unset, added `205 Reset Content` to bodyless status handling, and restricted body content validation to `2xx` responses so upstream `4xx`/`5xx` error statuses pass through intact.
- **Upstream timeouts** (`src/request_handler.rs`): Configured connect (`10s`), read (`30s`), and total (`60s`) timeouts on `reqwest::ClientBuilder` so stalled upstreams fail with `504 Gateway Timeout` rather than hanging indefinitely.
- **Fixed-length `Content-Length` preservation** (`src/request_handler.rs`): Restored exact `Content-Length` from `body.size_hint().exact()` on non-empty fixed-length request bodies even when `http_request_pass_headers` omits `Content-Length`, preventing forced `Transfer-Encoding: chunked` conversion against upstreams that require `Content-Length` (`411 Length Required`).
- **Client error sanitization & minimal operational logging** (`src/inspection_http_errors.rs`, `src/main.rs`, `src/server.rs`, `src/request_handler.rs`):
  - Replaced internal IP addresses, private configured hostnames, and raw upstream socket errors in client-facing JSON responses with generic messages to prevent internal DNS/SSRF oracle leaks.
  - Applied `set_loglevel_by_config` after `--check-config` so configuration validation output is never suppressed by `log_level: warn`/`error`.
  - Added minimal server logs: startup listen address (`INFO`), shutdown signal (`INFO`), completed request summary with target `host` only (`INFO`, omitting URL paths, query tokens, and userinfo), and inspection/upstream failure details (`WARN`).
- **Graceful shutdown** (`src/server.rs`): Handled `SIGINT` (Ctrl+C) and `SIGTERM` via `axum::serve(...).with_graceful_shutdown(...)` so in-flight requests finish cleanly on container/process stop.
- **Deliberate simplification**: Rejected over-engineered additions (cross-request client pooling indirection, `NXDomain` special-casing, custom XML transcoding/DTD parsing, `num-bigint`, MIME header enforcement, raw `3xx` passthrough, and custom config deserializers) in favor of zero new runtime dependencies and minimal code surface, as documented in [design_tradeoffs.md](./design_tradeoffs.md).
