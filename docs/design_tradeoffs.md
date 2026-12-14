# Design Trade-offs, Specifications, and Non-Issues

`panier` intentionally favors minimal code, direct control flow, and delegation to vetted libraries over defensive boilerplate or complex indirection.

The behaviors listed below are **intentional design decisions, specification boundaries, or non-issues**. They should **not** be reported as bugs or "fixed" with additional abstraction layers unless operational requirements fundamentally change.

---

## 1. Per-Request `reqwest::Client` Construction (No Cross-Request Connection Pooling)

- **Location**: `src/request_handler.rs` (`on_proxy_request`)
- **Decision**: Build a fresh `reqwest::Client` per incoming request (with explicit connect, read, and total timeouts) rather than sharing pooled `reqwest::Client` instances across requests.
- **Rationale**:
  - `reqwest::ClientBuilder` binds both `dns_resolver` (`PanierReqwestDnsResolver`) and `redirect` (`reqwest::redirect::Policy`) at client construction time, and both depend on the per-request `ResolvedHostPolicy` and HTTP method.
  - Sharing a `reqwest::Client` across requests requires `tokio::task_local!` plumbing and custom wrapper types, while introducing a subtle security hazard: idle pooled HTTP/1.1 or HTTP/2 connections bypass `Resolve::resolve` on subsequent requests, skipping fresh DNS/IP re-verification during the pool idle window.
  - Sacrificing upstream Keep-Alive reuse across separate proxy requests keeps `src/server.rs` trivial and guarantees fresh DNS/IP policy enforcement on every connection.

## 2. Immediate Termination on Process Signals (No Graceful Shutdown Drain)

- **Location**: `src/server.rs` (`start_server`)
- **Decision**: Run `axum::serve(listener, app).await` directly without custom `SIGINT`/`SIGTERM` signal handlers or connection draining.
- **Rationale**:
  - `panier` is a stateless outbound proxy; callers can retry aborted requests during rolling restarts.
  - Avoiding `with_graceful_shutdown` eliminates platform-specific signal code (`#[cfg(unix)]` / `#[cfg(not(unix))]`) and prevents long-lived streaming responses from stalling process termination.

## 3. Fail-Closed DNS Resolution for Configured Policy Hostnames

- **Location**: `src/resolved_host_policy.rs` (`ResolvedHostPolicy::from_config_hosts`)
- **Decision**: Resolve exact hostnames configured in `allow_hosts` and `deny_hosts` sequentially and fail closed (`502 Bad Gateway`) if any configured hostname fails DNS lookup (including `NXDomain`).
- **Rationale**:
  - Hostnames in `allow_hosts` and `deny_hosts` are authored by the administrator. Silently ignoring `NXDomain` as an empty IP set could allow a transient or spoofed negative DNS answer to disable a `deny_hosts` rule.
  - Sequential lookup avoids adding concurrency dependencies (such as `futures-util`), while `hickory_resolver`'s built-in in-memory DNS cache keeps steady-state resolution fast.

## 4. Wildcard Hostname Patterns and Single-Family CIDRs in Host Policies

- **Location**: `src/before_request_inspection.rs`, `src/during_request_inspection.rs`, `src/reqwest_dns_resolver.rs`
- **Decisions**:
  1. **Wildcard `deny_hosts` patterns (`*.evil.example`)**: Because wildcards cannot be pre-resolved to a finite IP set, wildcard entries in `deny_hosts` match against the target hostname string (`HostnameNotAllowed`), while IP-level checks still apply to all CIDR/IP and exact-hostname `deny_hosts` rules.
  2. **Single-family CIDRs (e.g., IPv4-only CIDR in `allow_hosts`) vs. dual-stack domains**: If `allow_hosts` contains only IP/CIDR entries, `before_request_inspection::check_is_allowed_host_pattern` already rejects domain-name URLs (`403 HostNotAllowed`) before DNS resolution runs. Filtering dual-stack `A`/`AAAA` records against single-family CIDRs during DNS resolution is therefore unreachable in normal domain traffic and intentionally omitted.

## 5. Response Content Validation Scope (`http_response_validate_content`)

- **Location**: `src/after_request_inspection.rs`, `src/json_depth_visitor.rs`, `src/request_handler.rs`
- **Decisions**:
  1. **Body-only validation (no `Content-Type` header enforcement)**: `http_response_validate_content` exists to protect downstream parsers from malformed payloads, deep JSON nesting (`max_nest_depth`), and oversized XML trees (`max_nodes`). It intentionally does not inspect the upstream `Content-Type` header so legitimate JSON/XML/RSS endpoints served as `text/plain` or custom media types continue to work without an extra MIME-parsing dependency. Header restrictions remain orthogonal via `http_response_pass_headers` / `http_response_drop_headers`.
  2. **`2xx`-only validation**: Only `2xx` responses carrying a payload body are parsed as JSON/XML; bodyless responses (`HEAD`, `1xx`, `204`, `205`, `304`) and upstream `4xx`/`5xx` error responses pass through with their upstream status codes preserved.
  3. **JSON 128-bit integer bound**: JSON validation uses `jiter` without `num-bigint`. Unquoted integers exceeding `i128`/`u128` (>39 decimal digits) are rejected as invalid rather than pulling `BigInt` dependencies into the build and enlarging algorithmic allocation surface.
  4. **XML UTF-8-only, no DTD (`<!DOCTYPE ...>`), and `max_nodes` root counting**: XML validation delegates directly to `roxmltree::ParsingOptions::default()`. Rejecting `<!DOCTYPE ...>` (`allow_dtd: false`) prevents XXE and Billion Laughs entity-expansion attacks; requiring UTF-8 avoids custom XML declaration/BOM transcoding; and `max_nodes` counts `roxmltree`'s implicit `Document` root node as 1 node by specification (so a single-element `<a/>` document uses 2 nodes).

## 6. Proxy-Side Redirect Handling (No Raw `3xx` Passthrough Mode)

- **Location**: `src/reqwest_redirect_policy.rs`, `src/config_file.rs` (`http_max_redirects`)
- **Decision**: `panier` always handles redirects on the proxy side up to `http_max_redirects` (default `10`; `0` rejects any `3xx` redirect with `502 Bad Gateway`), inspecting every hop against protocol, port, method, host, and IP policies. There is no option to return raw `3xx` `Location` headers to the caller.
- **Rationale**: Clients call `panier` via `/proxy/{proxy_name}?req=<target_url>`. Returning a raw upstream `Location` header has no practical utility: relative `Location` paths would resolve against `panier` itself (resulting in `404`), and absolute `Location` URLs would cause clients to follow the redirect directly outside `panier`, bypassing egress inspection.

## 7. Static Configuration Validation Boundaries

- **Location**: `src/config_file.rs`, `src/config_host.rs`
- **Decisions**:
  1. **RFC 1123 hostname syntax**: `ConfigHostName` and `ConfigHostNamePattern` enforce standard RFC 1123 hostname labels (alphanumeric start/end, interior hyphens; leading underscores such as DNS `_srv` records are outside scope). Total DNS wire-length validation is handled downstream by `hickory_resolver`.
  2. **Standard `serde` deserialization for admin-authored YAML**: `PanierConfig` and `Proxy` rely on `#[serde(deny_unknown_fields)]` and typed fields (`ListenAddress`, `ConfigHost`, `ByteSize`, `Protocol`, `HttpMethods`) rather than custom deserializers checking for non-matching status codes (e.g., `999`), non-matching header strings, or `/` in proxy profile names. Because `panier.yml` is trusted static configuration written by an administrator, unreachable entries cause no runtime security or stability harm.
