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

## 2. Fail-Closed DNS Resolution for Configured Policy Hostnames

- **Location**: `src/resolved_host_policy.rs` (`ResolvedHostPolicy::from_config_hosts`)
- **Decision**: Resolve exact hostnames configured in `allow_hosts` and `deny_hosts` sequentially and fail closed (`502 Bad Gateway`) if any configured hostname fails DNS lookup (including `NXDomain`).
- **Rationale**:
  - Hostnames in `allow_hosts` and `deny_hosts` are authored by the administrator. Silently ignoring `NXDomain` as an empty IP set could allow a transient or spoofed negative DNS answer to disable a `deny_hosts` rule.
  - Sequential lookup avoids adding concurrency dependencies (such as `futures-util`), while `hickory_resolver`'s built-in in-memory DNS cache keeps steady-state resolution fast.

## 3. Wildcard Hostname Patterns and Single-Family CIDRs in Host Policies

- **Location**: `src/before_request_inspection.rs`, `src/during_request_inspection.rs`, `src/reqwest_dns_resolver.rs`
- **Decisions**:
  1. **Wildcard `deny_hosts` patterns (`*.evil.example`)**: Because wildcards cannot be pre-resolved to a finite IP set, wildcard entries in `deny_hosts` match against the target hostname string (`HostnameNotAllowed`), while IP-level checks still apply to all CIDR/IP and exact-hostname `deny_hosts` rules.
  2. **Single-family CIDRs (e.g., IPv4-only CIDR in `allow_hosts`) vs. dual-stack domains**: If `allow_hosts` contains only IP/CIDR entries, `before_request_inspection::check_is_allowed_host_pattern` already rejects domain-name URLs (`403 HostNotAllowed`) before DNS resolution runs. Filtering dual-stack `A`/`AAAA` records against single-family CIDRs during DNS resolution is therefore unreachable in normal domain traffic and intentionally omitted.

## 4. Response Content Validation Scope (`http_response_validate_content`)

- **Location**: `src/after_request_inspection.rs`, `src/json_depth_visitor.rs`, `src/request_handler.rs`
- **Decisions**:
  1. **Body-only validation (no `Content-Type` header enforcement)**: `http_response_validate_content` exists to protect downstream parsers from malformed payloads, deep JSON nesting (`max_nest_depth`), and oversized XML trees (`max_nodes`). It intentionally does not inspect the upstream `Content-Type` header so legitimate JSON/XML/RSS endpoints served as `text/plain` or custom media types continue to work without an extra MIME-parsing dependency. Header restrictions remain orthogonal via `http_response_pass_headers` / `http_response_drop_headers`.
  2. **`2xx`-only validation**: Only `2xx` responses carrying a payload body are parsed as JSON/XML; bodyless responses (`HEAD`, `1xx`, `204`, `205`, `304`) and upstream `4xx`/`5xx` error responses pass through with their upstream status codes preserved. Their bodies are still decompressed and capped at `http_response_size_limit` (default `10 MiB`).
  3. **JSON number size**: Integers beyond `i64` are accepted, but a number beyond the `f64` range (about `1.8e308`) is rejected as invalid. `jiter`'s `num-bigint` feature, which this needs, makes `Cargo.lock` list the `pyo3` crates of `jiter`'s optional Python support, but they are not built.
  4. **XML UTF-8-only, no DTD (`<!DOCTYPE ...>`), and `max_nodes` root counting**: XML validation delegates directly to `roxmltree::ParsingOptions::default()`. Rejecting `<!DOCTYPE ...>` (`allow_dtd: false`) prevents XXE and Billion Laughs entity-expansion attacks; requiring UTF-8 avoids custom XML declaration/BOM transcoding; and `max_nodes` counts `roxmltree`'s implicit `Document` root node as 1 node by specification (so a single-element `<a/>` document uses 2 nodes).
  5. **No default `max_nodes`**: An unset `max_nodes` keeps `roxmltree`'s default (`u32::MAX`). A limit that is not configured is not applied.
  6. **JSON details left to `jiter`**: Duplicate keys are accepted; a byte order mark, an empty body, and multiple documents (such as NDJSON) are rejected. This is kept as is for simplicity.

## 5. Proxy-Side Redirect Handling (No Raw `3xx` Passthrough Mode)

- **Location**: `src/reqwest_redirect_policy.rs`, `src/after_request_inspection.rs` (`check_is_not_unfollowed_redirect`), `src/config_file.rs` (`http_max_redirects`)
- **Decision**: `panier` always handles redirects on the proxy side up to `http_max_redirects` (default `10`; `0` rejects any `3xx` redirect with `502 Bad Gateway`), inspecting every hop against protocol, port, method, host, and IP policies. There is no option to return raw `3xx` `Location` headers to the caller: a `3xx` response that `reqwest` returns unfollowed while it still carries `Location` (a `307`/`308` whose streamed request body cannot be replayed, or a `Location` that cannot be resolved) is rejected with `502 Bad Gateway`.
- **Rationale**: Clients call `panier` via `/proxy/{proxy_name}?req=<target_url>`. Returning a raw upstream `Location` header has no practical utility: relative `Location` paths would resolve against `panier` itself (resulting in `404`), and absolute `Location` URLs would cause clients to follow the redirect directly outside `panier`, bypassing egress inspection. Request bodies are streamed rather than buffered, so replaying them across `307`/`308` is intentionally omitted. The check covers every `3xx` that carries `Location` rather than a fixed list of redirect status codes: RFC 9110 §15.4 lets a user agent redirect automatically to `Location` even when it does not understand the specific status code, and some HTTP clients do exactly that (Guzzle, for example, follows any `3xx` with `Location`).

## 6. Static Configuration Validation Boundaries

- **Location**: `src/config_file.rs`, `src/config_host.rs`
- **Decisions**:
  1. **RFC 1123 hostname syntax**: `ConfigHostName` and `ConfigHostNamePattern` enforce standard RFC 1123 hostname labels (alphanumeric start/end, interior hyphens; leading underscores such as DNS `_srv` records are outside scope). Total DNS wire-length validation is handled downstream by `hickory_resolver`.
  2. **Standard `serde` deserialization for admin-authored YAML**: `PanierConfig` and `Proxy` rely on `#[serde(deny_unknown_fields)]` and typed fields (`ListenAddress`, `ConfigHost`, `ByteSize`, `Protocol`, `HttpMethods`) rather than custom deserializers checking for non-matching status codes (e.g., `999`), non-matching header strings, or `/` in proxy profile names. Because `panier.yml` is trusted static configuration written by an administrator, unreachable entries cause no runtime security or stability harm.

## 7. `reqwest`-Generated `Referer` on Redirect Hops (Not Subject to Request Header Rules)

- **Location**: `src/request_handler.rs` (`reqwest::Client::builder()`, which leaves `referer` at its default)
- **Decision**: `panier` keeps `reqwest`'s default `Referer` handling. On every followed redirect hop, `reqwest` sets `Referer` to the URL of the previous hop, without its fragment and userinfo, and omits it when an `https` hop redirects to `http`. The header is generated by the HTTP client for that hop, so it is sent regardless of `http_request_pass_headers` and `http_request_drop_headers`, which only govern the headers forwarded from the caller.
- **Rationale**: RFC 9110 §10.1.3 lets a user agent send `Referer` to name the resource from which the target URI was obtained, which for a redirect is the previous hop, and §15.4 has a user agent that follows a redirect replace automatically generated header fields such as `Referer` with values appropriate to the new request. `reqwest` honors both `MUST NOT` rules of §10.1.3 (no fragment or userinfo, and nothing on a secure-to-unsecured downgrade). That section's `SHOULD NOT` for a securely fetched resource that points to another origin is a recommendation, not a requirement; `reqwest` does not special-case it, and `panier` does not override the library with `.referer(false)` or custom origin trimming.

## 8. Plain HTTP Listener (No Built-In TLS or Caller Authentication)

- **Location**: `src/server.rs`
- **Decision**: The listener is plain HTTP and has no caller authentication: any client that can reach it can use every profile.
- **Rationale**: `panier` assumes Kubernetes or a comparable platform, where network rules such as `NetworkPolicy` limit who can reach it. Encryption and caller control are the platform's job, for example through a service mesh such as Istio.

## 9. `/proxy/{proxy_name}?req=<url>` Instead of the Forward-Proxy Protocol

- **Location**: `src/server.rs`, `src/request_handler.rs`
- **Decision**: The target URL is passed in `req`, and `panier` makes the upstream request itself. It is not a forward proxy: it cannot be set as `HTTP_PROXY`, its own errors look like upstream errors with the same status code, and the final URL after redirects is not reported.
- **Rationale**: A forward proxy only tunnels `https`, so inspecting it would need a root certificate on every client, and it has no place for a profile name. Callers must rewrite their URLs instead, which is accepted.

## 10. No Built-In Deny List

- **Location**: `src/config_file.rs` (`Proxy::default`)
- **Decision**: An unset rule permits everything, and there is no built-in list of loopback, private, or link-local ranges. List them in `deny_hosts` as the [`samples`](../samples) do, including platform-internal ranges such as Kubernetes Pod and Service ranges.
- **Rationale**: `panier` applies only the restrictions that the operator configures.

## 11. Full Target URL in Request Logs

- **Location**: `src/request_handler.rs` (`on_proxy_request`)
- **Decision**: Every log line of a request carries the full target URL, including the query string and userinfo, so secrets placed in a URL appear in the logs. This replaces the host-only summary under PR #6 in [resolution_history.md](./resolution_history.md).
- **Rationale**: The URL identifies the request when it is rejected or fails.

## 12. `http_response_size_limit` Counts Compressed Bytes Without Content Validation

- **Location**: `src/request_handler.rs`
- **Decision**: Without `http_response_validate_content`, the body is not decompressed: the limit applies to the bytes as received, and `Content-Encoding` passes through. A caller that decompresses the body can get more data than the limit.
- **Rationale**: `panier` does not decode a body that it is not asked to validate.

## 13. No `Via` Header, and `reqwest`-Generated `Accept` Headers

- **Location**: `src/during_request_filter.rs`, `src/request_handler.rs`
- **Decisions**:
  1. **No `Via`**: `panier` adds no `Via`, `Forwarded`, or `X-Forwarded-For`, although RFC 9110 §7.6.3 requires `Via` from proxies and gateways.
  2. **Generated `Accept` headers**: `reqwest` adds `Accept: */*`, and `Accept-Encoding` under content validation, when the request has none. Like `Referer` (section 7), they are not subject to the request header rules.
- **Rationale**: Upstreams should not learn about `panier`, which is also why the incoming `Host` is removed.

## 14. Host Matching and Name Resolution Kept Simple

- **Location**: `src/config_host.rs`, `src/during_request_inspection.rs`, `src/dns.rs`
- **Decisions**:
  1. **Plain globs**: `*` also matches dots (`*example.com` matches `evilexample.com`), and there is no public-suffix check.
  2. **Punycode**: Internationalized hostnames must be written as `xn--...`.
  3. **Exact `deny_hosts` names are enforced by address**: Other hostnames on the same address are denied too.
  4. **One denied address rejects the target**: This holds even if its other addresses are allowed.
  5. **Resolver options**: `options` in `resolv.conf`, such as `ndots`, are not applied; `hickory_resolver`'s defaults are used.
- **Rationale**: These are kept simple; the maintainers have no need for more at present.

## 15. Operational Features Left Out

- **Location**: `src/main.rs`, `src/server.rs`
- **Decision**: There is no rate limiting, metrics endpoint, configuration reload, upstream TLS setting (client certificates, extra certificate authorities), or protocol upgrade such as WebSocket.
- **Rationale**: These are left out for simplicity; the maintainers have no need for them at present.
