# panier

[![crates.io](https://img.shields.io/crates/v/panier.svg)](https://crates.io/crates/panier)
[![CI](https://github.com/zunda-inc/panier/actions/workflows/ci.yml/badge.svg)](https://github.com/zunda-inc/panier/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE.md)

panier is an outbound HTTP/HTTPS proxy server that filters and validates requests to external URLs.

Applications that fetch user-supplied URLs—such as webhook deliveries, link previews, or RSS and
JSON feeds—cannot trust where a URL points or what comes back. A URL can resolve or redirect to an
internal IP address (SSRF), or return an oversized or malformed payload that stalls a parser. Define
one or more named profiles in a YAML file, send those outbound requests through panier, and panier
checks the destination, resolved IP addresses, redirects, headers, body sizes, and response content
for each profile.

## Installation

Install panier from [crates.io](https://crates.io/crates/panier) with
[Cargo](https://www.rust-lang.org/tools/install) (Rust 1.91 or later):

```sh
cargo install --locked panier
```

To try panier without installing Rust, use a prebuilt binary or the Docker image:

- Prebuilt binaries for Linux (glibc), macOS, and Windows, on x86_64 and ARM64, are attached to the
  [latest release](https://github.com/zunda-inc/panier/releases/latest). They are plain
  executables, so run `chmod +x` on the downloaded file on Linux and macOS.
- A Docker image for `linux/amd64` and `linux/arm64` is published as `ghcr.io/zunda-inc/panier`.
  Mount the `panier.yml` described below, and pass `--listen 0.0.0.0:8080`: a `listen` address
  such as `127.0.0.1:8080` in the file is not reachable through the published port.

  ```sh
  docker run --rm -p 127.0.0.1:8080:8080 -v "$PWD/panier.yml:/panier.yml:ro" \
    ghcr.io/zunda-inc/panier --config /panier.yml --listen 0.0.0.0:8080
  ```

## Usage

Write your proxy profiles into `panier.yml`:

```yaml
listen: "127.0.0.1:8080"

proxies:
  # Outbound webhook delivery to external HTTPS endpoints, blocking private networks.
  webhook:
    allow_protocols: [https]
    allow_ports: [443]
    deny_hosts:
      - "0.0.0.0/8"
      - "10.0.0.0/8"
      - "100.64.0.0/10"
      - "127.0.0.0/8"
      - "169.254.0.0/16"
      - "172.16.0.0/12"
      - "192.168.0.0/16"
      - "::/128"
      - "::1/128"
      - "fc00::/7"
      - "fe80::/10"
    http_allow_methods: [post]
    http_max_redirects: 0
    http_request_size_limit: "1MB"
    http_request_pass_headers: ["Content-Type", "User-Agent"]
    http_response_size_limit: "64KB"

  # Read-only JSON API client restricted to specific hosts and validated as JSON.
  partner_api:
    allow_protocols: [https]
    allow_ports: [443]
    allow_hosts: ["api.example.com"]
    http_allow_methods: [get]
    http_response_allow_status_codes: [200]
    http_response_size_limit: "5MB"
    http_response_validate_content:
      content_type: json
      max_nest_depth: 32
```

Start panier in the same directory:

```console
$ panier
```

Then send requests to `/proxy/<profile>` with the target URL in the `req` query parameter:

```console
$ curl --get "http://127.0.0.1:8080/proxy/partner_api" \
    --data-urlencode "req=https://api.example.com/v1/items?limit=10&offset=0"
```

> [!IMPORTANT]
> Always URL-encode the `req` value (for example with `curl --data-urlencode`). Unencoded `&`
> characters in the target URL are parsed as extra query parameters on `/proxy/<profile>` and
> rejected with `400 Bad Request`.

The [`samples`](samples) directory has ready-to-run configurations for common use cases, such as
webhook delivery, link previews, and RSS feed readers. Each file starts with requests you can try.

```text
panier [OPTIONS]
```

- `-c`, `--config <CONFIG>`: the config file to read (env: `PANIER_CONFIG`, default: `panier.yml`)
- `-l`, `--listen <LISTEN>`: listening address as `IP:PORT` or `[IPv6]:PORT` (env: `PANIER_LISTEN`,
  default: `0.0.0.0:8080`)
- `--log-level <LOG_LEVEL>`: `off`, `error`, `warn`, `info` (default), `debug` or `trace` (env:
  `PANIER_LOG_LEVEL`)
- `-j`, `--json-log [<JSON_LOG>]`: writes logs as JSON. A bare `--json-log` means `true`; `true` or
  `false` can also be given (env: `PANIER_JSON_LOG`, default: `false`)
- `--check-config`: validates the config file and exits without starting the server

Command-line options take precedence over environment variables, which in turn override the
settings in `panier.yml`. Logs are written to stderr.

## Configuration

Unknown fields in `panier.yml` are rejected at startup. Run `panier --check-config` to validate a
file before deploying it.

### Proxy profiles

Each entry under `proxies` defines a profile exposed at `/proxy/<name>`. All fields are optional;
leaving an `allow_*` and `deny_*` pair unset permits all values for that rule. When both are set,
`deny_*` takes precedence over `allow_*` (and `*_drop_headers` takes precedence over
`*_pass_headers`).

| Field                              | Default | Description                                                                                                  |
|------------------------------------|---------|--------------------------------------------------------------------------------------------------------------|
| `allow_protocols`                  | Not set | Allowed URL schemes: `http`, `https`.                                                                        |
| `deny_protocols`                   | Not set | Denied URL schemes: `http`, `https`.                                                                         |
| `allow_ports`                      | Not set | Allowed destination ports, like `[443, 8443]`. URLs without a port use `80` (`http`) or `443` (`https`).     |
| `deny_ports`                       | Not set | Denied destination ports, like `[22, 80]`.                                                                   |
| `allow_hosts`                      | Not set | Allowed destination hosts, wildcard patterns, IPs, or CIDR ranges (see below).                               |
| `deny_hosts`                       | Not set | Denied destination hosts, wildcard patterns, IPs, or CIDR ranges (see below).                                |
| `http_allow_methods`               | Not set | Allowed HTTP methods in lowercase: `get`, `head`, `post`, `put`, `delete`, `options`, `trace`, `patch`.      |
| `http_deny_methods`                | Not set | Denied HTTP methods in lowercase.                                                                            |
| `http_request_size_limit`          | Not set | Maximum request body size, like `"2MB"` or `"512KiB"`.                                                       |
| `http_max_redirects`               | `10`    | Maximum number of `3xx` redirects to follow (`0` rejects all redirects).                                     |
| `http_request_pass_headers`        | Not set | Request headers forwarded to the upstream (case-insensitive).                                                |
| `http_request_drop_headers`        | Not set | Request headers stripped before forwarding (case-insensitive).                                               |
| `http_response_allow_status_codes` | Not set | Allowed upstream HTTP status codes, like `[200, 201]`.                                                       |
| `http_response_deny_status_codes`  | Not set | Denied upstream HTTP status codes, like `[500, 502]`.                                                        |
| `http_response_size_limit`         | Not set | Maximum upstream response body size, like `"10MB"`.                                                          |
| `http_response_validate_content`   | Not set | Validates `2xx` response bodies as `json` or `xml` (see below).                                              |
| `http_response_pass_headers`       | Not set | Upstream response headers returned to the client (case-insensitive).                                         |
| `http_response_drop_headers`       | Not set | Upstream response headers stripped before returning to the client (case-insensitive).                        |

### Host and IP rules

Entries in `allow_hosts` and `deny_hosts` can be written in four forms:

- An IPv4 or IPv6 address, such as `127.0.0.1` or `::1`
- A CIDR range, such as `10.0.0.0/8` or `fc00::/7` (IPv4 rules also match IPv4-mapped IPv6
  addresses such as `::ffff:127.0.0.1`)
- An exact hostname, such as `api.example.com`
- A wildcard hostname pattern using `*` and `?`, such as `*.example.com` (compared ignoring case)

panier checks both the URL host before connecting and the IP addresses returned by DNS resolution:

- Exact hostnames in `allow_hosts` and `deny_hosts` are resolved at the start of each request so
  their IP addresses can be enforced consistently against IP-literal URLs, DNS answers, and
  redirect targets. If any configured hostname fails DNS lookup, panier fails closed with
  `502 Bad Gateway`.
- Wildcard patterns cannot be pre-resolved to a finite set of IP addresses, so they match the
  hostname string only. A hostname that matches an `allow_hosts` wildcard skips allow-list IP
  verification after DNS resolution (while `deny_hosts` IP and CIDR rules still apply), and a
  `deny_hosts` wildcard does not block a different hostname that resolves to the same IP.

> [!IMPORTANT]
> No hosts or IP ranges are blocked unless you set `allow_hosts` or `deny_hosts`. Whenever
> `allow_hosts` is omitted or uses a wildcard pattern such as `*.example.com`, add loopback,
> private, and link-local CIDRs to `deny_hosts` so a domain cannot resolve to an internal address.

### Redirects and headers

- panier follows `3xx` redirects on the proxy side up to `http_max_redirects` and never returns raw
  `Location` headers to the caller. Every redirect hop is re-checked against protocol, port, host,
  IP, and HTTP method rules, including method changes across redirects (`POST` to `GET` on
  `301`/`302`, and non-`HEAD` to `GET` on `303`). A redirect that panier cannot follow is rejected
  with `502 Bad Gateway`. This includes any `307`/`308` response to a request that carries a body,
  because request bodies are streamed and cannot be replayed.
- The incoming `Host` header, `panier-error`, and RFC 9110 hop-by-hop headers (`Connection`,
  `Keep-Alive`, `Proxy-Authenticate`, `Proxy-Authorization`, `Proxy-Connection`, `TE`, `Trailer`,
  `Transfer-Encoding`, `Upgrade`, and any header named in `Connection`) are always stripped on both
  requests and responses.
- When `Authorization` is blocked (listed in `http_request_drop_headers` or omitted from
  `http_request_pass_headers`), `user:password@` credentials in the target URL are stripped as well
  so they are not turned into an `Authorization: Basic` header.

### Response content validation

`http_response_validate_content` parses the payload of `2xx` responses that carry a body (`HEAD`,
`204`, `205`, `304`, and `4xx`/`5xx` responses pass through without body parsing). Validation
inspects the body bytes regardless of the upstream `Content-Type` header.

```yaml
proxies:
  json_api:
    http_response_size_limit: "5MB"
    http_response_validate_content:
      content_type: json
      max_nest_depth: 32

  rss_feed:
    http_response_size_limit: "2MB"
    http_response_validate_content:
      content_type: xml
      max_nodes: 5000
```

- `json` checks that the body is valid JSON with no number beyond the `f64` range (about
  `1.8e308`) and nesting no deeper than `max_nest_depth` (default: `200`).
- `xml` checks that the body is valid UTF-8 XML without a `<!DOCTYPE ...>` declaration (preventing
  XXE and entity-expansion attacks) and with no more than `max_nodes` nodes (counting the document
  root as one node).
- When validation is enabled, panier decompresses `gzip`, `br`, `zstd`, and `deflate` responses
  before parsing and caps the decompressed buffer at `http_response_size_limit` (or `10 MiB` when
  `http_response_size_limit` is not set).

### Server settings

| Field             | Default        | Values                                                                     |
|-------------------|----------------|----------------------------------------------------------------------------|
| `listen`          | `0.0.0.0:8080` | IPv4 `IP:PORT` (like `127.0.0.1:8080`) or IPv6 `[IP]:PORT` (`[::1]:8080`)  |
| `log_level`       | `info`         | `off`, `error`, `warn`, `info`, `debug`, `trace`                           |
| `json_log`        | `false`        | `true`, `false`                                                            |
| `trusted_proxies` | `[]`           | IP addresses or CIDR ranges, like `["10.0.0.0/8", "::1"]`                  |

Binding `[::]:8080` follows the OS dual-stack setting (`IPV6_V6ONLY`), which accepts both IPv6 and
IPv4 connections by default on Linux and macOS.

Request logs carry the caller's address as `client_ip`: the address that connected to panier, or,
when that address is in `trusted_proxies`, the last address in `X-Forwarded-For` (or `Forwarded`)
that is not in `trusted_proxies`.

## Endpoints and status codes

| Endpoint              | Description                                                                                 |
|-----------------------|---------------------------------------------------------------------------------------------|
| `/proxy/{proxy_name}` | Forwards the request method, allowed headers, and body to the URL in `?req=<url>`.          |
| `/health`             | `GET` health check that returns `200 OK` with `{"ok":true}`.                                |

When panier rejects a request or an upstream response, it returns a JSON body such as
`{"error":true,"message":"...","validation_errors":null}` with one of these status codes:

| Status                  | Cause                                                                                                          |
|-------------------------|----------------------------------------------------------------------------------------------------------------|
| `400 Bad Request`       | Missing or invalid `req` query parameter, unsupported URL scheme, missing URL host, or unsupported HTTP method |
| `403 Forbidden`         | Target protocol, port, host, resolved IP address, or HTTP method is blocked by the profile                     |
| `404 Not Found`         | Unknown proxy profile name or unknown route                                                                    |
| `413 Payload Too Large` | Request body exceeds `http_request_size_limit`                                                                 |
| `502 Bad Gateway`       | Upstream error, failed policy DNS lookup, too many redirects, or rejected upstream status, size, or content    |
| `504 Gateway Timeout`   | Upstream timed out (`10s` connect, `30s` read, `60s` total)                                                    |

These errors also carry a `panier-error: true` header, which distinguishes them from upstream
responses with the same status code. panier always strips the header from upstream responses.

> [!NOTE]
> When `http_response_validate_content` is not enabled, response bodies are streamed. A response
> whose `Content-Length` exceeds `http_response_size_limit` is rejected upfront with
> `502 Bad Gateway`, whereas a chunked stream that exceeds the limit after headers have been sent
> aborts the stream.

## Performance

With panier pinned to 4 CPU cores, a local HTTPS upstream, and
[`samples/oauth_client_id_metadata_document.yml`](samples/oauth_client_id_metadata_document.yml):

|                                   | Release build         | Debug build         |
|-----------------------------------|-----------------------|---------------------|
| Proxied requests (`200`)          | 2,400–2,700 req/s     | 370–395 req/s       |
| Rejected requests (`403`)         | 280,000–340,000 req/s | 32,000–36,000 req/s |
| RSS when idle after startup       | 9 MiB                 | 19 MiB              |
| RSS per proxied request in flight | about 170 KiB         | about 165 KiB       |

Memory grows with the number of requests in flight and stays at its peak after a burst. See
[docs/performance.md](docs/performance.md) for the setup, charts, and more results.

## Development

The Rust toolchain is pinned in [`rust-toolchain.toml`](rust-toolchain.toml), and
`rustup toolchain install` installs it. Run these checks before submitting a pull request (see
[CONTRIBUTING.md](CONTRIBUTING.md)):

```sh
cargo nextest run
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

`cargo test` works as well if you do not have [cargo-nextest](https://nexte.st/).

Before opening an issue or a pull request, read
[docs/design_tradeoffs.md](docs/design_tradeoffs.md). It lists the behaviors that are intentional
design decisions rather than bugs.

## Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability in panier.

## License

panier is released under the [MIT License](LICENSE.md).

Copyright (c) 2026 ZUNDA Inc.
