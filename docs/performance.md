# Performance

This document records the memory use and throughput of panier 0.2.0, measured on 2026-12-19 with [`samples/oauth_client_id_metadata_document.yml`](../samples/oauth_client_id_metadata_document.yml). Neither the code nor the configuration was changed for the measurement.

## Summary

|                                          | Release build         | Debug build         |
|------------------------------------------|-----------------------|---------------------|
| Proxied requests (`200`) on 4 CPU cores  | 2,400–2,700 req/s     | 370–395 req/s       |
| CPU time per proxied request             | about 1.5 ms          | about 10 ms         |
| Rejected requests (`403`) on 4 CPU cores | 280,000–340,000 req/s | 32,000–36,000 req/s |
| RSS when idle after startup              | 9.0 MiB               | 18.9 MiB            |
| RSS per proxied request in flight        | about 170 KiB         | about 165 KiB       |

The request rates are for 8 or more concurrent requests, where the CPU is busy all the time.

- Memory follows the number of requests in flight, whether they wait for the CPU or for the upstream. It stayed flat during 5 minutes of constant load.
- RSS stays at its peak after a burst, because glibc `malloc` keeps the freed memory for reuse. It is not a leak.
- Throughput grows almost linearly with CPU cores, at 590–710 proxied requests per second per core.
- About 58% of the CPU time of a proxied request goes to loading the system CA certificates, which happens on every request.

## Setup

- **Machine**: AMD Ryzen AI Max+ 395 (16 cores, 32 threads), 53 GiB of RAM, Ubuntu 26.10, Linux 7.3, glibc 2.44. It was a desktop with other applications running.
- **Builds**: `target/release/panier` and `target/debug/panier` from `cargo build --release` and `cargo build` at commit `1c008d6`, with Rust 1.100.1 from `rust-toolchain.toml` and the default profiles. Each ran from `samples/` with the arguments of `cargo run -- --config oauth_client_id_metadata_document.yml --listen "[::]:8080"`, but without `cargo run`, so that Cargo's own memory was not counted.
- **CPUs**: `taskset` pinned panier to CPUs 0–3, four physical cores whose SMT siblings were left idle, so Tokio ran 4 worker threads. The upstream and the load generator had 4 other cores each.
- **Upstream**: a small local HTTPS server (hyper and rustls) with TLS 1.3, HTTP/2, and an ECDSA P-256 certificate chain (root, intermediate, and leaf). It returned a 645-byte client metadata document with `Content-Type: application/json` and `Cache-Control`. Every proxied request opened a new TLS connection to it, because panier builds a `reqwest::Client` for each request ([design_tradeoffs.md](design_tradeoffs.md) §1).
- **Isolation**: everything ran in a user, network, and mount namespace (`unshare -rnm`), so no traffic left the machine and the host was not changed. Inside it, the upstream listened on `100.128.0.10` and `2400:cafe::10` on the loopback interface, which are outside the profile's `deny_hosts`, and `/etc/hosts` mapped `cimd.bench.test` to both. panier has no setting for extra certificate authorities ([design_tradeoffs.md](design_tradeoffs.md) §15), so the test root was appended to a copy of the system CA bundle, which was bind-mounted over `/etc/ssl/certs/ca-certificates.crt`. The rest of the system store was unchanged, so loading it cost the same as on the host.
- **Load**: [oha](https://github.com/hatoo/oha) 1.17.0 with N keep-alive connections, each sending its next request as soon as the previous one finished. N doubled from 1 to 1,024, for 10 seconds each. Each of the 3 runs started a new panier process, and the figures are the medians of the 3 runs.
- **Requests**: proxied requests asked for `https://cimd.bench.test/client-metadata.json` and got `200`. Rejected requests asked for `https://127.0.0.1/client-metadata.json`, which `deny_hosts` rejects with `403` before any upstream connection.
- **Logs**: the default `info` level writes two lines per request to stderr. They were read through a pipe and discarded, as a container runtime would.
- **Memory**: `VmRSS` and `RssAnon` from `/proc/<pid>/status` every 100 ms. The RSS of a step is its highest value during the step.
- **Checks**: all 111.9 million responses had the expected status, and no request failed. In proxied runs, the upstream's request count, the number of `200` responses, and the number of `Request completed` log lines matched.

## Throughput

![Proxied requests per second by concurrency](images/performance-throughput.svg)

A proxied request takes about 1.5 ms of CPU time in the release build, so one connection gets 663 req/s and 4 cores are busy from 8 concurrent requests on. Past that point, requests wait for the CPU: throughput stays at 2,400–2,700 req/s and latency grows with the concurrency.

| Concurrency | Release req/s | Release p50 / p99 | Debug req/s | Debug p50 / p99  |
|-------------|---------------|-------------------|-------------|------------------|
| 1           | 663           | 1.5 / 2.2 ms      | 102         | 9.6 / 12 ms      |
| 8           | 2,708         | 2.9 / 4.4 ms      | 390         | 20 / 31 ms       |
| 64          | 2,552         | 25 / 40 ms        | 393         | 161 / 260 ms     |
| 256         | 2,509         | 100 / 184 ms      | 387         | 648 / 1,223 ms   |
| 1,024       | 2,404         | 414 / 647 ms      | 369         | 2,755 / 5,191 ms |

Rejected requests make no upstream connection and take 11–12 µs of CPU time in the release build and 110–135 µs in the debug build:

| Concurrency | Release req/s | Debug req/s |
|-------------|---------------|-------------|
| 1           | 48,806        | 7,328       |
| 8           | 278,100       | 32,213      |
| 64          | 322,117       | 35,740      |
| 1,024       | 336,116       | 34,957      |

Writing the logs to `/dev/null` instead of a pipe kept these rates within about 10%.

### With a slower upstream

A real upstream is across a network, so a request also waits without using the CPU. To see the effect, the upstream delayed every response by 200 ms (15-second steps):

| Concurrency | Release req/s | Release RSS | Debug req/s | Debug RSS |
|-------------|---------------|-------------|-------------|-----------|
| 16          | 78            | 17.6 MiB    | 73          | 29.4 MiB  |
| 64          | 309           | 27.5 MiB    | 251         | 39.5 MiB  |
| 256         | 1,213         | 64.1 MiB    | 376         | 81.2 MiB  |
| 1,024       | 1,957         | 205.2 MiB   | 380         | 202.7 MiB |

Throughput is the concurrency divided by the response time until the CPU runs out, and the RSS is about the same as with the fast upstream at the same concurrency.

## CPU scaling

![Proxied requests per second by CPU count](images/performance-cpu-scaling.svg)

The release build at 64 concurrent proxied requests, pinned to 1, 2, 4, or 8 physical cores, or to 8 cores and their SMT siblings:

| CPUs                  | req/s | req/s per CPU | Threads | RSS      |
|-----------------------|-------|---------------|---------|----------|
| 1                     | 706   | 706           | 3       | 23.7 MiB |
| 2                     | 1,405 | 702           | 4       | 25.7 MiB |
| 4                     | 2,578 | 644           | 6       | 26.3 MiB |
| 8                     | 4,708 | 589           | 10      | 28.0 MiB |
| 16 (8 cores with SMT) | 5,920 | 370           | 18      | 32.8 MiB |

Tokio starts one worker thread for each CPU that panier may use, and RSS grows a little with the number of threads.

## Memory

![Memory (RSS) by concurrency](images/performance-memory.svg)

| Proxied requests in flight | Release RSS | Release heap | Debug RSS | Debug heap |
|----------------------------|-------------|--------------|-----------|------------|
| Idle after startup         | 9.0 MiB     | 1.0 MiB      | 18.9 MiB  | 1.7 MiB    |
| 1                          | 15.0 MiB    | 3.7 MiB      | 26.3 MiB  | 5.2 MiB    |
| 64                         | 26.1 MiB    | 14.8 MiB     | 37.5 MiB  | 16.2 MiB   |
| 256                        | 63.6 MiB    | 52.3 MiB     | 74.5 MiB  | 53.4 MiB   |
| 1,024                      | 188.0 MiB   | 176.8 MiB    | 193.5 MiB | 172.2 MiB  |
| Idle 15 s after 1,024      | 184.9 MiB   | 173.7 MiB    | 191.9 MiB | 170.8 MiB  |

"Heap" is `RssAnon`. The rest of the RSS is mostly the executable mapped into memory, 8.0 MiB for release and 17.2 MiB for debug, whose unoptimized code is larger. That is why the debug build starts 10 MiB larger.

- Each proxied request in flight adds about 170 KiB, from a linear fit between 64 and 1,024 concurrent requests. The results with the slower upstream show the same, so a rough estimate for the release build is `RSS ≈ 19 MiB + 0.17 MiB × requests in flight`, where the requests in flight are about the request rate times the upstream response time.
- Rejected requests hold much less: 1,024 concurrent connections took 33.4 MiB in the release build.
- RSS does not go down after a burst. In a separate run, RSS was still 184 MiB 30 seconds after a burst at 1,024 concurrent requests. Calling `malloc_trim(0)` in the process from `gdb` brought it down to 29 MiB, and a second identical burst brought it back to 188 MiB. The memory is free memory that glibc `malloc` keeps for reuse, so a memory limit has to allow for the highest concurrency that panier sees.

### Over time

![Memory (RSS) during 5 minutes of load](images/performance-memory-over-time.svg)

At 64 concurrent proxied requests for 300 seconds, the release build served 786,331 requests (2,621 req/s) and stayed between 25.6 and 26.6 MiB after the first 30 seconds. The debug build served 117,528 requests (392 req/s) and stayed between 36.7 and 38.0 MiB.

## Where the CPU time goes

![Where the CPU time of proxied requests goes](images/performance-cpu-profile.svg)

`perf record` sampled the release build at 299 Hz for 8 seconds under 64 concurrent proxied requests. User-space call stacks did not unwind, so the chart groups the samples by function name and splits kernel time by the system call it ran under.

About 58% of the time goes to loading the system CA store: 37.6% to parsing PEM and base64, and 20.6% to the system calls that read the files. `strace` counted 115 `openat`, 233 `statx`, and 248 `read` calls per proxied request. Each new `reqwest::Client` creates a `rustls-platform-verifier` verifier, which reads the store through `rustls_native_certs::load_native_certs()`: `/etc/ssl/certs/ca-certificates.crt` and every file in `/etc/ssl/certs`. Since panier builds a client for every request ([design_tradeoffs.md](design_tradeoffs.md) §1), it reads the store for every request. TLS cryptography in aws-lc takes 14.4%.

The debug build spends at least 49% of its samples on the same PEM and base64 parsing, which is slow without optimization.

## Limitations

- The upstream was on the same machine, so there was no network round trip. A remote upstream lowers the throughput at a given concurrency and raises the memory at a given request rate (see [With a slower upstream](#with-a-slower-upstream)).
- Only one profile and one 645-byte response were measured. Larger responses, redirects, and other profiles were not.
- Inside the namespace, `net.ipv4.tcp_tw_reuse` was `1` and `net.ipv4.ip_local_port_range` was `1024 65535`, because every proxied request opens a new connection to the same upstream address. A 45-second run at 64 concurrent requests with the kernel defaults had no errors and about 5% lower throughput.
- CPU boost was on and other applications were running. The fastest and slowest of the 3 runs of a step usually differed by 3% in throughput and 1% in RSS, and at most by 10% and 4%.

## Reproducing

The measurement scripts are not part of this repository. The main steps were:

```sh
# An isolated user, network, and mount namespace; no root needed.
unshare -rnm bash
ip link set lo up
ip addr add 100.128.0.10/32 dev lo
ip addr add 2400:cafe::10/128 dev lo
sysctl -w net.ipv4.tcp_tw_reuse=1 net.ipv4.ip_local_port_range="1024 65535"

# Give the upstream name both A and AAAA records: hickory also asks for AAAA,
# and the host's DNS server cannot be reached from the namespace.
cp /etc/hosts /tmp/hosts
printf '100.128.0.10 cimd.bench.test\n2400:cafe::10 cimd.bench.test\n' >> /tmp/hosts
mount --bind /tmp/hosts /etc/hosts

# Append the test root to the system bundle that panier reads.
cat /etc/ssl/certs/ca-certificates.crt root.crt > /tmp/ca-certificates.crt
mount --bind /tmp/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt

# Start an HTTPS server on port 443 that serves /client-metadata.json with a
# certificate for cimd.bench.test signed by root.crt, then:
cd samples
taskset -c 0-3 ../target/release/panier --config oauth_client_id_metadata_document.yml \
  --listen "[::]:8080" 2>/dev/null &
oha -z 10s -c 64 -H "Accept: application/json" \
  "http://127.0.0.1:8080/proxy/cimd?req=https%3A%2F%2Fcimd.bench.test%2Fclient-metadata.json"
grep VmRSS /proc/$!/status
```

Setting `SSL_CERT_FILE` instead of the bind mount would make panier read only that file and skip `/etc/ssl/certs`, which would make each request cheaper than in production.
