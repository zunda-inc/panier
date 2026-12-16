# Omit the Rust version from the image tag; rustup installs the version pinned in rust-toolchain.toml.
FROM rust:trixie@sha256:df62ac7989cb1de3fe91497ed50fdb5148534baafcb75bdabef0a5f7b965f7a2 AS builder
WORKDIR /app
COPY rust-toolchain.toml .
RUN rustup toolchain install
COPY . .
RUN cargo build --release --locked

# Match the builder stage's Debian 13 (trixie) release for glibc compatibility.
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd
COPY --from=builder /app/target/release/panier /usr/local/bin/panier
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/panier"]
