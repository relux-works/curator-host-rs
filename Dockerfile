# syntax=docker/dockerfile:1
FROM rust:1.88-bookworm AS builder

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN mkdir -p /out && \
    cargo build --locked --release --bin curator-host && \
    cp target/release/curator-host /out/curator-host

FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    git \
    ripgrep \
    tmux \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd -r curator && useradd -r -g curator -d /var/lib/curator-host -m -s /bin/sh curator && \
    mkdir -p /var/lib/curator-host/sessions /workspaces && \
    chown -R curator:curator /var/lib/curator-host /workspaces && \
    chmod 0700 /var/lib/curator-host

COPY --from=builder /out/curator-host /usr/local/bin/curator-host

USER curator
WORKDIR /workspaces

ENV CURATOR_HOST_HOME=/var/lib/curator-host
ENV CURATOR_HOST_UNSTUCK_CONFIG=/var/lib/curator-host/unstuck.toml

VOLUME ["/var/lib/curator-host", "/workspaces"]

# Default entrypoint runs the local supervisor daemon (`serve` without
# `--execution`). Bind-mounted `/var/lib/curator-host` MUST be owned by the
# container `curator` UID with mode `0700`. For a per-execution mutual-TLS
# listener, pass `--execution <id> --adapter json-fixture --access remote --listen 0.0.0.0:9443`
# with TLS keys in `/var/lib/curator-host`.
ENTRYPOINT ["curator-host", "serve"]
