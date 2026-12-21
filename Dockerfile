# syntax=docker/dockerfile:1
FROM rust:1.86-bookworm AS builder

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --locked --release --bin curator-host && \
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
EXPOSE 9443

ENTRYPOINT ["curator-host", "serve"]
