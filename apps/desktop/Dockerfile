# syntax=docker/dockerfile:1
#
# Headless MARS Desktop relay (`cam-relay`).
#
# The core crate belongs to the repository's Cargo workspace, so the workspace
# lockfile is the one used for `--locked`. Build from the REPOSITORY ROOT:
#
#   docker build -f apps/desktop/Dockerfile -t cam-relay .
#
# The image contains no credentials, tokens, `.env` files, route rules or user
# configuration. Supply those at run time (environment variables and a mounted,
# read-only staging directory containing only the non-secret route-rules.json
# and relay-settings.json). Desktop-saved files use mode 0600, whereas this
# image runs as UID 10001 (`relay`), so ensure UID 10001 has search (`x`)
# permission on the staging directory and read permission on both files (e.g.
# `chmod 0755` on the directory and `chmod 0644` on the staged copies,
# `chown -R 10001` on the staging directory, or pass `--user "$(id -u):$(id -g)"`)
# and never bind-mount the desktop data directory itself. The relay serves plain
# HTTP on loopback by default, which is unreachable from outside a container, so
# a published port needs `--bind 0.0.0.0 --allow-non-loopback`, a non-empty RFC
# 6750 bearer token in CODING_AGENT_MANAGER_RELAY_AUTH_TOKEN, and one
# CODING_AGENT_MANAGER_RELAY_TARGET_* group per provider referenced by
# route-rules.json. Publish only to host loopback (`-p 127.0.0.1:8787:8787`,
# requiring Docker Engine >= 28.0.0 to rely on loopback isolation from adjacent
# hosts) or a trusted private network behind TLS termination (RFC 6750 §5.2);
# containers on the same Docker bridge can still reach the plain-HTTP listener
# directly, so attach only trusted peers to that bridge, for example:
#
#   docker run --rm -p 127.0.0.1:8787:8787 \
#     -e CODING_AGENT_MANAGER_RELAY_AUTH_TOKEN \
#     -e CODING_AGENT_MANAGER_RELAY_TARGET_CODEX_CLI_URL \
#     -e CODING_AGENT_MANAGER_RELAY_TARGET_CODEX_CLI_DIALECT \
#     -e CODING_AGENT_MANAGER_RELAY_TARGET_CODEX_CLI_ACCOUNT_ID \
#     -e CODING_AGENT_MANAGER_RELAY_TARGET_CODEX_CLI_AUTH_TOKEN \
#     -v "$PWD/relay-config:/config:ro" \
#     cam-relay --bind 0.0.0.0 --allow-non-loopback \
#       --route-rules /config/route-rules.json \
#       --relay-settings /config/relay-settings.json

FROM rust:1.94.1-slim-bookworm AS builder
WORKDIR /src

# Linux native build prerequisites required by libdbus-sys and aws-lc-rs.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential \
        cmake \
        libdbus-1-dev \
        pkg-config \
    && rm -rf /var/lib/apt/lists/*

# Exact workspace manifests and build inputs needed to compile `cam-relay`.
COPY Cargo.toml Cargo.lock ./
COPY crates/mars/Cargo.toml crates/mars/build.rs ./crates/mars/
COPY crates/mars/src/lib.rs crates/mars/src/main.rs ./crates/mars/src/
COPY crates/mars/src/bin/mars.rs ./crates/mars/src/bin/
COPY crates/mars/benches/coordination.rs ./crates/mars/benches/
COPY crates/account-manager/Cargo.toml crates/account-manager/LICENSE ./crates/account-manager/
COPY crates/account-manager/src ./crates/account-manager/src

RUN cargo build --manifest-path crates/account-manager/Cargo.toml --locked --release --bin cam-relay

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        libdbus-1-3 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home --home-dir /home/relay --shell /usr/sbin/nologin relay

COPY --from=builder /src/target/release/cam-relay /usr/local/bin/cam-relay

USER relay
ENV HOME=/home/relay
WORKDIR /home/relay
EXPOSE 8787
ENTRYPOINT ["/usr/local/bin/cam-relay"]
