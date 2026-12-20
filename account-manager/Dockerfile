# syntax=docker/dockerfile:1
#
# Headless MARS Workbench relay (`cam-relay`).
#
# The core crate belongs to the repository's Cargo workspace, so the workspace
# lockfile is the one used for `--locked`. Build from the REPOSITORY ROOT:
#
#   docker build -f account-manager/Dockerfile -t cam-relay .
#
# The image contains no credentials, tokens, `.env` files, route rules or user
# configuration. Supply those at run time (environment variables and a mounted,
# read-only configuration directory). The relay listens on loopback by default,
# which is unreachable from outside a container, so a published port needs
# `--bind 0.0.0.0 --allow-non-loopback` plus a non-empty
# CODING_AGENT_MANAGER_RELAY_AUTH_TOKEN, for example:
#
#   docker run --rm -p 127.0.0.1:8787:8787 \
#     -e CODING_AGENT_MANAGER_RELAY_AUTH_TOKEN \
#     -v "$PWD/relay-config:/config:ro" \
#     cam-relay --bind 0.0.0.0 --allow-non-loopback \
#       --route-rules /config/route-rules.json \
#       --relay-settings /config/relay-settings.json

FROM rust:1.94.1-slim-bookworm AS builder
WORKDIR /src

# Workspace manifests and the sources cargo needs to load the workspace. Only
# `account-manager/core` is compiled.
COPY Cargo.toml Cargo.lock build.rs ./
COPY src ./src
COPY benches ./benches
COPY account-manager/core ./account-manager/core

RUN cargo build --manifest-path account-manager/core/Cargo.toml --locked --release --bin cam-relay

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home --home-dir /home/relay --shell /usr/sbin/nologin relay

COPY --from=builder /src/target/release/cam-relay /usr/local/bin/cam-relay

USER relay
ENV HOME=/home/relay
WORKDIR /home/relay
EXPOSE 8787
ENTRYPOINT ["/usr/local/bin/cam-relay"]
