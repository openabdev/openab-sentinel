# syntax=docker/dockerfile:1.7
#
# Production multi-stage Dockerfile for OpenAB Sentinel (`auth-proxy`).
#
# Build (from repository root):
#   docker build -t ghcr.io/openabdev/openab-sentinel:local .
#
# Run (mount your policy, secrets, tokens, and socket/state volumes as needed):
#   docker run --rm \
#     -v /path/to/policy.toml:/etc/sentinel/policy.toml:ro \
#     -v /path/to/secrets:/var/run/auth-proxy/secrets:ro \
#     -v /path/to/tokens:/run/auth-proxy-private/tokens \
#     -p 8443:8443 \
#     ghcr.io/openabdev/openab-sentinel:local \
#     --config /etc/sentinel/policy.toml

FROM docker.io/library/rust:1-bookworm AS builder

WORKDIR /src

# Build the release binary with default features only so test-only hooks
# (`matrix-upstream`, `stage1-probe`, `audit-failpoints`) stay disabled.
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

RUN cargo build --release --locked -p ap-proxy --bin auth-proxy \
    && strip /src/target/release/auth-proxy

# Minimal, hardened distroless runtime (Debian 12 / bookworm glibc, libgcc,
# and /etc/ssl/certs/ca-certificates.crt for HTTPS to APNs/FCM/GitHub/upstreams).
# Runs as nonroot (UID/GID 65532) with no shell or package manager.
FROM gcr.io/distroless/cc-debian12:nonroot

LABEL org.opencontainers.image.title="openab-sentinel" \
      org.opencontainers.image.description="OpenAB Sentinel (auth-proxy) standing checkpoint for agent egress" \
      org.opencontainers.image.source="https://github.com/openabdev/openab-sentinel" \
      org.opencontainers.image.licenses="MIT"

COPY --from=builder --chown=nonroot:nonroot /src/target/release/auth-proxy /usr/local/bin/auth-proxy

# Default loopback/passthrough listener port (configure via policy.toml).
EXPOSE 8443

USER nonroot:nonroot

ENTRYPOINT ["/usr/local/bin/auth-proxy"]
