# syntax=docker/dockerfile:1.7
# Multi-stage build producing a minimal scratch image with the static musl
# HostLens v2 single binary (React UI embedded via rust-embed + bundled SQLite).

# -----------------------------------------------------------------------------
# Stage 1: Build embedded React 19 + TypeScript + Vite console
# -----------------------------------------------------------------------------
FROM node:22-alpine AS web-builder
WORKDIR /build/web

COPY web/package.json web/package-lock.json* ./
RUN npm ci --no-audit --no-fund

COPY web/ ./
RUN npm run build

# -----------------------------------------------------------------------------
# Stage 2: Build pure-static x86_64-unknown-linux-musl Rust single binary
# -----------------------------------------------------------------------------
FROM rust:1-alpine AS rust-builder
RUN apk add --no-cache musl-dev gcc ca-certificates

WORKDIR /build

# Copy workspace manifests and source crates
COPY Cargo.toml Cargo.lock* ./
COPY crates/ ./crates/
COPY rules/ ./rules/
COPY config.example.yaml ./config.example.yaml
COPY --from=web-builder /build/web/dist ./web/dist

RUN rustup target add x86_64-unknown-linux-musl && \
    cargo build --release --target x86_64-unknown-linux-musl --bin hostlens && \
    strip /build/target/x86_64-unknown-linux-musl/release/hostlens && \
    mkdir -p /rootfs/var/lib/hostlens /rootfs/etc/hostlens/rules && \
    cp /build/target/x86_64-unknown-linux-musl/release/hostlens /rootfs/hostlens && \
    cp /build/config.example.yaml /rootfs/etc/hostlens/config.yaml && \
    cp /build/rules/builtin_rules.yaml /rootfs/etc/hostlens/rules/builtin_rules.yaml

# -----------------------------------------------------------------------------
# Stage 3: Ultra-minimal scratch runtime (~10-12 MB total image size)
# -----------------------------------------------------------------------------
FROM scratch AS runtime

LABEL org.opencontainers.image.title="HostLens" \
      org.opencontainers.image.description="Zero-dependency single-binary Rust Linux server monitor and HIDS" \
      org.opencontainers.image.licenses="MIT"

# Root CA bundle for rustls HTTPS Webhook delivery (Feishu/DingTalk/WeCom/Discord/Telegram)
COPY --from=rust-builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=rust-builder /rootfs/hostlens /usr/local/bin/hostlens
COPY --from=rust-builder /rootfs/etc/hostlens /etc/hostlens
COPY --from=rust-builder /rootfs/var/lib/hostlens /var/lib/hostlens

WORKDIR /var/lib/hostlens
EXPOSE 28090

ENTRYPOINT ["/usr/local/bin/hostlens"]
CMD ["serve", "--config", "/etc/hostlens/config.yaml", "--bind", "0.0.0.0:28090"]
