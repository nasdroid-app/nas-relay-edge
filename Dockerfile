# Multi-stage static musl build for nas-relay-edge (~5 MB final image)
FROM rust:1-alpine AS builder
RUN apk add --no-cache musl-dev
WORKDIR /src

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

RUN cargo build --release --locked --bin nas-relay-edge

FROM scratch
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /src/target/release/nas-relay-edge /nas-relay-edge

ENV NAS_RELAY_STANDALONE=true \
    NAS_RELAY_LISTEN=0.0.0.0:7443 \
    NAS_RELAY_HTTP_LISTEN=0.0.0.0:7480 \
    NAS_RELAY_STUN_LISTEN=0.0.0.0:3478 \
    NAS_RELAY_PORTAL_URL=none

EXPOSE 7443/tcp 7480/tcp 3478/udp
USER 65532:65532
ENTRYPOINT ["/nas-relay-edge"]
