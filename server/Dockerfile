# Build from project root: docker build -f server/Dockerfile .
FROM rust:1-bookworm AS builder
WORKDIR /usr/src/opensentinel-server
COPY server/ .
RUN cargo build --release

FROM debian:bookworm-slim
LABEL org.opencontainers.image.title="OpenSentinel Server" \
      org.opencontainers.image.description="OpenSentinel high-performance backend server and ONNX machine learning engine for non-invasive CAPTCHA-free bot detection" \
      org.opencontainers.image.url="https://opensentinel.azanianeagle.co.za/" \
      org.opencontainers.image.source="https://github.com/Azanian-Eagle/OpenSentinel" \
      org.opencontainers.image.vendor="Azanian Eagle" \
      org.opencontainers.image.licenses="MIT"

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 opensentinel \
    && useradd --uid 10001 --gid 10001 --shell /usr/sbin/nologin --create-home opensentinel

WORKDIR /app/server
COPY --from=builder /usr/src/opensentinel-server/target/release/opensentinel-server /usr/local/bin/opensentinel-server
COPY server/model.onnx /app/server/model.onnx
COPY client /app/client

RUN mkdir -p /app/server/data \
    && chown -R opensentinel:opensentinel /app

USER 10001:10001
ENV RUST_LOG=info
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8080/healthz || exit 1

CMD ["opensentinel-server"]
