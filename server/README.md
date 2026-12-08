# OpenSentinel Server (`opensentinel-server`)

[![Crates.io](https://img.shields.io/crates/v/opensentinel-server.svg)](https://crates.io/crates/opensentinel-server)

High-performance Rust backend server and pooled local ONNX machine-learning inference engine for **OpenSentinel**, engineered in South Africa by **[Azanian Eagle](https://azanianeagle.co.za)** (`https://opensentinel.azanianeagle.co.za/`).

## Key Capabilities

- **Actix-Web Concurrency & Pooled ONNX Inference:** Executes calibrated Random Forest probability inference across a concurrent session pool (`OPEN_SENTINEL_ML_POOL_SIZE`) offloaded from async workers, with zero-downtime hot-reloading (`POST /api/admin/reload-model`) and parallel shadow/canary model evaluation.
- **Distributed High Availability:** Stateless HMAC-signed challenges paired with a Redis/Valkey shared state store (`REDIS_URL`) ensure consistent rate limits, challenge redemption, and one-time JWT replay protection across all Kubernetes replicas.
- **Multi-Tenant & Drop-In Compatible:** Enforces `sitekey`/`secret`, hostname, and action binding (`SITE_KEYS_JSON`), strict single-use token redemption, and RFC 3339 `challenge_ts` on `POST /compat/siteverify`.
- **Zero-Downtime Ed25519 Key Rotation & Privacy Pass:** Publishes active and rotated Ed25519 keys at `/.well-known/jwks.json` and RFC 9578 issuer metadata at `/.well-known/private-token-issuer-directory`.
- **Hardened Observability:** Self-contained dashboard (`/api/dashboard`), authenticated Prometheus metrics (`/metrics`) with p50/p95/p99 latency histograms, structured JSON logging with salted IP hashes, and automated bot-surge webhook alerts.

## Building & Running

```bash
git clone https://github.com/Azanian-Eagle/OpenSentinel.git
cd OpenSentinel
cargo build --release --manifest-path server/Cargo.toml

export PAYLOAD_SECRET_KEY="$(openssl rand -hex 32)"
export ADMIN_TOKEN="$(openssl rand -hex 24)"
export REDIS_URL="redis://127.0.0.1:6379"
./target/release/opensentinel-server
```

## API Endpoints

- `GET /challenge` — Issues rate-limited, HMAC-signed ephemeral challenge + derived session key + adaptive PoW difficulty.
- `POST /verify` — Decrypts AES-256-GCM telemetry, verifies challenge-bound PoW, runs pooled ONNX + hybrid behavioural risk scoring, and returns `{ score, passed, risk_tier, recommended_difficulty, token }`.
- `POST /compat/siteverify` — Drop-in Turnstile/reCAPTCHA/hCaptcha verification with secret, hostname, action, and one-time `jti` redemption enforcement.
- `GET /.well-known/jwks.json` — Multi-key Ed25519 JWKS (`Cache-Control: public, max-age=300`).
- `GET /.well-known/private-token-issuer-directory` — RFC 9578 Privacy Pass issuer directory.
- `POST /api/admin/reload-model` — Authenticated zero-downtime ONNX model hot-reload.
- `GET /api/dashboard` — Authenticated sovereign telemetry dashboard (zero external CDN dependencies).
- `GET /metrics` — Prometheus counters and verification/inference latency histograms.
- `GET /healthz` & `GET /readyz` — Kubernetes liveness, startup, and readiness probes.
- `POST /api/federation/intel` — Ed25519-signed peer-to-peer threat intelligence ingestion with hop-limit and live risk integration.

## Licence

MIT — Engineered in South Africa by [Azanian Eagle](https://azanianeagle.co.za).
