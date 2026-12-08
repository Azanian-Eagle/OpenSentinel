# System Architecture (1.2 Production Release)

OpenSentinel is engineered from first principles to deliver uncompromising performance, strong cryptographic guarantees, and strict digital sovereignty without subjecting visitors to visual puzzles. This document details the structural architecture of the backend engine, client sensor, machine-learning pipeline, and cloud-native deployment topology.

## 1. Backend Engine (Rust & Actix-Web)

The backend is modularised into five cohesive components under `server/src/`:

- **`main.rs` (HTTP API & Orchestration):** Serves rate-limited endpoints (`/challenge`, `/verify`, `/compat/siteverify`), key discovery (`/.well-known/jwks.json`, `/.well-known/private-token-issuer-directory`), zero-downtime model reload (`POST /api/admin/reload-model`), in-memory cached client assets (`/src/sensor.js` with `ETag` and `Cache-Control`), Prometheus metrics (`/metrics`), and health/readiness probes (`/healthz`, `/readyz`).
- **`security.rs` (Cryptography & Access Control):**
  - Constant-time byte equality (`constant_time_eq`) for `ADMIN_TOKEN`, `METRICS_TOKEN`, multi-tenant site secrets, and challenge MACs.
  - Domain-separated RFC 2104 HMAC-SHA256 for stateless challenge authentication, per-challenge AES-256-GCM session keys, and salted IP log hashing (preventing raw IP storage in logs).
  - CIDR-validated `TRUSTED_PROXIES` allowlist ensuring forwarded client IP headers (`CF-Connecting-IP`, `X-Forwarded-For`, `X-Real-IP`) are only accepted from authorised reverse proxies.
  - Outbound URL validation blocking loopback, private RFC 1918, CGNAT, and cloud metadata addresses on federation peers and alert webhooks.
  - Multi-tenant `SiteRegistry` (`SITE_KEYS_JSON`) binding `sitekey`/`secret` pairs to authorised hostnames and actions.
  - `KeyRing` managing active and grace-period Ed25519 keys with deterministic `kid` identifiers for zero-downtime key rotation.
  - RFC 3339 UTC timestamp formatting and RFC 9576/9578 Privacy Pass `WWW-Authenticate: PrivateToken` headers.
- **`store.rs` (Distributed State Store):** Async Redis/Valkey backend (`REDIS_URL`) over `tokio::net::TcpStream` with automatic failover to a capacity-bounded in-memory store. Synchronises rate-limiting windows, single-use `challenge_id` consumption, PoW nonce deduplication, one-time `siteverify` JWT `jti` redemption, and federated threat scores across all Kubernetes replicas.
- **`ml.rs` (Pooled ONNX Inference & Hybrid Risk Engine):**
  - Maintains a configurable pool of ONNX Runtime sessions (`OPEN_SENTINEL_ML_POOL_SIZE`) inside an `RwLock<ModelRegistry>` so concurrent requests execute in parallel via `web::block` and models hot-reload atomically with zero downtime.
  - Extracts calibrated class-1 human probabilities (`outputs[1]`) rather than binary class labels.
  - Supports parallel **shadow/canary model evaluation** (`OPEN_SENTINEL_SHADOW_MODEL_PATH`), logging agreement ratios to Prometheus without impacting live verdicts.
  - Combines calibrated ONNX inference with a modality-aware physiological scorer covering desktop mouse kinematics (curvature, speed, variance, acceleration), mobile touch and scroll dynamics, keystroke flight and dwell intervals, time-to-first-interaction, `Event.isTrusted` ratio, automation flags, and active federated threat penalties.
  - Classifies each request into four adaptive risk tiers: `allow`, `step_up_pow`, `challenge_fallback`, and `block`.
- **`dashboard.rs` (Sovereign Telemetry UI):** Self-contained admin dashboard secured with constant-time Bearer/Basic authentication and strict CSP headers, rendering inline visualisations with zero third-party CDN dependencies.

## 2. Client Sensor, Web Worker PoW & Drop-In Widget

- **Passive Multi-Modal Capture (`client/src/sensor.js`):** Observes cursor movement, touch gestures, scroll cadence, keystroke flight and dwell timings (categorising alphanumeric keys to avoid capturing typed content), `Event.isTrusted` ratios, and `navigator.webdriver` flags.
- **Off-Thread Web Worker Proof-of-Work:** Solves server-issued, challenge-bound SHA-256 PoW nonces inside a dedicated Web Worker (falling back cleanly to chunked async execution if CSP restricts Blob Workers) so the main browser thread never stalls.
- **Adaptive Step-Up & WCAG 2.1 AA Fallback (`renderWidget`):** Automatically injects hidden form response fields (`opensentinel-response` and optional `cf-turnstile-response`), retries stepped-up PoW transparently when requested, and presents a keyboard- and screen-reader-accessible confirmation button when behavioural signals are sparse (such as autofill or assistive browsing).

## 3. End-to-End Verification Flow

1. **Challenge Acquisition (`GET /challenge`):** Rate-limited endpoint validates `sitekey`, origin hostname, and `action`, computes adaptive PoW difficulty, and returns a stateless HMAC-signed `challenge_id` alongside its derived AES-256-GCM session key.
2. **Off-Thread PoW & Encryption:** The client solves the challenge-bound PoW inside a Web Worker and encrypts the telemetry payload with AES-256-GCM using the ephemeral session key.
3. **Verification (`POST /verify`):** The server enforces per-IP rate limits, verifies the challenge MAC and single-use consumption, decrypts with the derived session key, checks timestamp freshness and PoW validity, runs pooled ONNX + hybrid risk evaluation, checks federated threat penalties, and mints an Ed25519 JWT containing `kid`, `jti`, `hostname`, `action`, `score`, and `risk_tier`.
4. **Relying-Party Redemption (`POST /compat/siteverify` or Offline JWKS):** Backends verify the token either online via one-time `jti` redemption (enforcing `secret`, `expected_hostname`, and `expected_action`) or offline via cached `/.well-known/jwks.json` Ed25519 keys.

## 4. Cloud-Native High Availability

- **Non-Root Immutable Containers:** Built on `debian:bookworm-slim` executing as UID `10001` with `readOnlyRootFilesystem: true` and all Linux capabilities dropped.
- **Kubernetes Resilience:** Production Helm chart (`k8s/helm/opensentinel`) configures `RollingUpdate` (`maxUnavailable: 0`), `PodDisruptionBudget` (`minAvailable: 2`), `topologySpreadConstraints`, `startupProbe`/`livenessProbe`/`readinessProbe`, HPA autoscaling, ExternalSecrets, and Prometheus Operator alerts for readiness failures, p99 latency, and token replay surges.
