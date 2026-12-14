# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.2.0] - 2026-12-14

### Added
- **Multi-Tenant Sitekeys & Token Binding**: Added `SITE_KEYS_JSON` multi-tenant configuration with per-tenant secrets, allowed hostnames, PoW difficulties, and score thresholds. Tokens now embed `action`, `hostname`, `sitekey`, and unique `jti` claims, enforced on `POST /compat/siteverify` with one-time redemption.
- **Zero-Downtime Ed25519 Key Rotation & Privacy Pass Directory**: Added `KeyRing` multi-key support (`NODE_PREVIOUS_KEYS`), deterministic `kid` JWT headers, multi-key `GET /.well-known/jwks.json`, and RFC 9576/9578 `GET /.well-known/private-token-issuer-directory`.
- **Redis / Valkey Distributed State Store**: Added `REDIS_URL` support via a zero-dependency async RESP2 client for cluster-wide rate limits, one-time challenge/token redemption, and threat-cluster penalties, with bounded in-memory failover.
- **Adaptive Risk Tiers & Accessible Fallback**: Introduced four-tier risk verdicts (`allow`, `step_up_pow`, `challenge_fallback`, `block`) and a WCAG 2.1 AA drop-in form widget (`OpenSentinel.renderWidget()` and React `<OpenSentinelWidget />`).
- **Off-Thread Web Worker Proof-of-Work & Multi-Modal Sensor**: Added Blob Web Worker SHA-256 PoW bound to `challenge_id`, plus mobile touch, scroll, keystroke dwell time, and `isTrusted` capture in `client/src/sensor.js`.
- **Zero-Downtime ONNX Model Hot-Reloading & Shadow Mode**: Added pooled concurrent ONNX sessions (`OPEN_SENTINEL_ML_POOL_SIZE`), authenticated `POST /api/admin/reload-model`, and parallel shadow/canary model evaluation (`OPEN_SENTINEL_SHADOW_MODEL_PATH`).
- **Node.js / Edge SDK & Edge Proxy Templates**: Added zero-dependency `@azanian-eagle/opensentinel-node` (offline Ed25519 JWKS verification, Express middleware, Web Fetch helper) and edge templates for NGINX `auth_request`, Traefik `ForwardAuth`, and Cloudflare Workers.
- **Prometheus Latency Histograms, Structured JSON Logs & Bot-Surge Webhooks**: Added `opensentinel_verify_duration_seconds` histograms, p50/p95/p99 dashboard cards, PII-free hashed IP JSON logs, and `ALERT_WEBHOOK_URL` bot-surge alerts.

### Security & Reliability Fixes
- Enforced single-use signed challenges on `/verify`, strict trusted-proxy CIDR IP extraction (`TRUSTED_PROXIES`), constant-time Bearer/Basic admin authentication, outbound peer destination validation for federation, hop limits (`max 3`), and authenticated `/metrics` and federation read endpoints.
- Eliminated external CDN scripts from `/api/dashboard` with a self-contained inline chart and strict CSP headers, fixed millisecond timestamp rendering, and fixed chunked base64 encoding for large encrypted payloads in `sensor.js`.
- Hardened Docker Compose, Dockerfile, Kubernetes, and Helm manifests with non-root UID `10001`, read-only root filesystems, dropped Linux capabilities, `startupProbe`, `PodDisruptionBudget`, Valkey sidecar, and fixed `PrometheusRule` alerts (`opensentinel_readiness_failed_total`).
- Calibrated `scripts/train_model.py` to match runtime `px/ms` kinematics with probability calibration (`CalibratedClassifierCV`) and multi-cohort human/bot distributions.
- **Rust Build & Test Compilation**: Annotated `heuristic` as `f64` in `server/src/ml.rs` (`evaluate_behaviour`) to resolve ambiguous float method errors (`E0689`), and aliased `actix_web::test` as `actix_test` in `server/src/main.rs` so `#[test]` resolves cleanly to Rust's synchronous test attribute.
- **Cargo Security Audit**: Pinned patched minimum versions for `actix-http` (`3.21.3`), `serde_json` (`1.0.157`), and `url` (`2.5.9`), disabled the unused `cookies` and `ws` default features on `actix-web` (removing `cookie` `0.16.2` / `RUSTSEC-2026-0594`), and ignored `RUSTSEC-2026-0620` (unused AVX-512 SIMD backend in `curve25519-dalek` `4.1.x`).

### Documentation
- Standardised all repository documentation, SDK guides, and website pages on South African English and updated service URLs to `https://opensentinel.azanianeagle.co.za/` and `hello@azanianeagle.co.za`.

## [1.1.2] - 2026-11-10

### Changed
- **Synchronised Multi-Registry Ecosystem Release**: Bumped workspace and package manifests across `@azanian-eagle/opensentinel-client`, `@azanian-eagle/opensentinel-react`, `azanian-eagle-opensentinel`, `opensentinel-server`, and Helm chart `k8s/helm/opensentinel` to version `1.1.2`.
- **PyPI Metadata & Trove Classifiers**: Added `Framework :: Django` classifier alongside `FastAPI` and `Flask`.
- **Artifact Hub Repository Metadata**: Added `artifacthub-repo.yml` repository configuration for automated indexing and official Kubernetes Helm chart verification.

## [1.1.1] - 2026-10-21

### Fixed
- **Python SDK Middleware `siteverify` positional parameters**: Updated `OpenSentinelMiddleware` to accept `secret: str = ""` upon initialisation and forward `secret` and client IP address (`remoteip`) to `client.siteverify()`.
- **Python SDK Endpoint URL Normalisation**: Resolved 404 errors by stripping trailing `/verify` path segments from `endpoint` during `OpenSentinelClient.__init__`.
- **JS Client Sensor Singular `endpoint` Support**: Fixed `sensor.js` `OpenSentinel.init()` to support `config.endpoint` as a singular string alongside `config.endpoints` array.
- **Node.js / SSR Safety**: Guarded `window.addEventListener` and `window.innerWidth` in `sensor.js` with `typeof window !== 'undefined'` checks to prevent `ReferenceError: window is not defined` in Next.js / Remix / SSR environments.
- **React SDK `scriptUrl` Auto-Derivation**: Fixed `useOpenSentinel` to strip trailing `/verify` path segments from base URLs before auto-deriving `scriptUrl`.
- **Proof-of-Work Iteration Cap & Configuration**: Raised the client Proof-of-Work iteration cap from 50,000 to 500,000 in `sensor.js` and updated `.env.example` to document `OPEN_SENTINEL_DATA_DIR` and `FEDERATION_DISCOVERY_URL`.
- **Cargo Security Audit**: Resolved security advisories RUSTSEC-2026-0382 and RUSTSEC-2026-0383 in `Cargo.lock` by updating `rustls-webpki` to `0.103.16` and `webpki-root-certs` to `1.0.10`.

## [1.1.0] - 2026-01-23

### Added
- **Cryptographic HPKE Challenge Mechanism**: Added `GET /challenge` endpoint providing short-lived ephemeral keypairs and challenge nonces for encrypted client telemetry.
- **Ed25519 Signed Verification Tokens & JWKS**: Every successful verification yields an Ed25519-signed JWT token. Introduced `GET /.well-known/jwks.json` to allow offline verification by relying parties.
- **IETF Privacy Pass Protocol Integration**: Evaluated requests include standard `WWW-Authenticate: PrivateToken` and `Private-Token` headers for Privacy Pass redemption.
- **Drop-in Siteverify Compatibility Endpoint**: Added `POST /compat/siteverify` supporting URL-encoded, JSON, and query parameter inputs for 1:1 replacement of Cloudflare Turnstile, reCAPTCHA, and hCaptcha backend validation calls.
- **Provenance & Supply Chain Attestations**: Integrated keyless Cosign container image signing on GHCR, Sigstore package provenance, and SLSA attestations across release pipelines.

### Changed
- Updated all SDKs (`@azanian-eagle/opensentinel-client`, `@azanian-eagle/opensentinel-react`, `azanian-eagle-opensentinel`), server binary, Helm charts, and documentation site to SemVer 1.1.0.

## [1.0.4279] - 2026-01-23

### Changed
- Updated release tags, app versions, package manifests, and documentation references to version 1.0.4279.

## [1.0.4] - 2026-01-23

### Changed
- Updated release tags, app versions, package manifests, and documentation references to version 1.0.4.

## [1.0.1] - 2026-01-23

### Changed
- Updated release tags and package versions to 1.0.1 with app version 1.0.

## [1.0.0] - 2026-01-23

### Added
- **Production Release**: Officially transitioning from Beta to 1.0 Stable. Added Kubernetes manifests, load testing, and offline queue capabilities for unreliable internet connections.

## [0.1.0] - 2026-01-23

### Added
- **Core Logic:** Implemented behavioral analysis engine in Rust backend.
    - Mouse movement linearity detection (to flag bot-like straight lines).
    - Mouse speed variance analysis (to flag constant speed).
    - Keystroke dynamics analysis (inter-key timing and variance).
- **Testing:** Added integration test suite (`tests/integration_tests.py`) using Playwright.
    - Simulates bot behavior (linear movement, instant typing).
    - Simulates human behavior (curved movement, variable typing).
- **Documentation:** Added Quickstart guide to README.

### Changed
- Updated server to use enhanced scoring algorithm instead of placeholder heuristics.
