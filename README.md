# OpenSentinel (1.2.0 Production Release)

![Security & CI Audit](https://github.com/Azanian-Eagle/OpenSentinel/actions/workflows/ci-audit.yml/badge.svg)
[![Crates.io](https://img.shields.io/crates/v/opensentinel-server.svg)](https://crates.io/crates/opensentinel-server)
[![npm react](https://img.shields.io/npm/v/@azanian-eagle/opensentinel-react.svg?label=npm%20react)](https://www.npmjs.com/package/@azanian-eagle/opensentinel-react)
[![npm client](https://img.shields.io/npm/v/@azanian-eagle/opensentinel-client.svg?label=npm%20client)](https://www.npmjs.com/package/@azanian-eagle/opensentinel-client)
[![PyPI SDK](https://img.shields.io/pypi/v/azanian-eagle-opensentinel.svg?label=PyPI%20SDK)](https://pypi.org/project/azanian-eagle-opensentinel/)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg?style=flat-square)](http://makeapullrequest.com)
[![Licence: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

**An [Azanian Eagle](https://azanianeagle.co.za) Project** · **Live Service & Docs:** [opensentinel.azanianeagle.co.za](https://opensentinel.azanianeagle.co.za/)

OpenSentinel is a free, radically open-source, and non-invasive CAPTCHA replacement engineered in South Africa to protect the open web. Built with an unwavering commitment to digital sovereignty, it prioritises user privacy, universal accessibility, and uncompromising security without forcing visitors to solve visual puzzles or surrendering personally identifiable information (PII).

## Quickstart

Launch the hardened backend service together with a Valkey shared state store in seconds:

```bash
git clone https://github.com/Azanian-Eagle/OpenSentinel.git
cd OpenSentinel

cp .env.example .env
# Populate PAYLOAD_SECRET_KEY (64-character hex string) and ADMIN_TOKEN in .env
docker compose up --build
```

The server binds to `http://localhost:8080`. Visit `https://opensentinel.azanianeagle.co.za/` for full guides and the interactive demonstration.

## Philosophy & Digital Sovereignty

Traditional CAPTCHA systems compel visitors to solve visual puzzles—effectively extracting unpaid labour to train third-party commercial AI models—while deploying invasive cookies and cross-site browser fingerprinting.

OpenSentinel turns this model on its head: **we never train external AI models, log raw IP addresses, or profile individuals across sites.** By analysing the natural mathematical variance of human interaction across desktop, mobile touch, and assistive keyboard modalities locally on your own infrastructure, OpenSentinel safeguards web services whilst guaranteeing strict compliance with **POPIA**, **GDPR**, and **CCPA**.

## Core Capabilities & Technical Architecture

- **Multi-Modal Behavioural Telemetry:** Captures cursor curvature, velocity and acceleration variance, touch and scroll dynamics, keystroke flight and dwell timings, time-to-first-interaction, and privacy-preserving automation cues (`Event.isTrusted`, `navigator.webdriver`) without storing typed text or device fingerprints.
- **Pooled Local ONNX Inference with Calibrated Probabilities:** Runs a concurrent pool of local ONNX Runtime sessions (`ort`) outputting calibrated human probabilities (`0.0` to `1.0`), supporting **zero-downtime model hot-reloading** (`POST /api/admin/reload-model`) and **shadow/canary model evaluation** (`OPEN_SENTINEL_SHADOW_MODEL_PATH`).
- **Adaptive Risk-Based Step-Up & Accessible Fallback:** Evaluates traffic into four risk tiers (`allow`, `step_up_pow`, `challenge_fallback`, `block`). Mobile, autofill, and screen-reader users receive a WCAG 2.1 AA keyboard-accessible confirmation path instead of visual puzzles.
- **Off-Thread Web Worker Proof-of-Work (PoW):** Solves server-bound SHA-256 PoW challenges inside a Web Worker (with automatic main-thread fallback under strict CSP) using adaptive difficulty that scales automatically during bot surges.
- **Multi-Tenant Site Keys, Action Binding & One-Time Token Redemption:** Configure per-site `sitekey`/`secret` pairs (`SITE_KEYS_JSON`), enforce hostname and action binding (`login`, `checkout`, `signup`), and guarantee strict single-use token verification (`timeout-or-duplicate`) on `POST /compat/siteverify` with RFC 3339 `challenge_ts`.
- **Zero-Downtime Ed25519 Key Rotation & JWKS:** Exposes active and grace-period Ed25519 signing keys with deterministic `kid`s at `/.well-known/jwks.json` (`Cache-Control: public, max-age=300`) alongside an RFC 9578 Privacy Pass issuer directory at `/.well-known/private-token-issuer-directory`.
- **Multi-Replica High Availability (Redis / Valkey):** Stateless HMAC-signed challenges paired with a Redis/Valkey shared state store (`REDIS_URL`) eliminate multi-pod split-brain across Kubernetes replicas, with automatic bounded in-memory failover.
- **Hardened P2P Federated Threat Intelligence:** Exchanges Ed25519-signed behavioural cluster hashes with trusted peers (protected by SSRF URL validation and hop-count TTL limits) and directly applies federated threat penalties during live risk scoring.
- **Enterprise Observability & Alerting:** Self-contained sovereign dashboard at `/api/dashboard` (zero external CDN scripts, constant-time auth), authenticated Prometheus exporter at `/metrics` with p50/p95/p99 latency histograms, structured JSON logging with salted IP hashes, and automated bot-surge webhook alerts (`ALERT_WEBHOOK_URL`).

## First-Party SDKs & Edge Integrations

### React SDK (`@azanian-eagle/opensentinel-react`)

```bash
npm install @azanian-eagle/opensentinel-react
```

```tsx
import React from 'react';
import { useOpenSentinel, OpenSentinelWidget } from '@azanian-eagle/opensentinel-react';

export const LoginProtection = () => {
  const { isVerified, isEvaluating, score, riskTier, token, verify } = useOpenSentinel({
    endpoints: ['https://api.yourdomain.co.za/verify'],
    sitekey: 'pk_live_example',
    action: 'login',
    enablePoW: true,
  });

  return (
    <form>
      <OpenSentinelWidget
        endpoint="https://api.yourdomain.co.za/verify"
        sitekey="pk_live_example"
        action="login"
        compatTurnstileField
      />
      <button type="button" onClick={() => verify()} disabled={isEvaluating}>
        {isEvaluating ? 'Analysing...' : 'Verify Humanity'}
      </button>
      {isVerified && <p>Verified (Score: {score?.toFixed(2)}, Tier: {riskTier})</p>}
    </form>
  );
};
```

### Node.js / Express / Edge SDK (`@azanian-eagle/opensentinel-node`)

```js
const { OpenSentinelNodeClient } = require('@azanian-eagle/opensentinel-node');

const sentinel = new OpenSentinelNodeClient({
  endpoints: ['https://api.yourdomain.co.za'],
  secret: process.env.OPENSENTINEL_SITE_SECRET,
  timeoutMs: 4000,
});

// Express middleware (supports live `/compat/siteverify` or offline Ed25519 JWKS mode)
app.post('/api/login', sentinel.expressMiddleware({
  mode: 'offline',
  expectedHostname: 'app.yourdomain.co.za',
  expectedAction: 'login',
}), loginHandler);
```

### Python SDK (`azanian-eagle-opensentinel`)

```bash
pip install azanian-eagle-opensentinel
```

```python
from opensentinel import OpenSentinelClient, OpenSentinelMiddleware

client = OpenSentinelClient(
    endpoint=["https://primary.yourdomain.co.za", "https://backup.yourdomain.co.za"],
    timeout=4.0,
)
middleware = OpenSentinelMiddleware(
    client,
    secret="sk_live_example",
    expected_hostname="app.yourdomain.co.za",
)
```

Includes first-party decorators and dependencies for **Flask**, **FastAPI**, and **Django** with action and hostname binding.

### Vanilla JS / Drop-In Form Widget (`@azanian-eagle/opensentinel-client`)

```html
<script src="/src/sensor.js"></script>
<form method="POST" action="/api/login">
  <div id="sentinel-widget"></div>
  <noscript>Please enable JavaScript to complete human verification.</noscript>
  <button type="submit">Sign In</button>
</form>
<script>
  OpenSentinel.init({
    endpoints: ['https://api.yourdomain.co.za/verify'],
    sitekey: 'pk_live_example',
    action: 'login',
    enablePoW: true,
    useWebWorker: true
  });
  OpenSentinel.renderWidget('#sentinel-widget', {
    sitekey: 'pk_live_example',
    action: 'login',
    compatTurnstileField: true
  });
</script>
```

### Edge Proxy Templates (`k8s/edge/`)

Ready-to-deploy templates are included for **NGINX** (`k8s/edge/nginx-auth-request.conf`), **Traefik** (`k8s/edge/traefik-forwardauth.yaml`), and **Cloudflare Workers** (`k8s/edge/cloudflare-worker.js`).

## Configuration Reference

| Variable | Description | Default |
|---|---|---|
| `PORT` | HTTP server listening port | `8080` |
| `PAYLOAD_SECRET_KEY` | 64-character hex string (32-byte key) for challenge MACs and per-challenge session key derivation | **Required** |
| `REDIS_URL` | Redis or Valkey URI (`redis://valkey:6379`) for multi-replica shared state | In-memory (bounded) |
| `ADMIN_TOKEN` | Constant-time Bearer/Basic Auth token for `/api/dashboard`, `/api/admin/*`, and federation operator APIs | Optional |
| `METRICS_TOKEN` | Dedicated Bearer token for Prometheus `/metrics` scraping (falls back to `ADMIN_TOKEN`) | Optional |
| `SITE_KEYS_JSON` | JSON array of multi-tenant `{sitekey, secret, hostnames, actions}` entries | Open mode |
| `TRUSTED_PROXIES` | Comma-separated CIDR ranges (e.g., `10.0.0.0/8,172.16.0.0/12`) permitted to supply forwarded client IP headers | `""` (peer IP only) |
| `NODE_PRIVATE_KEY` | Hex Ed25519 private key for active JWT and federation signing | Derived (domain-separated) |
| `NODE_PREVIOUS_KEYS` | Comma-separated previous Ed25519 keys retained in JWKS during zero-downtime key rotation | `""` |
| `POW_DIFFICULTY` | Base SHA-256 leading-zero hex difficulty (scales automatically under attack) | `3` |
| `OPEN_SENTINEL_MODEL_PATH` | Path to primary `model.onnx` file | `model.onnx` |
| `OPEN_SENTINEL_SHADOW_MODEL_PATH` | Optional candidate ONNX model evaluated in shadow/canary mode | None |
| `OPEN_SENTINEL_ML_POOL_SIZE` | Concurrent ONNX Runtime session pool size | `4` |
| `ALERT_WEBHOOK_URL` | Outbound HTTPS webhook notified during sustained bot surges | Optional |
| `ALERT_BOT_SURGE_THRESHOLD` | Failed verification threshold triggering webhook alerts | `100` |
| `FEDERATION_ENABLED` | Enable Ed25519-signed P2P threat intelligence sharing | `false` |
| `TRUSTED_PEERS` | Comma-separated peer URLs (validated against SSRF) | `""` |
| `TRUSTED_PEERS_PUBKEYS` | Matching comma-separated hex Ed25519 public keys | `""` |
| `RATE_LIMIT_MAX_REQUESTS` | Maximum requests per IP per window | `60` |
| `RATE_LIMIT_WINDOW_SECONDS` | Rate limit window duration in seconds | `60` |
| `ALLOWED_ORIGINS` | Comma-separated permitted CORS origins | `http://localhost:8080,http://127.0.0.1:8080` |

## Testing & Verification

```bash
# Client sensor, Web Worker PoW, and widget tests
npm test

# Node.js / Edge SDK offline JWKS, key rotation, and middleware tests
npm --prefix sdk/node test

# React SDK hook & widget tests
npm --prefix sdk/react/opensentinel-react test

# Python SDK client, failover, timeout, and middleware tests
python3 sdk/python/test_python_sdk.py

# Cross-cutting accuracy, security, and reliability verification suite
node --test tests/accuracy_security_reliability_suite.mjs

# Rust backend unit & integration tests (requires Rust toolchain)
cd server && cargo test --workspace
```

## Governance & Community

- **Contributing:** See `CONTRIBUTING.md`.
- **Code of Conduct:** See `CODE_OF_CONDUCT.md`.
- **Security Policy:** Report vulnerabilities privately according to `SECURITY.md` (`hello@azanianeagle.co.za`).

## Licence

MIT — Engineered with pride in South Africa by [Azanian Eagle](https://azanianeagle.co.za).
