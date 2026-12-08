# OpenSentinel Python SDK

Official Python SDK for **OpenSentinel**, engineered by **Azanian Eagle** to provide server-side validation, multi-endpoint failover, JWKS retrieval, and framework middleware for non-invasive, privacy-preserving bot detection.

## About OpenSentinel & Azanian Eagle

Engineered by [Azanian Eagle](https://azanianeagle.co.za), OpenSentinel is built on the core principles of **digital sovereignty** and **user privacy**. Legacy CAPTCHA tools require users to decode image puzzles, exploiting human attention and harvesting personal tracking data to train commercial artificial intelligence models.

OpenSentinel replaces intrusive visual puzzles with frictionless behavioural analysis. By evaluating abstract interaction kinematics—mouse curvature, touch gestures, scroll cadence, and keystroke flight and dwell dynamics—OpenSentinel detects automated bots without collecting personally identifiable information (PII).

### Key Features
- **Zero External Dependencies:** Built purely on the Python standard library (`urllib`, `json`, `time`) with strict request timeouts.
- **High-Availability Failover & Retries:** Accepts multiple backend endpoints with automatic exponential backoff retry on transient `5xx` or network failures.
- **Multi-Tenant Siteverify Validation:** Drop-in `/compat/siteverify` integration supporting `secret`, `expected_hostname`, and `expected_action` binding alongside one-time token redemption.
- **Cached JWKS Retrieval:** Built-in `get_jwks()` helper with configurable TTL caching for zero-downtime Ed25519 key rotation.
- **Framework Middleware Helpers:** Ready-to-use decorators and dependencies for **FastAPI**, **Flask**, and **Django** (`OpenSentinelMiddleware`).
- **Privacy-First Compliance:** Zero tracking cookies, zero fingerprinting, and strict alignment with South Africa's **Protection of Personal Information Act (POPIA)**, GDPR, and CCPA.

---

## Installation

Install the official package from PyPI using `pip`:

```bash
pip install azanian-eagle-opensentinel
```

Or using `poetry` or `pipenv`:

```bash
poetry add azanian-eagle-opensentinel
# or
pipenv install azanian-eagle-opensentinel
```

---

## Implementation & Usage Guide

### 1. Client Initialisation with Failover & Strict Timeouts

Initialise `OpenSentinelClient` with a primary endpoint or a list of failover nodes:

```python
from opensentinel import OpenSentinelClient

client = OpenSentinelClient(
    endpoints=[
        "https://za-node.yourdomain.com",
        "https://eu-node.yourdomain.com",
    ],
    timeout=5.0,
    max_retries=2,
    backoff_base=0.15,
)

# Verify a token received from the browser widget or sensor
verification = client.siteverify(
    secret="sk_live_your_tenant_secret",
    response_token=submitted_token,
    remoteip=request_ip,
    expected_hostname="app.yourdomain.com",
    expected_action="login",
)

if verification.get("success"):
    print(f"Humanity verified! Score: {verification.get('score')}")
else:
    print(f"Verification rejected: {verification.get('error-codes')}")
```

### 2. Fetching Challenges & Cached JWKS

```python
# Request an ephemeral single-use challenge for a specific tenant and action
challenge = client.get_challenge(sitekey="pk_live_your_sitekey", action="checkout")

# Fetch active and rotating Ed25519 public keys (cached for jwks_ttl_seconds)
jwks = client.get_jwks()
```

---

## Web Framework Integration Examples

### FastAPI Integration

```python
from fastapi import Depends, FastAPI
from opensentinel import OpenSentinelClient, OpenSentinelMiddleware

app = FastAPI()
sentinel = OpenSentinelClient(endpoint="https://opensentinel.yourdomain.com", timeout=5.0)
middleware = OpenSentinelMiddleware(
    sentinel,
    secret="sk_live_your_tenant_secret",
    expected_hostname="app.yourdomain.com",
)

@app.post("/api/login")
async def login(verification=Depends(middleware.fastapi_dependency(expected_action="login"))):
    return {"status": "authenticated", "score": verification.get("score")}
```

### Flask Integration

```python
from flask import Flask, jsonify
from opensentinel import OpenSentinelClient, OpenSentinelMiddleware

app = Flask(__name__)
sentinel = OpenSentinelClient(endpoint="https://opensentinel.yourdomain.com", timeout=5.0)
middleware = OpenSentinelMiddleware(
    sentinel,
    secret="sk_live_your_tenant_secret",
    expected_hostname="app.yourdomain.com",
)

@app.route("/submit-form", methods=["POST"])
@middleware.flask_verify(expected_action="contact")
def submit_form():
    return jsonify({"success": True, "message": "Form submitted successfully"})
```

### Django Integration

```python
from django.http import JsonResponse
from opensentinel import OpenSentinelClient, OpenSentinelMiddleware

sentinel = OpenSentinelClient(endpoint="https://opensentinel.yourdomain.com", timeout=5.0)
middleware = OpenSentinelMiddleware(
    sentinel,
    secret="sk_live_your_tenant_secret",
    expected_hostname="app.yourdomain.com",
)

@middleware.django_verify(expected_action="signup")
def signup_view(request):
    return JsonResponse({"status": "verified", "score": request.opensentinel.get("score")})
```

---

## Class Reference & Methods

### `OpenSentinelClient(endpoint=None, endpoints=None, timeout=5.0, max_retries=2, backoff_base=0.15, jwks_ttl_seconds=300)`

- **`endpoint` / `endpoints`**: One or more base URLs of your OpenSentinel server instances (trailing `/verify` segments are normalised automatically).
- **`timeout`**: Per-attempt socket timeout in seconds (default `5.0`).
- **`max_retries`**: Retries per endpoint on transient network or `5xx` errors.
- **`jwks_ttl_seconds`**: Cache TTL for `get_jwks()` responses.

#### `verify(payload: dict) -> dict`
Submits an encrypted client telemetry payload (`{'data': str, 'iv': str, 'challenge_id': str, ...}`) to `/verify`.

#### `siteverify(secret=None, response_token=None, remoteip=None, expected_hostname=None, expected_action=None) -> dict`
Drop-in verification call against `/compat/siteverify` for Turnstile, reCAPTCHA, and hCaptcha migration. Supports single positional parameter `siteverify(token)` or full keyword arguments.

#### `get_challenge(sitekey=None, action=None, step_up=False) -> dict`
Fetches a short-lived challenge token, derived session key, and Proof-of-Work difficulty from `GET /challenge`.

#### `get_jwks(force_refresh=False) -> dict`
Retrieves the server's active and rotating Ed25519 public key set from `GET /.well-known/jwks.json` with local TTL caching.

---

## Regulatory Compliance & Privacy

OpenSentinel is engineered by **Azanian Eagle** to respect digital sovereignty and global privacy standards:
- **POPIA (South Africa):** Fully compliant as no personally identifiable information (PII) is captured or stored.
- **GDPR & CCPA:** Compliant due to the complete absence of tracking cookies, device fingerprinting, and third-party data brokering.

---

## Licence

Distributed under the **MIT Licence**. Engineered with pride in South Africa by **Azanian Eagle**. Contact: `hello@azanianeagle.co.za`.
