# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.2.x   | &#10003;  |
| 1.1.x   | &#10003;  |
| < 1.1   | &#10007;  |

## Reporting a Vulnerability

We take security seriously. If you discover a vulnerability in OpenSentinel, please follow these steps:

1. **Do NOT open a public issue.**
2. Email the maintainers privately at `hello@azanianeagle.co.za`.
3. Include a detailed description of the issue, reproduction steps, and potential impact.

We will acknowledge your report within 72 hours and coordinate a timely remediation.

## Security Architecture & Safeguards

- **Challenge-Bound Single-Use Ephemeral Keys:** Every verification request requires a rate-limited, HMAC-authenticated `challenge_id` whose single-use AES-256-GCM session key is derived server-side via domain-separated HMAC-SHA256. Static master-key fallbacks are disabled by default.
- **One-Time Token Redemption & Context Binding:** Ed25519 verification tokens embed `jti`, `hostname`, `action`, and `sitekey`. Relying parties enforce strict single-use redemption (`timeout-or-duplicate`) and secret/hostname/action validation on `/compat/siteverify`.
- **Zero-Downtime Key Rotation:** Active and grace-period Ed25519 signing keys are published with deterministic `kid` identifiers at `/.well-known/jwks.json`, separating signing key material from payload encryption keys.
- **Proxy-Aware Rate Limiting:** Forwarded client IP headers are only honoured when the TCP peer matches an explicit `TRUSTED_PROXIES` CIDR allowlist, preventing header-spoofing bypasses.
- **Constant-Time Operator & Tenant Authentication:** `ADMIN_TOKEN`, `METRICS_TOKEN`, multi-tenant site secrets, and challenge MACs are verified using constant-time byte comparison.
- **Federation & Webhook Outbound Protection:** Peer URLs, discovery endpoints, and alert webhooks are validated against loopback, private, link-local, and cloud metadata IP ranges. Federated threat intelligence requires verified Ed25519 signatures from registered peers and enforces a strict gossip hop limit (`max 3`).
- **Sovereign Privacy (POPIA, GDPR & CCPA):** Zero PII collection, zero cross-site cookies or device fingerprinting, salted non-reversible IP hashes in structured logs, and zero external CDN scripts in the admin dashboard.
- **Container & Kubernetes Hardening:** Non-root UID `10001`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, dropped Linux capabilities, and `seccompProfile: RuntimeDefault`.

## Dependency Hardening & Cargo Audit Exceptions

- **Minimal Actix Features & Patched Transitive Crates:** `opensentinel-server` disables unused `actix-web` default features (`cookies`, `ws`) so the `cookie` crate is not compiled, and pins minimum patched versions for `actix-http` (`>=3.21.3`), `serde_json` (`>=1.0.157`), and `url` (`>=2.5.9`).
- **`RUSTSEC-2026-0258` (`h2`) & `RUSTSEC-2026-0620` (`curve25519-dalek`):** Ignored in `server/.cargo/audit.toml` and CI security audits. `RUSTSEC-2026-0620` affects only the opt-in nightly AVX-512 SIMD backend in `curve25519-dalek` `4.1.x` (required transitively by `ed25519-dalek`), which OpenSentinel does not enable.

