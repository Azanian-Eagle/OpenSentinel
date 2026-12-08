# @azanian-eagle/opensentinel-client

[![npm version](https://img.shields.io/npm/v/@azanian-eagle/opensentinel-client.svg)](https://www.npmjs.com/package/@azanian-eagle/opensentinel-client)

Official Vanilla JavaScript / UMD client-side sensor library for **OpenSentinel**, engineered by **Azanian Eagle** to deliver non-invasive, privacy-preserving human verification and bot detection.

## About OpenSentinel & Azanian Eagle

Developed by [Azanian Eagle](https://azanianeagle.co.za), OpenSentinel is built on the core principles of **digital sovereignty** and **user privacy**. Traditional CAPTCHA systems force users to solve visual puzzles, harvesting personal data and using unpaid human labour to train commercial artificial intelligence models.

OpenSentinel replaces intrusive visual puzzles with frictionless multi-modal behavioural analysis. By observing abstract interaction kinematics—mouse curvature, acceleration variance, mobile touch gestures, scroll cadence, and keystroke flight and dwell intervals—OpenSentinel distinguishes automated scripts from real humans without collecting personally identifiable information (PII).

### Key Highlights
- **Zero Visual Friction & Accessible Fallback:** Passive verification for organic users, plus a WCAG 2.1 AA drop-in form widget (`OpenSentinel.renderWidget()`) with keyboard-accessible confirmation for borderline sessions.
- **Multi-Modal Telemetry:** Captures pointer, touch, scroll, and privacy-safe keystroke cadence (`isTrusted` ratios, no raw typed characters logged).
- **Off-Thread Web Worker Proof-of-Work:** Adaptive SHA-256 PoW bound to the server-issued `challenge_id`, computed off the main UI thread via a Blob Web Worker with graceful async chunked fallback.
- **Ephemeral AES-256-GCM Encryption:** Telemetry is encrypted with a server-issued ephemeral challenge key and chunked base64 encoding (safe for large payloads).
- **High Availability & Failover:** Multi-endpoint failover array, exponential backoff retries, isolated concurrent verification promises, and clean `destroy()` listener teardown.

---

## Installation

### Via NPM

```bash
npm install @azanian-eagle/opensentinel-client
```

### Via Direct Script Tag (UMD / Self-Hosted)

```html
<script src="/src/sensor.js"></script>
```

---

## Complete Implementation Guide

### 1. Basic Initialisation & Verification

Import or include `OpenSentinel`, initialise the sensor, and trigger verification upon user action (for example, login or checkout):

```javascript
import OpenSentinel from '@azanian-eagle/opensentinel-client';

OpenSentinel.init({
  endpoints: [
    'https://eu.opensentinel.example.com/verify',
    'https://za.opensentinel.example.com/verify'
  ],
  sitekey: 'pk_live_your_sitekey',
  action: 'login',
  enablePoW: true,
  useWebWorker: true,
  onSuccess: function(token) {
    console.log('Human verification successful:', token);
  },
  onFailure: function(error) {
    console.warn('Human verification failed:', error);
  }
});

async function handleSubmit(event) {
  event.preventDefault();

  const result = await OpenSentinel.verify({ action: 'login' });
  if (result.passed) {
    // Forward result.token to your server for /compat/siteverify or offline JWKS validation
    console.log('Verified score:', result.score, 'tier:', result.risk_tier);
  } else {
    console.warn('Verification check did not pass:', result.message);
  }
}
```

### 2. Drop-In Accessible Form Widget (`renderWidget`)

Drop a WCAG 2.1 AA form widget directly inside any HTML `<form>`. It automatically populates a hidden `opensentinel-response` input (and optional `cf-turnstile-response` compatibility input) and renders a keyboard-accessible confirmation button if a session lands in the borderline tier:

```html
<form method="POST" action="/login">
  <input type="email" name="email" required />
  <div id="sentinel-widget"></div>
  <button type="submit">Sign In</button>
</form>

<script src="/src/sensor.js"></script>
<script>
  OpenSentinel.init({
    endpoint: 'https://api.yourdomain.com/verify',
    sitekey: 'pk_live_your_sitekey',
    enablePoW: true
  });

  const widget = OpenSentinel.renderWidget('#sentinel-widget', {
    action: 'login',
    compatFieldName: 'cf-turnstile-response',
    onSuccess: (token) => console.log('Widget token ready:', token)
  });

  // Clean up widget and sensor listeners when unmounting an SPA view
  // widget.destroy();
  // OpenSentinel.destroy();
</script>
```

### 3. Configuration Options Reference

The `OpenSentinel.init(options)` method accepts the following configuration parameters:

| Option | Type | Default | Description |
|---|---|---|---|
| `endpoint` | `string` | `'/verify'` | Single backend server endpoint URL. |
| `endpoints` | `Array<string>` | `['/verify']` | Array of failover backend endpoints for high availability. |
| `sitekey` | `string` | `null` | Multi-tenant sitekey bound to your server `SITE_KEYS_JSON` policy. |
| `action` | `string` | `'default'` | Action label (e.g. `'login'`, `'checkout'`) embedded in the signed verification token. |
| `enablePoW` | `boolean` | `false` | Enables adaptive SHA-256 Proof-of-Work bound to the server challenge. |
| `useWebWorker` | `boolean` | `true` | Runs Proof-of-Work off the main UI thread in a Blob Web Worker when supported. |
| `maxEvents` | `number` | `50` | Maximum number of telemetry interaction events retained per buffer. |
| `onSuccess` | `function` | `null` | Callback invoked when human verification passes. Receives the signed token or status message. |
| `onFailure` | `function` | `null` | Callback invoked when verification fails or is blocked. |

### 4. Handling Network Instability & Custom Events

`OpenSentinel` automatically handles intermittent network failures by retrying across all configured endpoints with exponential backoff and dispatching a custom event:

```javascript
window.addEventListener('opensentinel-network-unstable', function(e) {
  console.warn('Network unstable. Retrying attempt ' + e.detail.retryCount + ' in ' + e.detail.backoffTime + 'ms');
});
```

---

## Technical Specifications & Cryptography

### Multi-Modal Sensor Telemetry
- **Pointer & Touch Dynamics:** Records coordinate streams (`x`, `y`, `timestamp`) for mouse and touch events to evaluate trajectory curvature, velocity jitter, and acceleration profiles.
- **Scroll & Keystroke Dynamics:** Captures scroll cadence plus keystroke flight and dwell intervals whilst categorising keys generically (`alnum`, `space`, `nav`, `other`) so actual text content is never recorded.
- **Event Trust Signals:** Tracks trusted versus synthetic DOM events and time-to-first-interaction.

### Payload Security
1. **Ephemeral Challenge Key:** Before sending telemetry, the client fetches `GET /challenge` and encrypts the JSON telemetry with AES-256-GCM using the single-use `session_key` and a fresh 12-byte initialisation vector (`iv`).
2. **Adaptive Step-Up PoW:** If the server returns `risk_tier: "step_up_pow"`, the sensor transparently requests a stepped-up challenge, solves the higher-difficulty Proof-of-Work off-thread, and retries once.

---

## Compliance & Digital Sovereignty

OpenSentinel is engineered by **Azanian Eagle** to safeguard user dignity and digital sovereignty:
- **POPIA (South Africa):** Complies with lawful processing principles by omitting PII and processing abstract behavioural variance locally.
- **GDPR & CCPA:** Fully compliant due to zero cross-site tracking, zero persistent profiling, and no storage of personal telemetry on third-party servers.

---

## Licence

Distributed under the **MIT Licence**. Built with pride in South Africa by **Azanian Eagle**. Contact: `hello@azanianeagle.co.za`.
