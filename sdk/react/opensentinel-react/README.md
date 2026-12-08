# @azanian-eagle/opensentinel-react

[![npm version](https://img.shields.io/npm/v/@azanian-eagle/opensentinel-react.svg)](https://www.npmjs.com/package/@azanian-eagle/opensentinel-react)

Official React SDK, hook, and drop-in accessible widget library for **OpenSentinel**, engineered by **Azanian Eagle** to provide seamless, non-invasive human verification and bot detection for modern React and Next.js applications.

## About OpenSentinel & Azanian Eagle

Engineered by [Azanian Eagle](https://azanianeagle.co.za), OpenSentinel is built on the core principles of **digital sovereignty** and **user privacy**. Legacy CAPTCHA systems force users to solve visual puzzles, exploiting user attention and collecting invasive browser signatures to train commercial third-party models.

OpenSentinel replaces intrusive visual challenges with frictionless client-side behavioural analysis. By evaluating abstract mathematical kinematics—mouse curvature, touch gestures, scroll cadence, and keystroke flight and dwell intervals—OpenSentinel distinguishes real humans from automated scripts without collecting personally identifiable information (PII).

### Key Features
- **Zero Visual Friction & WCAG 2.1 AA Fallback:** Passive verification by default, with a drop-in `<OpenSentinelWidget />` component for accessible form confirmation when needed.
- **Rich Reactive Hook State:** `useOpenSentinel` returns `{ isVerified, isEvaluating, score, riskTier, token, error, verify, reset }` with automatic sensor teardown on unmount.
- **SSR & Next.js App Router Safe:** Safely guards `window` and `document` access across server-rendered environments.
- **Multi-Tenant & Adaptive PoW:** Supports `sitekey`, `action` binding, failover `endpoints`, and off-thread Web Worker Proof-of-Work (`useWebWorker`).
- **First-Class TypeScript Support:** Complete TypeScript definitions included out of the box.

---

## Installation

```bash
npm install @azanian-eagle/opensentinel-react
```

Or via yarn / pnpm:

```bash
yarn add @azanian-eagle/opensentinel-react
# or
pnpm add @azanian-eagle/opensentinel-react
```

---

## Implementation & Usage Guide

### 1. Using the `useOpenSentinel` Hook

```tsx
import React from 'react';
import { useOpenSentinel } from '@azanian-eagle/opensentinel-react';

export const LoginForm: React.FC = () => {
  const { isVerified, isEvaluating, score, riskTier, token, error, verify, reset } = useOpenSentinel({
    endpoints: ['https://api.yourdomain.com/verify'],
    sitekey: 'pk_live_your_sitekey',
    action: 'login',
    enablePoW: true,
    useWebWorker: true,
    onSuccess: (verifiedToken) => {
      console.log('Verification token issued:', verifiedToken);
    },
    onFailure: (reason) => {
      console.warn('Verification did not pass:', reason);
    },
  });

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const result = await verify({ action: 'login' });
    if (result?.passed) {
      // Submit form along with result.token for server-side verification
    }
  };

  return (
    <form onSubmit={handleSubmit} style={{ maxWidth: '400px', margin: '0 auto' }}>
      <h2>Secure Sign In</h2>
      <input type="email" placeholder="Email address" required />
      <input type="password" placeholder="Password" required />

      <button type="submit" disabled={isEvaluating}>
        {isEvaluating ? 'Verifying...' : 'Sign In'}
      </button>

      {isVerified && <p>Verified (score {score?.toFixed(2)}, tier {riskTier})</p>}
      {error && (
        <div>
          <p>{error}</p>
          <button type="button" onClick={reset}>Try Again</button>
        </div>
      )}
      {token && <input type="hidden" name="opensentinel-response" value={token} />}
    </form>
  );
};
```

### 2. Using the Drop-In `<OpenSentinelWidget />` Component

Render the accessible widget inside any HTML `<form>` to automatically inject the `opensentinel-response` hidden input and handle borderline WCAG confirmations:

```tsx
import React from 'react';
import { OpenSentinelWidget } from '@azanian-eagle/opensentinel-react';

export function ContactForm() {
  return (
    <form method="POST" action="/api/contact">
      <input type="text" name="name" required />
      <OpenSentinelWidget
        endpoint="https://api.yourdomain.com/verify"
        sitekey="pk_live_your_sitekey"
        action="contact"
        compatFieldName="cf-turnstile-response"
        enablePoW
        onSuccess={(token) => console.log('Ready:', token)}
      />
      <button type="submit">Send Message</button>
    </form>
  );
}
```

### 3. Configuration Options (`OpenSentinelConfig`)

| Property | Type | Required | Description |
|---|---|---|---|
| `endpoint` | `string` | Optional | Single backend server endpoint URL (e.g. `'https://api.yourdomain.com/verify'`). |
| `endpoints` | `string[]` | Optional | Array of backend endpoints for high-availability failover. |
| `sitekey` | `string` | Optional | Multi-tenant sitekey matched against your server `SITE_KEYS_JSON` policy. |
| `action` | `string` | Optional | Action label (e.g. `'login'`, `'checkout'`) embedded in the signed token. |
| `enablePoW` | `boolean` | Optional | Enables client-side adaptive SHA-256 Proof-of-Work. |
| `useWebWorker` | `boolean` | Optional | Runs Proof-of-Work off the main thread in a Web Worker (defaults to `true`). |
| `scriptUrl` | `string` | Optional | Explicit URL to load `sensor.js`. Defaults to resolving `/src/sensor.js` from the first configured endpoint. |
| `onSuccess` | `(token: string) => void` | Optional | Callback invoked when verification passes. |
| `onFailure` | `(error: string) => void` | Optional | Callback invoked when verification fails or is blocked. |

### 4. Server-Side Rendering (Next.js / Remix) Compatibility

`@azanian-eagle/opensentinel-react` guards browser APIs cleanly so server rendering never throws `ReferenceError: window is not defined`. In Next.js App Router, add `'use client';` at the top of components utilising `useOpenSentinel` or `<OpenSentinelWidget />`.

---

## Regulatory Compliance & Privacy

OpenSentinel is engineered by **Azanian Eagle** with zero compromises on privacy:
- **POPIA (South Africa):** Complies with lawful processing principles by completely avoiding personal information collection.
- **GDPR & CCPA:** Fully compliant due to zero cross-site tracking, zero browser fingerprinting, and local processing of behavioural telemetry.

---

## Licence

Distributed under the **MIT Licence**. Engineered with pride in South Africa by **Azanian Eagle**. Contact: `hello@azanianeagle.co.za`.
