# OpenSentinel Node.js & Edge SDK (`@azanian-eagle/opensentinel-node`)

Zero-dependency Node.js 18+ and Edge runtime SDK for **OpenSentinel**, engineered by **[Azanian Eagle](https://azanianeagle.co.za)** (`https://opensentinel.azanianeagle.co.za/`).

## Features

- **Offline Ed25519 JWKS Verification:** Verifies signed OpenSentinel tokens locally using Node's native `node:crypto` with automatic `kid` key-rotation refresh and local one-time `jti` replay protection.
- **Resilient Online `siteverify` Client:** Enforces configurable request timeouts, multi-endpoint failover, exponential backoff retries, and `expectedHostname` / `expectedAction` binding.
- **Framework & Edge Middleware:** Drop-in middleware for **Express / Connect** (`expressMiddleware`) and Web Fetch runtimes (**Next.js**, **Remix**, **Cloudflare Workers**, **Deno**) via `verifyRequest`.

## Installation

```bash
npm install @azanian-eagle/opensentinel-node
```

## Quickstart

```js
const { OpenSentinelNodeClient } = require('@azanian-eagle/opensentinel-node');

const sentinel = new OpenSentinelNodeClient({
  endpoints: ['https://api.yourdomain.co.za', 'https://backup.yourdomain.co.za'],
  secret: process.env.OPENSENTINEL_SITE_SECRET,
  timeoutMs: 4000,
});

// 1. Online one-time siteverify redemption
const result = await sentinel.siteverify(token, {
  expectedHostname: 'app.yourdomain.co.za',
  expectedAction: 'checkout',
});

// 2. Ultra-fast offline Ed25519 JWKS verification (zero per-request network hop)
const offline = await sentinel.verifyTokenOffline(token, {
  expectedHostname: 'app.yourdomain.co.za',
  expectedAction: 'checkout',
  minScore: 0.7,
});

// 3. Express middleware
app.post('/api/checkout', sentinel.expressMiddleware({
  mode: 'offline',
  expectedHostname: 'app.yourdomain.co.za',
  expectedAction: 'checkout',
}), checkoutHandler);
```

## Testing

```bash
npm test
```

## Licence

MIT — Engineered in South Africa by [Azanian Eagle](https://azanianeagle.co.za).
