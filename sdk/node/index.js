'use strict';

const nodeCrypto = require('node:crypto');

function base64UrlDecode(str) {
    const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (str.length % 4)) % 4);
    return Buffer.from(padded, 'base64');
}

function normaliseEndpoint(ep) {
    return String(ep).replace(/\/verify\/?$/, '').replace(/\/+$/, '');
}

/**
 * Verifies an Ed25519 OpenSentinel JWT offline using a JWKS document (supports key rotation by `kid`).
 */
function verifyTokenWithJwks(token, jwks, options = {}) {
    if (typeof token !== 'string') {
        return { valid: false, errorCode: 'missing-input-response' };
    }
    const parts = token.split('.');
    if (parts.length !== 3) {
        return { valid: false, errorCode: 'invalid-input-response' };
    }

    let header;
    let claims;
    try {
        header = JSON.parse(base64UrlDecode(parts[0]).toString('utf8'));
        claims = JSON.parse(base64UrlDecode(parts[1]).toString('utf8'));
    } catch (_err) {
        return { valid: false, errorCode: 'invalid-input-response' };
    }

    if (header.alg !== 'Ed25519') {
        return { valid: false, errorCode: 'invalid-input-response' };
    }

    const keys = (jwks && Array.isArray(jwks.keys)) ? jwks.keys : [];
    const jwk = header.kid
        ? keys.find((k) => k.kid === header.kid && k.kty === 'OKP' && k.crv === 'Ed25519')
        : keys.find((k) => k.kty === 'OKP' && k.crv === 'Ed25519');

    if (!jwk || !jwk.x) {
        return { valid: false, errorCode: 'unknown-signing-key' };
    }

    try {
        const publicKey = nodeCrypto.createPublicKey({ key: jwk, format: 'jwk' });
        const sigBytes = base64UrlDecode(parts[2]);
        const signingInput = Buffer.from(`${parts[0]}.${parts[1]}`, 'utf8');
        const sigOk = nodeCrypto.verify(null, signingInput, publicKey, sigBytes);
        if (!sigOk) {
            return { valid: false, errorCode: 'invalid-input-response' };
        }
    } catch (_err) {
        return { valid: false, errorCode: 'invalid-input-response' };
    }

    const nowSec = Math.floor(Date.now() / 1000);
    if (typeof claims.exp !== 'number' || nowSec > claims.exp) {
        return { valid: false, errorCode: 'timeout-or-duplicate', claims };
    }

    if (options.maxAgeSec && typeof claims.iat === 'number' && (nowSec - claims.iat) > options.maxAgeSec) {
        return { valid: false, errorCode: 'timeout-or-duplicate', claims };
    }

    if (!claims.passed) {
        return { valid: false, errorCode: 'verification-failed', claims };
    }

    if (options.expectedHostname && String(claims.hostname || '').toLowerCase() !== String(options.expectedHostname).toLowerCase()) {
        return { valid: false, errorCode: 'hostname-mismatch', claims };
    }

    if (options.expectedAction && claims.action !== options.expectedAction) {
        return { valid: false, errorCode: 'action-mismatch', claims };
    }

    if (typeof options.minScore === 'number' && Number(claims.score || 0) < options.minScore) {
        return { valid: false, errorCode: 'score-below-threshold', claims };
    }

    return { valid: true, claims, kid: jwk.kid };
}

class OpenSentinelNodeClient {
    constructor(options = {}) {
        const raw = options.endpoints || (options.endpoint ? [options.endpoint] : []);
        if (!Array.isArray(raw) || raw.length === 0) {
            throw new Error('At least one OpenSentinel endpoint must be provided.');
        }
        this.endpoints = raw.map(normaliseEndpoint);
        this.secret = options.secret || '';
        this.timeoutMs = Math.max(500, Number(options.timeoutMs || 5000));
        this.maxRetries = Math.max(0, Number(options.maxRetries ?? 2));
        this.jwksTtlMs = Math.max(10_000, Number(options.jwksTtlMs || 300_000));
        this._jwksCache = null;
        this._jwksFetchedAt = 0;
        this._redeemedJtis = new Map();
    }

    async _fetchJson(path, init = {}) {
        let lastError = null;
        for (let attempt = 0; attempt <= this.maxRetries; attempt++) {
            for (const base of this.endpoints) {
                const controller = new AbortController();
                const timer = setTimeout(() => controller.abort(), this.timeoutMs);
                try {
                    const res = await fetch(`${base}${path}`, {
                        ...init,
                        signal: controller.signal
                    });
                    clearTimeout(timer);
                    if (res.ok || (res.status >= 400 && res.status < 500 && res.status !== 429)) {
                        return await res.json();
                    }
                    lastError = new Error(`HTTP ${res.status}`);
                } catch (err) {
                    clearTimeout(timer);
                    lastError = err;
                }
            }
            if (attempt < this.maxRetries) {
                await new Promise((r) => setTimeout(r, 150 * Math.pow(2, attempt)));
            }
        }
        throw lastError || new Error('All OpenSentinel endpoints failed.');
    }

    async getJwks(forceRefresh = false) {
        const now = Date.now();
        if (!forceRefresh && this._jwksCache && (now - this._jwksFetchedAt) < this.jwksTtlMs) {
            return this._jwksCache;
        }
        const jwks = await this._fetchJson('/.well-known/jwks.json', { method: 'GET' });
        this._jwksCache = jwks;
        this._jwksFetchedAt = now;
        return jwks;
    }

    async siteverify(responseToken, opts = {}) {
        if (!responseToken) {
            return { success: false, 'error-codes': ['missing-input-response'] };
        }
        const payload = {
            response: responseToken,
            secret: opts.secret || this.secret || undefined,
            remoteip: opts.remoteip || undefined,
            expected_hostname: opts.expectedHostname || undefined,
            expected_action: opts.expectedAction || undefined
        };
        try {
            return await this._fetchJson('/compat/siteverify', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
        } catch (err) {
            return {
                success: false,
                'error-codes': ['connection-failed'],
                message: err.message
            };
        }
    }

    /**
     * Verifies a JWT offline using cached JWKS (auto-refreshing once on unknown `kid` for seamless key rotation)
     * and optionally enforces local one-time `jti` replay protection.
     */
    async verifyTokenOffline(token, opts = {}) {
        let jwks = await this.getJwks(false);
        let result = verifyTokenWithJwks(token, jwks, opts);

        if (!result.valid && result.errorCode === 'unknown-signing-key') {
            jwks = await this.getJwks(true);
            result = verifyTokenWithJwks(token, jwks, opts);
        }

        if (result.valid && opts.enforceOneTime !== false && result.claims && result.claims.jti) {
            const now = Date.now();
            // Prune expired entries
            for (const [k, expMs] of this._redeemedJtis.entries()) {
                if (expMs <= now) this._redeemedJtis.delete(k);
            }
            if (this._redeemedJtis.has(result.claims.jti)) {
                return { valid: false, errorCode: 'timeout-or-duplicate', claims: result.claims };
            }
            this._redeemedJtis.set(result.claims.jti, (result.claims.exp * 1000) || (now + 300_000));
        }

        return result;
    }

    /**
     * Express / Connect middleware verifying `X-OpenSentinel-Token` header or body token.
     */
    expressMiddleware(opts = {}) {
        const fieldName = opts.fieldName || 'opensentinel-response';
        const mode = opts.mode || 'siteverify'; // 'siteverify' | 'offline'

        return async (req, res, next) => {
            const token =
                (req.headers && (req.headers['x-opensentinel-token'] || req.headers['X-OpenSentinel-Token'])) ||
                (req.body && (req.body[fieldName] || req.body.opensentinel_token || req.body['cf-turnstile-response'])) ||
                (req.query && req.query[fieldName]);

            if (!token) {
                return res.status(400).json({ error: 'Missing OpenSentinel verification token.' });
            }

            if (mode === 'offline') {
                const check = await this.verifyTokenOffline(token, opts);
                if (!check.valid) {
                    return res.status(403).json({ error: 'Verification failed.', code: check.errorCode });
                }
                req.opensentinel = check.claims;
                return next();
            }

            const result = await this.siteverify(token, {
                remoteip: req.ip,
                expectedHostname: opts.expectedHostname,
                expectedAction: opts.expectedAction
            });
            if (!result.success) {
                return res.status(403).json({ error: 'Verification failed.', codes: result['error-codes'] || [] });
            }
            req.opensentinel = result;
            return next();
        };
    }

    /**
     * Web Fetch API helper for Next.js Route Handlers, Remix, Deno, and Cloudflare Workers.
     */
    async verifyRequest(request, opts = {}) {
        const token = request.headers.get('X-OpenSentinel-Token') || request.headers.get('Private-Token');
        if (!token) {
            return { success: false, 'error-codes': ['missing-input-response'] };
        }
        return this.siteverify(token, {
            expectedHostname: opts.expectedHostname,
            expectedAction: opts.expectedAction
        });
    }
}

module.exports = {
    OpenSentinelNodeClient,
    verifyTokenWithJwks
};
