const test = require('node:test');
const assert = require('node:assert');
const http = require('node:http');
const crypto = require('node:crypto');
const { OpenSentinelNodeClient, verifyTokenWithJwks } = require('../index.js');

function b64url(input) {
    const buf = Buffer.isBuffer(input) ? input : Buffer.from(input, 'utf8');
    return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function generateEd25519Pair(kid) {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const jwk = publicKey.export({ format: 'jwk' });
    return {
        kid,
        privateKey,
        publicKey,
        jwk: {
            kty: 'OKP',
            crv: 'Ed25519',
            x: jwk.x,
            use: 'sig',
            alg: 'Ed25519',
            kid
        }
    };
}

function signJwt(pair, claims, headerOverrides = {}) {
    const header = { alg: 'Ed25519', typ: 'JWT', kid: pair.kid, ...headerOverrides };
    const signingInput = `${b64url(JSON.stringify(header))}.${b64url(JSON.stringify(claims))}`;
    const sig = crypto.sign(null, Buffer.from(signingInput, 'utf8'), pair.privateKey);
    return `${signingInput}.${b64url(sig)}`;
}

test('verifyTokenWithJwks validates authentic Ed25519 tokens and rejects tampered, expired, mismatched, and failed tokens', () => {
    const key1 = generateEd25519Pair('os-key-1');
    const jwks = { keys: [key1.jwk] };
    const now = Math.floor(Date.now() / 1000);

    const validToken = signJwt(key1, {
        iss: 'opensentinel',
        jti: 'jti-1',
        passed: true,
        score: 0.91,
        risk_tier: 'allow',
        hostname: 'opensentinel.azanianeagle.co.za',
        action: 'login',
        iat: now,
        exp: now + 300
    });

    const ok = verifyTokenWithJwks(validToken, jwks, {
        expectedHostname: 'opensentinel.azanianeagle.co.za',
        expectedAction: 'login',
        minScore: 0.75
    });
    assert.strictEqual(ok.valid, true);
    assert.strictEqual(ok.kid, 'os-key-1');
    assert.strictEqual(ok.claims.action, 'login');

    // Tampered payload
    const parts = validToken.split('.');
    const tamperedClaims = b64url(JSON.stringify({ ...ok.claims, score: 1.0, action: 'admin' }));
    const tampered = verifyTokenWithJwks(`${parts[0]}.${tamperedClaims}.${parts[2]}`, jwks);
    assert.strictEqual(tampered.valid, false);
    assert.strictEqual(tampered.errorCode, 'invalid-input-response');

    // Wrong algorithm
    const wrongAlg = signJwt(key1, ok.claims, { alg: 'none' });
    assert.strictEqual(verifyTokenWithJwks(wrongAlg, jwks).errorCode, 'invalid-input-response');

    // Expired token
    const expired = signJwt(key1, { ...ok.claims, exp: now - 10 });
    assert.strictEqual(verifyTokenWithJwks(expired, jwks).errorCode, 'timeout-or-duplicate');

    // Failed humanity check
    const botToken = signJwt(key1, { ...ok.claims, passed: false, score: 0.12 });
    assert.strictEqual(verifyTokenWithJwks(botToken, jwks).errorCode, 'verification-failed');

    // Hostname mismatch
    assert.strictEqual(
        verifyTokenWithJwks(validToken, jwks, { expectedHostname: 'evil.example.com' }).errorCode,
        'hostname-mismatch'
    );

    // Action mismatch
    assert.strictEqual(
        verifyTokenWithJwks(validToken, jwks, { expectedAction: 'checkout' }).errorCode,
        'action-mismatch'
    );

    // Score below threshold
    assert.strictEqual(
        verifyTokenWithJwks(validToken, jwks, { minScore: 0.95 }).errorCode,
        'score-below-threshold'
    );
});

test('OpenSentinelNodeClient handles zero-downtime key rotation, one-time replay protection, failover, and middleware', async () => {
    const key1 = generateEd25519Pair('os-rot-1');
    const key2 = generateEd25519Pair('os-rot-2');
    let currentJwks = { keys: [key1.jwk] };
    const seenSiteverifyTokens = new Set();

    // Unhealthy primary (503)
    const deadPrimary = http.createServer((_req, res) => {
        res.writeHead(503, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'unavailable' }));
    });

    // Healthy secondary serving JWKS and /compat/siteverify
    const healthyServer = http.createServer((req, res) => {
        if (req.method === 'GET' && req.url === '/.well-known/jwks.json') {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify(currentJwks));
            return;
        }
        if (req.method === 'POST' && req.url === '/compat/siteverify') {
            let body = '';
            req.on('data', (c) => { body += c; });
            req.on('end', () => {
                const parsed = JSON.parse(body);
                if (parsed.secret !== 'sk_live_test') {
                    res.writeHead(200, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ success: false, 'error-codes': ['invalid-input-secret'] }));
                    return;
                }
                const check = verifyTokenWithJwks(parsed.response, currentJwks, {
                    expectedHostname: parsed.expected_hostname,
                    expectedAction: parsed.expected_action
                });
                if (!check.valid) {
                    res.writeHead(200, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ success: false, 'error-codes': [check.errorCode] }));
                    return;
                }
                if (seenSiteverifyTokens.has(check.claims.jti)) {
                    res.writeHead(200, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ success: false, 'error-codes': ['timeout-or-duplicate'] }));
                    return;
                }
                seenSiteverifyTokens.add(check.claims.jti);
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({
                    success: true,
                    hostname: check.claims.hostname,
                    action: check.claims.action,
                    score: check.claims.score,
                    'error-codes': []
                }));
            });
            return;
        }
        res.writeHead(404);
        res.end();
    });

    await new Promise((r) => deadPrimary.listen(0, '127.0.0.1', r));
    await new Promise((r) => healthyServer.listen(0, '127.0.0.1', r));
    const deadPort = deadPrimary.address().port;
    const healthyPort = healthyServer.address().port;

    try {
        const client = new OpenSentinelNodeClient({
            endpoints: [
                `http://127.0.0.1:${deadPort}/verify`,
                `http://127.0.0.1:${healthyPort}`
            ],
            secret: 'sk_live_test',
            timeoutMs: 1500,
            maxRetries: 1
        });

        const now = Math.floor(Date.now() / 1000);
        const tokenV1 = signJwt(key1, {
            iss: 'opensentinel',
            jti: 'jti-v1',
            passed: true,
            score: 0.9,
            hostname: 'opensentinel.azanianeagle.co.za',
            action: 'login',
            iat: now,
            exp: now + 300
        });

        // 1. Offline verification fails over to healthy secondary and caches JWKS
        const v1 = await client.verifyTokenOffline(tokenV1, { expectedAction: 'login' });
        assert.strictEqual(v1.valid, true);
        assert.strictEqual(v1.kid, 'os-rot-1');

        // 2. Replay of same jti offline is rejected immediately
        const v1Replay = await client.verifyTokenOffline(tokenV1, { expectedAction: 'login' });
        assert.strictEqual(v1Replay.valid, false);
        assert.strictEqual(v1Replay.errorCode, 'timeout-or-duplicate');

        // 3. Zero-downtime key rotation: server rotates to key2 while client still holds key1 cache
        currentJwks = { keys: [key2.jwk, key1.jwk] };
        const tokenV2 = signJwt(key2, {
            iss: 'opensentinel',
            jti: 'jti-v2',
            passed: true,
            score: 0.95,
            hostname: 'opensentinel.azanianeagle.co.za',
            action: 'checkout',
            iat: now,
            exp: now + 300
        });
        const v2 = await client.verifyTokenOffline(tokenV2, { expectedAction: 'checkout' });
        assert.strictEqual(v2.valid, true);
        assert.strictEqual(v2.kid, 'os-rot-2');

        // 4. Online siteverify + one-time redemption enforcement
        const tokenOnline = signJwt(key2, {
            iss: 'opensentinel',
            jti: 'jti-online-1',
            passed: true,
            score: 0.89,
            hostname: 'opensentinel.azanianeagle.co.za',
            action: 'signup',
            iat: now,
            exp: now + 300
        });
        const sv1 = await client.siteverify(tokenOnline, {
            expectedHostname: 'opensentinel.azanianeagle.co.za',
            expectedAction: 'signup'
        });
        assert.strictEqual(sv1.success, true);

        const sv2 = await client.siteverify(tokenOnline, { expectedAction: 'signup' });
        assert.strictEqual(sv2.success, false);
        assert.ok(sv2['error-codes'].includes('timeout-or-duplicate'));

        // 5. Express middleware (offline + missing token + valid token)
        const mw = client.expressMiddleware({ mode: 'offline', expectedAction: 'contact' });
        let statusCode = 0;
        let jsonBody = null;
        let nextCalled = false;
        const mockRes = {
            status(code) { statusCode = code; return this; },
            json(obj) { jsonBody = obj; return this; }
        };

        await mw({ headers: {}, body: {}, query: {} }, mockRes, () => { nextCalled = true; });
        assert.strictEqual(statusCode, 400);
        assert.strictEqual(nextCalled, false);

        const mwToken = signJwt(key2, {
            iss: 'opensentinel',
            jti: 'jti-mw-1',
            passed: true,
            score: 0.88,
            hostname: 'opensentinel.azanianeagle.co.za',
            action: 'contact',
            iat: now,
            exp: now + 300
        });
        const reqOk = { headers: { 'x-opensentinel-token': mwToken }, body: {}, query: {} };
        await mw(reqOk, mockRes, () => { nextCalled = true; });
        assert.strictEqual(nextCalled, true);
        assert.strictEqual(reqOk.opensentinel.jti, 'jti-mw-1');

        // 6. Web Fetch verifyRequest helper
        const edgeToken = signJwt(key2, {
            iss: 'opensentinel',
            jti: 'jti-edge-1',
            passed: true,
            score: 0.93,
            hostname: 'opensentinel.azanianeagle.co.za',
            action: 'api',
            iat: now,
            exp: now + 300
        });
        const fakeRequest = new Request('https://opensentinel.azanianeagle.co.za/api', {
            headers: { 'X-OpenSentinel-Token': edgeToken }
        });
        const edgeRes = await client.verifyRequest(fakeRequest, { expectedAction: 'api' });
        assert.strictEqual(edgeRes.success, true);
    } finally {
        deadPrimary.close();
        healthyServer.close();
    }
});
