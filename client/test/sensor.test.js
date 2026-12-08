const test = require('node:test');
const assert = require('node:assert');
const http = require('node:http');
const crypto = require('node:crypto');
const OpenSentinel = require('../src/sensor.js');

function resetSensorState() {
    OpenSentinel.destroy();
    OpenSentinel.resetTelemetry();
    OpenSentinel.endpoints = ['/verify'];
    OpenSentinel.sitekey = null;
    OpenSentinel.action = 'default';
    OpenSentinel.enablePoW = true;
    OpenSentinel.useWebWorker = false;
    OpenSentinel.powDifficulty = 2;
    OpenSentinel.maxStepUpAttempts = 1;
    OpenSentinel.requestTimeoutMs = 3000;
    OpenSentinel.onSuccess = null;
    OpenSentinel.onFailure = null;
    OpenSentinel.onStepUp = null;
    OpenSentinel.offlineQueue = [];
    OpenSentinel.isTransmitting = false;
}

test('OpenSentinel initialisation with singular endpoint and multi-tenant options', () => {
    resetSensorState();
    OpenSentinel.init({
        endpoint: '/custom-verify',
        sitekey: 'pk_live_za',
        action: 'login',
        enablePoW: true,
        powDifficulty: 3
    });

    assert.strictEqual(OpenSentinel.initialized, true);
    assert.deepStrictEqual(OpenSentinel.endpoints, ['/custom-verify']);
    assert.strictEqual(OpenSentinel.sitekey, 'pk_live_za');
    assert.strictEqual(OpenSentinel.action, 'login');
    assert.strictEqual(OpenSentinel.enablePoW, true);
    assert.strictEqual(OpenSentinel.powDifficulty, 3);
});

test('OpenSentinel initialisation with failover endpoints array and destroy teardown', () => {
    resetSensorState();
    OpenSentinel.init({
        endpoints: ['/ep1', '/ep2']
    });

    assert.strictEqual(OpenSentinel.initialized, true);
    assert.deepStrictEqual(OpenSentinel.endpoints, ['/ep1', '/ep2']);

    OpenSentinel.destroy();
    assert.strictEqual(OpenSentinel.initialized, false);
    assert.strictEqual(OpenSentinel._boundHandlers, null);
});

test('OpenSentinel bindEvents and SSR window safety', () => {
    resetSensorState();
    assert.doesNotThrow(() => {
        OpenSentinel.bindEvents();
    });
});

test('OpenSentinel multi-modal telemetry recording, dwell time, trust counts, and alphanumeric privacy', async () => {
    resetSensorState();
    OpenSentinel.init({ endpoint: '/verify' });

    OpenSentinel.recordMouse({ clientX: 100, clientY: 200, isTrusted: true });
    assert.strictEqual(OpenSentinel.mouseEvents.length, 1);
    assert.strictEqual(OpenSentinel.mouseEvents[0][0], 100);
    assert.strictEqual(OpenSentinel.mouseEvents[0][1], 200);

    OpenSentinel.recordTouch({ touches: [{ clientX: 42, clientY: 84 }], isTrusted: true });
    assert.strictEqual(OpenSentinel.touchEvents.length, 1);
    assert.strictEqual(OpenSentinel.touchEvents[0][0], 42);
    assert.strictEqual(OpenSentinel.touchEvents[0][1], 84);

    OpenSentinel.recordScroll({ isTrusted: true });
    assert.strictEqual(OpenSentinel.scrollEvents.length, 1);

    // Privacy check: alphanumeric keys must be categorised generically as 'AlphaNum'
    OpenSentinel.recordKey({ code: 'KeyA', isTrusted: true });
    await new Promise((r) => setTimeout(r, 15));
    OpenSentinel.recordKeyUp({ code: 'KeyA' });

    OpenSentinel.recordKey({ code: 'Enter', isTrusted: false });

    assert.strictEqual(OpenSentinel.keyEvents.length, 2);
    assert.strictEqual(OpenSentinel.keyEvents[0][0], 'AlphaNum');
    assert.strictEqual(OpenSentinel.keyEvents[1][0], 'Enter');
    assert.ok(OpenSentinel.keyDwellMs.length >= 1 && OpenSentinel.keyDwellMs[0] >= 10);
    assert.strictEqual(OpenSentinel.trustedEventCount, 4);
    assert.strictEqual(OpenSentinel.untrustedEventCount, 1);
});

test('OpenSentinel challenge-bound Proof-of-Work generation with custom difficulty', async () => {
    resetSensorState();
    OpenSentinel.enablePoW = true;
    const prefix = 'challenge-prefix-za-123';
    const pow = await OpenSentinel.generatePoW(prefix, 3);
    assert.notStrictEqual(pow, null);
    assert.strictEqual(pow.prefix, prefix);
    assert.ok(pow.hash.startsWith('000'));
    assert.ok(pow.nonce >= 0);

    // Independently verify SHA-256 hash matches
    const expected = crypto.createHash('sha256').update(`${pow.prefix}${pow.nonce}`).digest('hex');
    assert.strictEqual(pow.hash, expected);
});

test('OpenSentinel AES-256-GCM encryption round-trip and >100KB chunked base64 safety', async () => {
    resetSensorState();
    const sessionKey = crypto.randomBytes(32);
    const sessionKeyHex = sessionKey.toString('hex');

    // Payload > 100 KB (exceeds single Function.apply 65536 argument limit in V8)
    const largeText = JSON.stringify({
        test: 'large-payload',
        padding: 'A'.repeat(110_000)
    });

    const encrypted = await OpenSentinel.encryptPayload(largeText, sessionKeyHex);
    assert.strictEqual(typeof encrypted.iv, 'string');
    assert.strictEqual(typeof encrypted.ciphertext, 'string');

    // Decrypt using Node crypto to confirm exact AES-256-GCM interoperability with Rust backend
    const ivBuf = Buffer.from(encrypted.iv, 'base64');
    const ctWithTag = Buffer.from(encrypted.ciphertext, 'base64');
    assert.strictEqual(ivBuf.length, 12);

    const authTag = ctWithTag.subarray(ctWithTag.length - 16);
    const ct = ctWithTag.subarray(0, ctWithTag.length - 16);
    const decipher = crypto.createDecipheriv('aes-256-gcm', sessionKey, ivBuf);
    decipher.setAuthTag(authTag);
    const decrypted = Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
    assert.strictEqual(decrypted, largeText);
});

test('OpenSentinel full verify() flow: multi-endpoint failover, step-up PoW retry, and isolated concurrent promises', async () => {
    resetSensorState();
    let stepUpCalled = false;
    let challengeCount = 0;

    // Failing primary server (503)
    const brokenServer = http.createServer((_req, res) => {
        res.writeHead(503, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'down' }));
    });

    // Healthy secondary server verifying decryption, PoW binding, and step_up_pow flow
    const sessions = new Map();
    const healthyServer = http.createServer((req, res) => {
        const url = new URL(req.url, 'http://127.0.0.1');
        if (req.method === 'GET' && url.pathname === '/challenge') {
            challengeCount += 1;
            const isStepUp = url.searchParams.get('step_up') === 'true';
            const cid = `cid-${challengeCount}-${isStepUp ? 'stepup' : 'base'}`;
            const key = crypto.randomBytes(32);
            sessions.set(cid, { key, difficulty: isStepUp ? 3 : 2, isStepUp });
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({
                challenge_id: cid,
                expires_at: Date.now() + 60_000,
                difficulty: isStepUp ? 3 : 2,
                public_key: '00'.repeat(32),
                kid: 'os-test',
                algorithm: 'Ed25519-AES-256-GCM',
                session_key: key.toString('hex')
            }));
            return;
        }
        if (req.method === 'POST' && url.pathname === '/verify') {
            let body = '';
            req.on('data', (chunk) => { body += chunk; });
            req.on('end', () => {
                const parsed = JSON.parse(body);
                const sess = sessions.get(parsed.challenge_id);
                if (!sess) {
                    res.writeHead(400, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ passed: false, score: 0, message: 'Unknown challenge' }));
                    return;
                }
                sessions.delete(parsed.challenge_id);

                // Decrypt payload with challenge session key
                const iv = Buffer.from(parsed.iv, 'base64');
                const buf = Buffer.from(parsed.data, 'base64');
                const decipher = crypto.createDecipheriv('aes-256-gcm', sess.key, iv);
                decipher.setAuthTag(buf.subarray(buf.length - 16));
                const raw = JSON.parse(
                    Buffer.concat([decipher.update(buf.subarray(0, buf.length - 16)), decipher.final()]).toString('utf8')
                );

                // Check PoW bound to challenge_id
                const expectedHash = crypto.createHash('sha256').update(`${raw.pow.prefix}${raw.pow.nonce}`).digest('hex');
                assert.strictEqual(raw.pow.prefix, parsed.challenge_id);
                assert.strictEqual(raw.pow.hash, expectedHash);
                assert.ok(expectedHash.startsWith('0'.repeat(sess.difficulty)));

                // For action 'stepup_test', request step_up_pow on first attempt, then pass on stepped-up retry
                if (raw.action === 'stepup_test' && !sess.isStepUp) {
                    res.writeHead(200, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({
                        passed: false,
                        score: 0.55,
                        risk_tier: 'step_up_pow',
                        recommended_difficulty: 3,
                        message: 'Step up required'
                    }));
                    return;
                }

                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({
                    passed: true,
                    score: 0.94,
                    risk_tier: 'allow',
                    action: raw.action,
                    token: `tok-${raw.action}-${parsed.challenge_id}`,
                    message: 'Human verified'
                }));
            });
            return;
        }
        res.writeHead(404);
        res.end();
    });

    await new Promise((r) => brokenServer.listen(0, '127.0.0.1', r));
    await new Promise((r) => healthyServer.listen(0, '127.0.0.1', r));
    const brokenPort = brokenServer.address().port;
    const healthyPort = healthyServer.address().port;

    try {
        OpenSentinel.init({
            endpoints: [
                `http://127.0.0.1:${brokenPort}/verify`,
                `http://127.0.0.1:${healthyPort}/verify`
            ],
            sitekey: 'pk_test',
            enablePoW: true,
            useWebWorker: false,
            onStepUp: () => { stepUpCalled = true; }
        });

        // 1. Test transparent step-up retry + failover from broken primary to healthy secondary
        const stepUpRes = await OpenSentinel.verify({ action: 'stepup_test' });
        assert.strictEqual(stepUpCalled, true);
        assert.strictEqual(stepUpRes.passed, true);
        assert.strictEqual(stepUpRes.risk_tier, 'allow');
        assert.ok(stepUpRes.token.includes('stepup'));

        // 2. Test isolated concurrent verify() calls (no callback-chaining cross-talk)
        const [r1, r2, r3] = await Promise.all([
            OpenSentinel.verify({ action: 'action_one' }),
            OpenSentinel.verify({ action: 'action_two' }),
            OpenSentinel.verify({ action: 'action_three' })
        ]);
        assert.strictEqual(r1.action, 'action_one');
        assert.strictEqual(r2.action, 'action_two');
        assert.strictEqual(r3.action, 'action_three');
    } finally {
        brokenServer.close();
        healthyServer.close();
        resetSensorState();
    }
});

test('OpenSentinel renderWidget populates hidden inputs, compat field, and WCAG fallback button', async () => {
    resetSensorState();

    // Minimal DOM mock for Node.js testing
    function makeElement(tag) {
        const listeners = Object.create(null);
        return {
            tagName: tag.toUpperCase(),
            attributes: Object.create(null),
            style: {},
            children: [],
            parentNode: null,
            textContent: '',
            value: '',
            name: '',
            type: '',
            disabled: false,
            setAttribute(k, v) { this.attributes[k] = v; },
            appendChild(child) { child.parentNode = this; this.children.push(child); return child; },
            removeChild(child) {
                const idx = this.children.indexOf(child);
                if (idx >= 0) this.children.splice(idx, 1);
                child.parentNode = null;
            },
            addEventListener(ev, fn) { (listeners[ev] = listeners[ev] || []).push(fn); },
            removeEventListener(ev, fn) {
                if (listeners[ev]) listeners[ev] = listeners[ev].filter((f) => f !== fn);
            },
            dispatch(ev, eventObj) {
                return Promise.all((listeners[ev] || []).map((fn) => fn(eventObj)));
            },
            closest() { return null; }
        };
    }

    const container = makeElement('div');
    const prevDocument = global.document;
    const prevVerify = OpenSentinel.verify;
    let callCount = 0;
    let receivedAccessibleConfirmed = false;

    global.document = {
        createElement: makeElement,
        querySelector: () => container
    };

    OpenSentinel.verify = async (opts) => {
        callCount += 1;
        if (callCount === 1) {
            return { passed: false, score: 0.32, risk_tier: 'challenge_fallback', message: 'Fallback needed' };
        }
        receivedAccessibleConfirmed = Boolean(opts && opts.accessibleConfirmed);
        return { passed: true, score: 0.80, risk_tier: 'allow', token: 'jwt-widget-ok' };
    };

    try {
        let onSuccessToken = null;
        const widget = OpenSentinel.renderWidget('#sentinel-widget', {
            action: 'signup',
            compatFieldName: 'cf-turnstile-response',
            onSuccess: (tok) => { onSuccessToken = tok; }
        });

        assert.ok(widget);
        const [statusEl, confirmBtn, hiddenInput, compatInput] = widget.element.children;
        assert.strictEqual(statusEl.attributes.role, 'status');
        assert.strictEqual(statusEl.attributes['aria-live'], 'polite');
        assert.strictEqual(hiddenInput.name, 'opensentinel-response');
        assert.strictEqual(compatInput.name, 'cf-turnstile-response');

        // First execute triggers fallback button visibility
        await widget.execute();
        assert.strictEqual(confirmBtn.style.display, 'inline-block');
        assert.strictEqual(widget.getToken(), '');

        // Trusted accessible button click completes verification and fills hidden fields
        await confirmBtn.dispatch('click', { isTrusted: true });
        assert.strictEqual(receivedAccessibleConfirmed, true);
        assert.strictEqual(widget.getToken(), 'jwt-widget-ok');
        assert.strictEqual(compatInput.value, 'jwt-widget-ok');
        assert.strictEqual(onSuccessToken, 'jwt-widget-ok');
        assert.strictEqual(confirmBtn.style.display, 'none');

        widget.destroy();
        assert.strictEqual(container.children.length, 0);
    } finally {
        OpenSentinel.verify = prevVerify;
        if (prevDocument === undefined) delete global.document;
        else global.document = prevDocument;
        resetSensorState();
    }
});
