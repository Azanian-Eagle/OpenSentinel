import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const devServer = require('../scripts/dev_server.js');
const { OpenSentinelNodeClient } = require('../sdk/node/index.js');

function solvePow(prefix, difficulty) {
    const target = '0'.repeat(difficulty);
    for (let nonce = 0; nonce < 2000000; nonce++) {
        const hash = crypto.createHash('sha256').update(`${prefix}${nonce}`).digest('hex');
        if (hash.startsWith(target)) {
            return { prefix, nonce, hash };
        }
    }
    throw new Error('Failed to solve PoW');
}

function encryptAesGcm(plainText, sessionKeyHex) {
    const key = Buffer.from(sessionKeyHex, 'hex');
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    const ciphertext = Buffer.concat([cipher.update(plainText, 'utf8'), cipher.final()]);
    const tag = cipher.getAuthTag();
    return {
        iv: iv.toString('base64'),
        data: Buffer.concat([ciphertext, tag]).toString('base64')
    };
}

test('resolveSafeFilePath enforces strict directory confinement', () => {
    const base = path.join(ROOT, 'docs');
    assert.equal(devServer.resolveSafeFilePath(base, 'index.html'), path.join(base, 'index.html'));
    assert.equal(devServer.resolveSafeFilePath(base, 'assets/js/sensor.js'), path.join(base, 'assets', 'js', 'sensor.js'));
    assert.equal(devServer.resolveSafeFilePath(base, '../package.json'), null);
    assert.equal(devServer.resolveSafeFilePath(base, '%2e%2e/package.json'), null);
    assert.equal(devServer.resolveSafeFilePath(base, '../../etc/passwd'), null);
    assert.equal(devServer.resolveSafeFilePath(base, 'index.html\0.png'), null);
    assert.equal(devServer.resolveSafeFilePath(base, '%E0%A4%A'), null);
});

test('dev server serves static pages, rejects path traversal, and completes full cryptographic verification round-trip', async () => {
    const server = devServer.createServer();
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address();
    const baseUrl = `http://127.0.0.1:${port}`;

    try {
        // Static routes & redirects
        const rootRes = await fetch(`${baseUrl}/`);
        assert.equal(rootRes.status, 200);
        const rootHtml = await rootRes.text();
        assert.match(rootHtml, /OpenSentinel/);

        const demoRes = await fetch(`${baseUrl}/demo.html`);
        assert.equal(demoRes.status, 200);

        const clientRedirect = await fetch(`${baseUrl}/client`, { redirect: 'manual' });
        assert.equal(clientRedirect.status, 302);
        assert.equal(clientRedirect.headers.get('location'), '/client/');

        const clientRes = await fetch(`${baseUrl}/client/`);
        assert.equal(clientRes.status, 200);

        const sensorRes = await fetch(`${baseUrl}/src/sensor.js`);
        assert.equal(sensorRes.status, 200);

        // Raw path traversal attempt blocked with HTTP 403 (using http.request so client does not pre-normalize)
        const traversalStatus = await new Promise((resolve, reject) => {
            const req = http.request({ hostname: '127.0.0.1', port, path: '/%2e%2e/package.json', method: 'GET' }, (res) => {
                res.resume();
                resolve(res.statusCode);
            });
            req.on('error', reject);
            req.end();
        });
        assert.equal(traversalStatus, 403);

        // Health, readiness, JWKS, Privacy Pass directory
        const healthRes = await fetch(`${baseUrl}/healthz`);
        assert.equal(healthRes.status, 200);
        const healthBody = await healthRes.json();
        assert.equal(healthBody.status, 'ok');
        assert.equal(healthBody.version, '1.2.0');

        const readyRes = await fetch(`${baseUrl}/readyz`);
        assert.equal(readyRes.status, 200);

        const jwksRes = await fetch(`${baseUrl}/.well-known/jwks.json`);
        assert.equal(jwksRes.status, 200);
        const jwks = await jwksRes.json();
        assert.equal(jwks.keys.length, 1);
        assert.equal(jwks.keys[0].crv, 'Ed25519');

        const ppRes = await fetch(`${baseUrl}/.well-known/private-token-issuer-directory`);
        assert.equal(ppRes.status, 200);
        const pp = await ppRes.json();
        assert.ok(Array.isArray(pp['token-keys']) && pp['token-keys'].length === 1);

        // Full challenge -> AES-256-GCM + PoW -> /verify -> offline JWKS + /compat/siteverify
        const challengeRes = await fetch(`${baseUrl}/challenge?action=checkout&sitekey=demo-site`);
        assert.equal(challengeRes.status, 200);
        const challenge = await challengeRes.json();
        assert.ok(challenge.challenge_id && challenge.session_key);

        const pow = solvePow(challenge.challenge_id, challenge.difficulty);
        const rawPayload = {
            mouse_events: [
                [100, 120, 1000],
                [112, 134, 1022],
                [131, 142, 1049],
                [165, 137, 1085],
                [198, 155, 1130],
                [240, 178, 1188]
            ],
            touch_events: [],
            scroll_events: [[0, 1010], [80, 1060]],
            key_events: [
                ['AlphaNum', 1200],
                ['AlphaNum', 1315],
                ['AlphaNum', 1470],
                ['AlphaNum', 1580]
            ],
            key_dwell_ms: [78, 94, 65, 112],
            trusted_event_count: 12,
            untrusted_event_count: 0,
            time_to_first_interaction_ms: 420,
            webdriver_detected: false,
            has_touch_capability: false,
            accessible_confirmed: false,
            timestamp: Date.now(),
            pow,
            challenge_id: challenge.challenge_id,
            sitekey: 'demo-site',
            action: 'checkout'
        };

        const encrypted = encryptAesGcm(JSON.stringify(rawPayload), challenge.session_key);
        const verifyRes = await fetch(`${baseUrl}/verify`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                data: encrypted.data,
                iv: encrypted.iv,
                challenge_id: challenge.challenge_id,
                sitekey: 'demo-site',
                action: 'checkout'
            })
        });
        assert.equal(verifyRes.status, 200);
        const verdict = await verifyRes.json();
        assert.equal(verdict.passed, true);
        assert.equal(verdict.risk_tier, 'allow');
        assert.ok(typeof verdict.token === 'string' && verdict.token.split('.').length === 3);

        // Challenge replay must be rejected
        const replayChallengeRes = await fetch(`${baseUrl}/verify`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                data: encrypted.data,
                iv: encrypted.iv,
                challenge_id: challenge.challenge_id
            })
        });
        assert.equal(replayChallengeRes.status, 400);

        // Offline Ed25519 JWKS verification via @azanian-eagle/opensentinel-node SDK
        const nodeSdk = new OpenSentinelNodeClient({ endpoint: baseUrl });
        const offlineResult = await nodeSdk.verifyTokenOffline(verdict.token, { expectedAction: 'checkout' });
        assert.equal(offlineResult.valid, true);
        assert.equal(offlineResult.claims.action, 'checkout');

        // Online /compat/siteverify succeeds once and rejects duplicate redemption
        const sv1 = await fetch(`${baseUrl}/compat/siteverify`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ response: verdict.token, expected_action: 'checkout' })
        });
        assert.equal(sv1.status, 200);
        const sv1Body = await sv1.json();
        assert.equal(sv1Body.success, true);

        const sv2 = await fetch(`${baseUrl}/compat/siteverify`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ response: verdict.token, expected_action: 'checkout' })
        });
        const sv2Body = await sv2.json();
        assert.equal(sv2Body.success, false);
        assert.ok(sv2Body['error-codes'].includes('timeout-or-duplicate'));
    } finally {
        await new Promise((resolve) => server.close(resolve));
    }
});

test('all v1.2.0 polyglot release manifests, custom domain, and workflows are synchronised', () => {
    const expectedVersion = '1.2.0';

    const rootPkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
    assert.equal(rootPkg.version, expectedVersion);
    assert.ok(rootPkg.scripts.dev, 'package.json must define a dev script');
    assert.ok(rootPkg.scripts.start, 'package.json must define a start script');
    assert.ok(rootPkg.scripts.build, 'package.json must define a build script');

    const nodePkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'sdk/node/package.json'), 'utf8'));
    assert.equal(nodePkg.version, expectedVersion);

    const reactPkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'sdk/react/opensentinel-react/package.json'), 'utf8'));
    assert.equal(reactPkg.version, expectedVersion);

    const cargoToml = fs.readFileSync(path.join(ROOT, 'server/Cargo.toml'), 'utf8');
    assert.match(cargoToml, /^version = "1\.2\.0"$/m);

    const pyProject = fs.readFileSync(path.join(ROOT, 'sdk/python/pyproject.toml'), 'utf8');
    assert.match(pyProject, /^version = "1\.2\.0"$/m);

    const setupPy = fs.readFileSync(path.join(ROOT, 'sdk/python/setup.py'), 'utf8');
    assert.match(setupPy, /version="1\.2\.0"/);

    const pyInit = fs.readFileSync(path.join(ROOT, 'sdk/python/opensentinel/__init__.py'), 'utf8');
    assert.match(pyInit, /__version__ = "1\.2\.0"/);

    const chartYaml = fs.readFileSync(path.join(ROOT, 'k8s/helm/opensentinel/Chart.yaml'), 'utf8');
    assert.match(chartYaml, /^version: 1\.2\.0$/m);
    assert.match(chartYaml, /^appVersion: "1\.2\.0"$/m);

    const cname = fs.readFileSync(path.join(ROOT, 'docs/CNAME'), 'utf8').trim();
    assert.equal(cname, 'opensentinel.azanianeagle.co.za');

    const publishWorkflow = fs.readFileSync(path.join(ROOT, '.github/workflows/publish-sdks.yml'), 'utf8');
    assert.match(publishWorkflow, /sdk\/node/);
    assert.match(publishWorkflow, /v1\.2\.0/);

    const clientSensor = fs.readFileSync(path.join(ROOT, 'client/src/sensor.js'), 'utf8');
    const docsSensor = fs.readFileSync(path.join(ROOT, 'docs/assets/js/sensor.js'), 'utf8');
    assert.match(clientSensor, /OpenSentinel/);
    assert.match(docsSensor, /OpenSentinel/);
});

test('GitHub Actions workflows and Rust sources pass static CI hygiene guards', () => {
    const workflowDir = path.join(ROOT, '.github/workflows');
    const workflowFiles = fs.readdirSync(workflowDir).filter((f) => f.endsWith('.yml'));
    assert.ok(workflowFiles.length >= 6, 'expected all 6 GitHub workflows');

    for (const file of workflowFiles) {
        const content = fs.readFileSync(path.join(workflowDir, file), 'utf8');
        // Never use deprecated actions/checkout@v3
        assert.doesNotMatch(content, /actions\/checkout@v3/, `${file} uses deprecated actions/checkout@v3`);
        // Never run bare `npm ci` without guarding for missing package-lock.json
        if (/\bnpm ci\b/.test(content)) {
            assert.match(
                content,
                /if \[ -f package-lock\.json \]; then[\s\S]*npm ci[\s\S]*else[\s\S]*npm install/,
                `${file} runs npm ci without fallback when package-lock.json is absent`
            );
        }
        // Workspace root is '.', never misconfigure rust-cache with server -> target
        assert.doesNotMatch(
            content,
            /workspaces:\s*server\s*->\s*target/,
            `${file} has stale rust-cache workspaces mapping`
        );
    }

    const ciAudit = fs.readFileSync(path.join(workflowDir, 'ci-audit.yml'), 'utf8');
    assert.match(ciAudit, /cargo generate-lockfile/);
    assert.match(ciAudit, /cargo audit -f Cargo\.lock/);
    assert.doesNotMatch(ciAudit, /paths-ignore:/, 'ci-audit.yml must not skip required status checks via paths-ignore');

    const publishSdks = fs.readFileSync(path.join(workflowDir, 'publish-sdks.yml'), 'utf8');
    assert.match(publishSdks, /cargo publish --allow-dirty/);

    const releaseYml = fs.readFileSync(path.join(workflowDir, 'release.yml'), 'utf8');
    assert.match(releaseYml, /startsWith\(github\.ref, 'refs\/tags\/'\)/);
    assert.match(releaseYml, /dtolnay\/rust-toolchain@stable/, 'release.yml plan job must install Rust toolchain');

    const settingsYml = fs.readFileSync(path.join(ROOT, '.github/settings.yml'), 'utf8');
    assert.match(settingsYml, /allow_merge_commit:\s*true/);
    assert.match(settingsYml, /require_signed_commits:\s*false/);

    const demoHtml = fs.readFileSync(path.join(ROOT, 'docs/demo.html'), 'utf8');
    assert.match(demoHtml, /trustedEventCount/);
    assert.match(demoHtml, /untrustedEventCount/);

    // Rust static guards: no nonexistent ed25519-dalek VerifyingKey::try_from or deprecated aes_gcm from_slice
    const rustDir = path.join(ROOT, 'server/src');
    const rustFiles = fs.readdirSync(rustDir).filter((f) => f.endsWith('.rs'));
    for (const file of rustFiles) {
        const src = fs.readFileSync(path.join(rustDir, file), 'utf8');
        assert.doesNotMatch(
            src,
            /VerifyingKey::try_from\(/,
            `${file} uses nonexistent VerifyingKey::try_from`
        );
        assert.doesNotMatch(
            src,
            /aes_gcm::Key::<Aes256Gcm>::from_slice\(/,
            `${file} uses deprecated generic-array from_slice`
        );
        assert.doesNotMatch(
            src,
            /Nonce::from_slice\(/,
            `${file} uses deprecated Nonce::from_slice`
        );
    }

    // Playwright integration test must isolate human context from WebDriver flag
    const e2ePy = fs.readFileSync(path.join(ROOT, 'tests/integration_tests.py'), 'utf8');
    assert.match(e2ePy, /human_context\.add_init_script/);
    assert.match(e2ePy, /navigator, 'webdriver'/);
});

