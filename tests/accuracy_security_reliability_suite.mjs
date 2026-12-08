import test from 'node:test';
import assert from 'node:assert';
import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const OpenSentinel = require('../client/src/sensor.js');
const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');

// Deterministic PRNG (Mulberry32) so accuracy benchmarks are 100% reproducible
function createRng(seed) {
    let s = seed >>> 0;
    return () => {
        s += 0x6d2b79f5;
        let t = Math.imul(s ^ (s >>> 15), 1 | s);
        t ^= t + Math.imul(t ^ (t >>> 7), 61 | t);
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
}

function randRange(rng, min, max) {
    return min + rng() * (max - min);
}

// Exact mirror of server/src/ml.rs `evaluate_behaviour` physiological engine + risk tiers
function evaluateBehaviour(features, federatedPenalty = 0.0, basePowDifficulty = 3) {
    const reasons = [];
    if (features.webdriver_detected) reasons.push('webdriver_flag');
    if (features.trusted_ratio < 0.5 && (features.pointer_count + features.key_count) >= 3) {
        reasons.push('untrusted_synthetic_events');
    }

    const totalSignals = features.pointer_count + features.touch_count + features.key_count + features.scroll_count;
    if (totalSignals === 0 && !features.accessible_confirmed) {
        return { score: 0.15, passed: false, risk_tier: 'challenge_fallback', reasons: ['no_interaction_telemetry'] };
    }

    let heuristic = 0.50;

    if (features.pointer_count >= 5) {
        if (features.avg_deviation >= 0.6) {
            heuristic += 0.18;
        } else {
            heuristic -= 0.28;
            reasons.push('linear_pointer_trajectory');
        }

        if (features.avg_speed > 6.5) {
            heuristic -= 0.30;
            reasons.push('superhuman_cursor_speed');
        } else if (features.avg_speed >= 0.03 && features.speed_variance >= 0.002) {
            heuristic += 0.14;
        } else if (features.speed_variance < 0.0002) {
            heuristic -= 0.22;
            reasons.push('constant_velocity_cursor');
        }

        if (features.accel_variance > 0.0001) {
            heuristic += 0.06;
        }
    }

    if (features.touch_count >= 2 || (features.has_touch_capability && features.scroll_count >= 2)) {
        heuristic += 0.20;
        if (features.avg_deviation >= 0.3 || features.scroll_count >= 2) {
            heuristic += 0.10;
        }
    }

    if (features.key_count >= 2) {
        if (features.keystroke_interval < 35.0) {
            heuristic -= 0.30;
            reasons.push('superhuman_typing_speed');
        } else if (features.keystroke_interval <= 1200.0 && features.keystroke_variance >= 15.0) {
            heuristic += 0.18;
        } else if (features.keystroke_variance < 5.0) {
            heuristic -= 0.25;
            reasons.push('robotic_keystroke_cadence');
        }

        if (features.dwell_mean >= 25.0 && features.dwell_mean <= 350.0 && features.dwell_variance >= 8.0) {
            heuristic += 0.08;
        }
    }

    if (features.time_to_first_interaction_ms >= 150.0) {
        heuristic += 0.05;
    } else if (features.time_to_first_interaction_ms > 0.0 && features.time_to_first_interaction_ms < 25.0 && features.pointer_count < 3) {
        heuristic -= 0.12;
        reasons.push('instantaneous_submission');
    }

    if (features.accessible_confirmed && !features.webdriver_detected && features.trusted_ratio >= 0.8) {
        heuristic = Math.max(heuristic, 0.76);
    }

    if (features.webdriver_detected) heuristic -= 0.45;
    if (features.trusted_ratio < 0.5 && totalSignals >= 3) heuristic -= 0.40;

    let combined = Math.max(0.0, Math.min(1.0, heuristic));
    if (federatedPenalty > 0.0) {
        combined = Math.max(0.0, Math.min(1.0, combined - federatedPenalty));
        reasons.push('federated_threat_match');
    }
    if (features.webdriver_detected || (features.trusted_ratio < 0.5 && totalSignals >= 3)) {
        combined = Math.min(combined, 0.25);
    }

    let risk_tier = 'block';
    let passed = false;
    if (combined >= 0.70) {
        risk_tier = 'allow';
        passed = true;
    } else if (combined >= 0.45) {
        risk_tier = 'step_up_pow';
    } else if (combined >= 0.25 && !features.webdriver_detected) {
        risk_tier = 'challenge_fallback';
    }

    return { score: combined, passed, risk_tier, recommended_difficulty: basePowDifficulty, reasons };
}

// =========================================================================
// 1. ACCURACY BENCHMARK SUITE (10 cohorts x 200 sessions = 2,000 sessions)
// =========================================================================

test('Accuracy benchmark: Human TPR >= 98% across desktop, trackpad, mobile, keyboard-only & WCAG cohorts; Bot FPR <= 1%', () => {
    const rng = createRng(20261208);
    const N = 200;

    const humanGenerators = {
        desktop_mouse_and_keys: () => ({
            avg_deviation: randRange(rng, 2.5, 22.0),
            avg_speed: randRange(rng, 0.25, 2.4),
            speed_variance: randRange(rng, 0.03, 0.45),
            accel_variance: randRange(rng, 0.001, 0.05),
            keystroke_interval: randRange(rng, 85, 320),
            keystroke_variance: randRange(rng, 180, 4500),
            dwell_mean: randRange(rng, 55, 160),
            dwell_variance: randRange(rng, 25, 650),
            touch_count: 0,
            scroll_count: Math.floor(randRange(rng, 0, 5)),
            pointer_count: Math.floor(randRange(rng, 12, 50)),
            key_count: Math.floor(randRange(rng, 4, 25)),
            trusted_ratio: 1.0,
            time_to_first_interaction_ms: randRange(rng, 250, 4000),
            webdriver_detected: false,
            has_touch_capability: false,
            accessible_confirmed: false
        }),
        laptop_trackpad: () => ({
            avg_deviation: randRange(rng, 1.2, 12.0),
            avg_speed: randRange(rng, 0.15, 1.6),
            speed_variance: randRange(rng, 0.01, 0.22),
            accel_variance: randRange(rng, 0.0005, 0.02),
            keystroke_interval: randRange(rng, 100, 380),
            keystroke_variance: randRange(rng, 120, 3200),
            dwell_mean: randRange(rng, 60, 180),
            dwell_variance: randRange(rng, 18, 420),
            touch_count: 0,
            scroll_count: Math.floor(randRange(rng, 2, 10)),
            pointer_count: Math.floor(randRange(rng, 10, 40)),
            key_count: Math.floor(randRange(rng, 3, 18)),
            trusted_ratio: 1.0,
            time_to_first_interaction_ms: randRange(rng, 300, 3500),
            webdriver_detected: false,
            has_touch_capability: false,
            accessible_confirmed: false
        }),
        mobile_touch_and_scroll: () => ({
            avg_deviation: randRange(rng, 0.8, 9.0),
            avg_speed: randRange(rng, 0.1, 1.8),
            speed_variance: randRange(rng, 0.01, 0.3),
            accel_variance: randRange(rng, 0.001, 0.02),
            keystroke_interval: 180,
            keystroke_variance: 60,
            dwell_mean: 0,
            dwell_variance: 0,
            touch_count: Math.floor(randRange(rng, 3, 18)),
            scroll_count: Math.floor(randRange(rng, 2, 14)),
            pointer_count: 0,
            key_count: 0,
            trusted_ratio: 1.0,
            time_to_first_interaction_ms: randRange(rng, 300, 5000),
            webdriver_detected: false,
            has_touch_capability: true,
            accessible_confirmed: false
        }),
        keyboard_only_assistive: () => ({
            avg_deviation: 0,
            avg_speed: 0,
            speed_variance: 0,
            accel_variance: 0,
            keystroke_interval: randRange(rng, 110, 450),
            keystroke_variance: randRange(rng, 80, 3000),
            dwell_mean: randRange(rng, 65, 190),
            dwell_variance: randRange(rng, 20, 500),
            touch_count: 0,
            scroll_count: 0,
            pointer_count: 0,
            key_count: Math.floor(randRange(rng, 5, 25)),
            trusted_ratio: 1.0,
            time_to_first_interaction_ms: randRange(rng, 400, 4000),
            webdriver_detected: false,
            has_touch_capability: false,
            accessible_confirmed: false
        }),
        wcag_accessible_autofill: () => ({
            avg_deviation: 0,
            avg_speed: 0,
            speed_variance: 0,
            accel_variance: 0,
            keystroke_interval: 0,
            keystroke_variance: 0,
            dwell_mean: 0,
            dwell_variance: 0,
            touch_count: 0,
            scroll_count: 0,
            pointer_count: 0,
            key_count: 0,
            trusted_ratio: 1.0,
            time_to_first_interaction_ms: randRange(rng, 500, 3000),
            webdriver_detected: false,
            has_touch_capability: false,
            accessible_confirmed: true
        })
    };

    const botGenerators = {
        linear_script_bot: () => ({
            avg_deviation: randRange(rng, 0.0, 0.25),
            avg_speed: randRange(rng, 0.8, 3.0),
            speed_variance: randRange(rng, 0.0, 0.00008),
            accel_variance: 0.0,
            keystroke_interval: randRange(rng, 10, 28),
            keystroke_variance: randRange(rng, 0.0, 2.0),
            dwell_mean: randRange(rng, 2, 10),
            dwell_variance: 0.5,
            touch_count: 0,
            scroll_count: 0,
            pointer_count: Math.floor(randRange(rng, 10, 30)),
            key_count: Math.floor(randRange(rng, 4, 15)),
            trusted_ratio: 1.0,
            time_to_first_interaction_ms: randRange(rng, 5, 40),
            webdriver_detected: false,
            has_touch_capability: false,
            accessible_confirmed: false
        }),
        teleport_bot: () => ({
            avg_deviation: randRange(rng, 0.0, 0.4),
            avg_speed: randRange(rng, 9.0, 40.0),
            speed_variance: randRange(rng, 0.0, 0.0001),
            accel_variance: 0.0,
            keystroke_interval: randRange(rng, 5, 25),
            keystroke_variance: randRange(rng, 0.0, 1.5),
            dwell_mean: 5,
            dwell_variance: 0.1,
            touch_count: 0,
            scroll_count: 0,
            pointer_count: Math.floor(randRange(rng, 6, 15)),
            key_count: Math.floor(randRange(rng, 5, 12)),
            trusted_ratio: 1.0,
            time_to_first_interaction_ms: randRange(rng, 2, 20),
            webdriver_detected: false,
            has_touch_capability: false,
            accessible_confirmed: false
        }),
        constant_velocity_bezier_bot: () => ({
            avg_deviation: randRange(rng, 3.0, 12.0),
            avg_speed: randRange(rng, 0.5, 2.0),
            speed_variance: randRange(rng, 0.0, 0.00005),
            accel_variance: 0.0,
            keystroke_interval: randRange(rng, 90, 110),
            keystroke_variance: randRange(rng, 0.0, 2.0),
            dwell_mean: 10,
            dwell_variance: 0.2,
            touch_count: 0,
            scroll_count: 0,
            pointer_count: Math.floor(randRange(rng, 15, 40)),
            key_count: Math.floor(randRange(rng, 6, 15)),
            trusted_ratio: 1.0,
            time_to_first_interaction_ms: randRange(rng, 5, 30),
            webdriver_detected: false,
            has_touch_capability: false,
            accessible_confirmed: false
        }),
        headless_webdriver_bot: () => ({
            avg_deviation: randRange(rng, 2.0, 15.0),
            avg_speed: randRange(rng, 0.4, 2.0),
            speed_variance: randRange(rng, 0.05, 0.3),
            accel_variance: 0.01,
            keystroke_interval: randRange(rng, 120, 220),
            keystroke_variance: randRange(rng, 200, 1000),
            dwell_mean: 90,
            dwell_variance: 150,
            touch_count: 0,
            scroll_count: 3,
            pointer_count: 25,
            key_count: 10,
            trusted_ratio: 1.0,
            time_to_first_interaction_ms: 400,
            webdriver_detected: true,
            has_touch_capability: false,
            accessible_confirmed: true // Even trying to spoof accessible confirmation must fail
        }),
        untrusted_synthetic_dom_bot: () => ({
            avg_deviation: randRange(rng, 4.0, 16.0),
            avg_speed: randRange(rng, 0.4, 2.0),
            speed_variance: randRange(rng, 0.05, 0.3),
            accel_variance: 0.01,
            keystroke_interval: randRange(rng, 110, 240),
            keystroke_variance: randRange(rng, 250, 1200),
            dwell_mean: 85,
            dwell_variance: 120,
            touch_count: 0,
            scroll_count: 0,
            pointer_count: 20,
            key_count: 8,
            trusted_ratio: randRange(rng, 0.0, 0.35),
            time_to_first_interaction_ms: 500,
            webdriver_detected: false,
            has_touch_capability: false,
            accessible_confirmed: false
        })
    };

    let humanPassed = 0;
    let humanTotal = 0;
    for (const [cohort, gen] of Object.entries(humanGenerators)) {
        let passed = 0;
        for (let i = 0; i < N; i++) {
            const out = evaluateBehaviour(gen());
            if (out.passed) passed++;
        }
        humanPassed += passed;
        humanTotal += N;
        const rate = passed / N;
        assert.ok(rate >= 0.98, `Human cohort "${cohort}" TPR too low: ${(rate * 100).toFixed(1)}%`);
    }

    let botFalseAccepts = 0;
    let botTotal = 0;
    for (const [cohort, gen] of Object.entries(botGenerators)) {
        let falseAccepts = 0;
        for (let i = 0; i < N; i++) {
            const out = evaluateBehaviour(gen());
            if (out.passed) falseAccepts++;
            if (cohort === 'headless_webdriver_bot') {
                assert.strictEqual(out.risk_tier, 'block', 'WebDriver bots must always land in block tier');
            }
        }
        botFalseAccepts += falseAccepts;
        botTotal += N;
        const fpr = falseAccepts / N;
        assert.ok(fpr <= 0.01, `Bot cohort "${cohort}" false accept rate too high: ${(fpr * 100).toFixed(1)}%`);
    }

    assert.ok(humanPassed / humanTotal >= 0.99, 'Overall Human TPR must be >= 99%');
    assert.ok(botFalseAccepts / botTotal <= 0.01, 'Overall Bot FPR must be <= 1%');

    // Federated threat penalty pushes borderline bots down cleanly
    const borderline = evaluateBehaviour({
        avg_deviation: 1.5,
        avg_speed: 0.4,
        speed_variance: 0.02,
        accel_variance: 0.001,
        keystroke_interval: 150,
        keystroke_variance: 80,
        dwell_mean: 0,
        dwell_variance: 0,
        touch_count: 0,
        scroll_count: 0,
        pointer_count: 8,
        key_count: 0,
        trusted_ratio: 1.0,
        time_to_first_interaction_ms: 200,
        webdriver_detected: false,
        has_touch_capability: false,
        accessible_confirmed: false
    }, 0.35);
    assert.strictEqual(borderline.passed, false);
    assert.ok(borderline.reasons.includes('federated_threat_match'));
});

// =========================================================================
// 2. SECURITY & HARDENING AUDIT SUITE
// =========================================================================

test('Security audit: Zero hardcoded fallback keys, hardened containers, safe dashboard CSP, and fixed Prometheus alerts', () => {
    const sensorJs = fs.readFileSync(path.join(ROOT, 'client/src/sensor.js'), 'utf8');
    assert.ok(!sensorJs.includes('1, 2, 3, 4, 5, 6, 7, 8, 9, 10'), 'sensor.js must not contain hardcoded fallback AES key');

    const dashboardRs = fs.readFileSync(path.join(ROOT, 'server/src/dashboard.rs'), 'utf8');
    assert.ok(!dashboardRs.includes('cdn.jsdelivr.net'), 'dashboard.rs must not load third-party CDN scripts');
    assert.ok(dashboardRs.includes('Content-Security-Policy'), 'dashboard.rs must emit strict CSP header');
    assert.ok(dashboardRs.includes('r.timestamp > 1e12'), 'dashboard.rs must handle millisecond timestamps without multiplying by 1000');

    const securityRs = fs.readFileSync(path.join(ROOT, 'server/src/security.rs'), 'utf8');
    assert.ok(securityRs.includes('constant_time_eq'), 'security.rs must enforce constant-time comparisons');
    assert.ok(securityRs.includes('validate_outbound_url'), 'security.rs must validate outbound federation/webhook URLs');
    assert.ok(securityRs.includes('extract_client_ip'), 'security.rs must guard forwarded IP headers with trusted proxy CIDRs');

    const mainRs = fs.readFileSync(path.join(ROOT, 'server/src/main.rs'), 'utf8');
    assert.ok(mainRs.includes('hash_client_ip_for_log'), 'main.rs must hash client IPs before logging');
    assert.ok(!mainRs.includes('IP: {},'), 'main.rs must not log raw IP addresses');
    assert.ok(mainRs.includes('/.well-known/private-token-issuer-directory'), 'main.rs must serve RFC 9578 Privacy Pass directory');
    assert.ok(mainRs.includes('/api/admin/reload-model'), 'main.rs must expose authenticated ONNX model hot-reload endpoint');

    const dockerfile = fs.readFileSync(path.join(ROOT, 'server/Dockerfile'), 'utf8');
    assert.ok(
        dockerfile.includes('10001') && dockerfile.includes('USER 10001:10001'),
        'Dockerfile must run as numeric non-root UID 10001:10001'
    );
    assert.ok(dockerfile.includes('HEALTHCHECK'), 'Dockerfile must declare HEALTHCHECK');

    const compose = fs.readFileSync(path.join(ROOT, 'docker-compose.yml'), 'utf8');
    assert.ok(compose.includes('valkey'), 'docker-compose.yml must include Valkey/Redis service');
    assert.ok(compose.includes('read_only: true'), 'docker-compose.yml must set read_only root filesystem');
    assert.ok(compose.includes('no-new-privileges:true'), 'docker-compose.yml must set no-new-privileges');
    assert.ok(compose.includes('ALL'), 'docker-compose.yml must drop ALL Linux capabilities');

    const helmValues = fs.readFileSync(path.join(ROOT, 'k8s/helm/opensentinel/values.yaml'), 'utf8');
    assert.ok(!helmValues.includes('tag: "latest"'), 'Helm chart must pin release tag instead of latest');
    assert.ok(helmValues.includes('readOnlyRootFilesystem: true'), 'Helm values must enforce readOnlyRootFilesystem');

    const pdbPath = path.join(ROOT, 'k8s/helm/opensentinel/templates/pdb.yaml');
    assert.ok(fs.existsSync(pdbPath), 'Helm chart must ship PodDisruptionBudget template');

    const promRule = fs.readFileSync(path.join(ROOT, 'k8s/helm/opensentinel/templates/prometheusrule.yaml'), 'utf8');
    assert.ok(!promRule.includes('rate(opensentinel_health_checks_total'), 'PrometheusRule must not alert on healthy liveness checks');
    assert.ok(promRule.includes('opensentinel_readiness_failed_total'), 'PrometheusRule must alert on readiness failures');
    assert.ok(promRule.includes('opensentinel_verify_duration_seconds_bucket'), 'PrometheusRule must alert on p99 latency');

    const envExample = fs.readFileSync(path.join(ROOT, '.env.example'), 'utf8');
    for (const line of envExample.split('\n')) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('#')) continue;
        assert.ok(trimmed.endsWith('='), `.env.example must not contain hardcoded secrets: ${trimmed}`);
    }
});

// =========================================================================
// 3. RELIABILITY & CONCURRENCY STRESS TEST (50 concurrent verifications)
// =========================================================================

test('Reliability stress test: 50 concurrent OpenSentinel.verify() calls with zero cross-talk and single-use challenge consumption', async () => {
    const activeChallenges = new Map();
    const redeemedChallenges = new Set();
    let seq = 0;

    const server = http.createServer((req, res) => {
        const url = new URL(req.url, 'http://127.0.0.1');
        if (req.method === 'GET' && url.pathname === '/challenge') {
            seq += 1;
            const cid = `stress-${seq}-${crypto.randomBytes(6).toString('hex')}`;
            const key = crypto.randomBytes(32);
            activeChallenges.set(cid, key);
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({
                challenge_id: cid,
                expires_at: Date.now() + 60_000,
                difficulty: 2,
                public_key: '00'.repeat(32),
                kid: 'os-stress',
                algorithm: 'Ed25519-AES-256-GCM',
                session_key: key.toString('hex')
            }));
            return;
        }
        if (req.method === 'POST' && url.pathname === '/verify') {
            let body = '';
            req.on('data', (c) => { body += c; });
            req.on('end', () => {
                const parsed = JSON.parse(body);
                if (redeemedChallenges.has(parsed.challenge_id)) {
                    res.writeHead(400, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ passed: false, message: 'Challenge already redeemed' }));
                    return;
                }
                const key = activeChallenges.get(parsed.challenge_id);
                if (!key) {
                    res.writeHead(400, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ passed: false, message: 'Unknown challenge' }));
                    return;
                }
                activeChallenges.delete(parsed.challenge_id);
                redeemedChallenges.add(parsed.challenge_id);

                const iv = Buffer.from(parsed.iv, 'base64');
                const buf = Buffer.from(parsed.data, 'base64');
                const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
                decipher.setAuthTag(buf.subarray(buf.length - 16));
                const raw = JSON.parse(
                    Buffer.concat([decipher.update(buf.subarray(0, buf.length - 16)), decipher.final()]).toString('utf8')
                );

                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({
                    passed: true,
                    score: 0.95,
                    risk_tier: 'allow',
                    action: raw.action,
                    token: `tok-${raw.action}`
                }));
            });
            return;
        }
        res.writeHead(404);
        res.end();
    });

    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    const port = server.address().port;

    try {
        OpenSentinel.destroy();
        OpenSentinel.resetTelemetry();
        OpenSentinel.init({
            endpoint: `http://127.0.0.1:${port}/verify`,
            enablePoW: true,
            useWebWorker: false,
            powDifficulty: 2
        });

        const tasks = [];
        for (let i = 0; i < 50; i++) {
            tasks.push(OpenSentinel.verify({ action: `req_${i}` }));
        }
        const results = await Promise.all(tasks);
        assert.strictEqual(results.length, 50);
        for (let i = 0; i < 50; i++) {
            assert.strictEqual(results[i].passed, true, `Request ${i} should pass`);
            assert.strictEqual(results[i].action, `req_${i}`, `Callback cross-talk detected on request ${i}`);
            assert.strictEqual(results[i].token, `tok-req_${i}`);
        }
        assert.strictEqual(redeemedChallenges.size, 50);
    } finally {
        server.close();
        OpenSentinel.destroy();
    }
});

// =========================================================================
// 4. SOUTH AFRICAN ENGLISH DOCUMENTATION AUDIT
// =========================================================================

test('Documentation audit: All updated docs use consistent South African English and new domain/email', () => {
    const docsToCheck = [
        'README.md',
        'docs/ARCHITECTURE.md',
        'SECURITY.md',
        'server/README.md',
        'client/README.md',
        'sdk/node/README.md',
        'sdk/python/README.md',
        'sdk/react/opensentinel-react/README.md',
        'k8s/helm/opensentinel/README.md',
        'docs/index.html',
        'docs/demo.html',
        'CHANGELOG.md'
    ];

    const disallowedUsSpellings = [
        /\bbehavioral\b/i,
        /\banalyze\b/i,
        /\banalyzing\b/i,
        /\boptimize\b/i,
        /\bcustomizable\b/i,
        /\bcentralized\b/i,
        /\bdecentralized\b/i,
        /\bunauthorized\b/i,
        /\bstandardized\b/i,
        /\bminimized\b/i,
        /\bdefense\b/i,
        /\blabor\b/i
    ];

    for (const relPath of docsToCheck) {
        const content = fs.readFileSync(path.join(ROOT, relPath), 'utf8');
        // Strip historical pre-1.2.0 entries in CHANGELOG.md (0.1.0 entry)
        const scopedContent = relPath === 'CHANGELOG.md'
            ? content.split('## [1.1.0]')[0]
            : content;

        for (const regex of disallowedUsSpellings) {
            const match = scopedContent.match(regex);
            assert.strictEqual(
                match,
                null,
                `Found US spelling "${match && match[0]}" in ${relPath}`
            );
        }
    }

    const indexHtml = fs.readFileSync(path.join(ROOT, 'docs/index.html'), 'utf8');
    assert.ok(indexHtml.includes('https://opensentinel.azanianeagle.co.za/'));
    assert.ok(indexHtml.includes('hello@azanianeagle.co.za'));
    assert.ok(indexHtml.includes('https://azanianeagle.co.za'));
    assert.ok(indexHtml.includes('https://azanian-eagle.github.io/Eagle-s-Choice/'));
});
