#!/usr/bin/env node
'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const ROOT_DIR = path.resolve(__dirname, '..');
const DOCS_DIR = path.join(ROOT_DIR, 'docs');
const CLIENT_DIR = path.join(ROOT_DIR, 'client');
const MAX_BODY_BYTES = 256 * 1024;
const CHALLENGE_TTL_MS = 90 * 1000;
const TOKEN_TTL_SECONDS = 300;
const MAX_STORE_ENTRIES = 10000;

const MIME_TYPES = {
    '.html': 'text/html; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.js': 'application/javascript; charset=utf-8',
    '.mjs': 'application/javascript; charset=utf-8',
    '.json': 'application/json; charset=utf-8',
    '.png': 'image/png',
    '.jpg': 'image/jpeg',
    '.jpeg': 'image/jpeg',
    '.svg': 'image/svg+xml',
    '.ico': 'image/x-icon',
    '.webp': 'image/webp',
    '.txt': 'text/plain; charset=utf-8',
    '.xml': 'application/xml; charset=utf-8',
    '.woff2': 'font/woff2'
};

function base64UrlEncode(input) {
    const buf = Buffer.isBuffer(input) ? input : Buffer.from(input);
    return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function base64UrlDecode(str) {
    const normalized = String(str).replace(/-/g, '+').replace(/_/g, '/');
    const pad = normalized.length % 4 === 0 ? '' : '='.repeat(4 - (normalized.length % 4));
    return Buffer.from(normalized + pad, 'base64');
}

function resolveSafeFilePath(baseDir, rawRelativePath) {
    if (typeof rawRelativePath !== 'string' || rawRelativePath.includes('\0')) {
        return null;
    }
    let decoded;
    try {
        decoded = decodeURIComponent(rawRelativePath);
    } catch (_) {
        return null;
    }
    if (decoded.includes('\0')) {
        return null;
    }
    const cleaned = decoded.replace(/^\/+/, '');
    const normalizedBase = path.resolve(baseDir);
    const candidate = path.resolve(normalizedBase, cleaned);
    if (candidate !== normalizedBase && !candidate.startsWith(normalizedBase + path.sep)) {
        return null;
    }
    return candidate;
}

function extractFeatures(payload) {
    const mouse = Array.isArray(payload.mouse_events) ? payload.mouse_events : [];
    const touch = Array.isArray(payload.touch_events) ? payload.touch_events : [];
    const scroll = Array.isArray(payload.scroll_events) ? payload.scroll_events : [];
    const keys = Array.isArray(payload.key_events) ? payload.key_events : [];
    const dwells = Array.isArray(payload.key_dwell_ms) ? payload.key_dwell_ms : [];
    const pointer = mouse.length >= touch.length ? mouse : touch;

    let avgDeviation = 0;
    let avgSpeed = 0;
    let speedVariance = 0;
    let accelVariance = 0;

    if (pointer.length >= 3) {
        const start = pointer[0];
        const end = pointer[pointer.length - 1];
        const a = Number(start[1]) - Number(end[1]);
        const b = Number(end[0]) - Number(start[0]);
        const c = Number(start[0]) * Number(end[1]) - Number(end[0]) * Number(start[1]);
        const denom = Math.hypot(a, b);
        if (denom >= 1.0) {
            let sumDev = 0;
            for (const pt of pointer) {
                sumDev += Math.abs(a * Number(pt[0]) + b * Number(pt[1]) + c) / denom;
            }
            avgDeviation = sumDev / pointer.length;
        }

        const speeds = [];
        const dts = [];
        for (let i = 0; i < pointer.length - 1; i++) {
            const dx = Number(pointer[i + 1][0]) - Number(pointer[i][0]);
            const dy = Number(pointer[i + 1][1]) - Number(pointer[i][1]);
            const dt = Number(pointer[i + 1][2]) - Number(pointer[i][2]);
            if (dt > 0) {
                speeds.push(Math.hypot(dx, dy) / dt);
                dts.push(dt);
            }
        }
        if (speeds.length > 0) {
            avgSpeed = speeds.reduce((s, v) => s + v, 0) / speeds.length;
            speedVariance = speeds.reduce((s, v) => s + (v - avgSpeed) ** 2, 0) / speeds.length;
            if (speeds.length >= 2) {
                const accels = [];
                for (let i = 0; i < speeds.length - 1; i++) {
                    accels.push((speeds[i + 1] - speeds[i]) / Math.max(1, dts[i + 1]));
                }
                const meanA = accels.reduce((s, v) => s + v, 0) / accels.length;
                accelVariance = accels.reduce((s, v) => s + (v - meanA) ** 2, 0) / accels.length;
            }
        }
    }

    let keystrokeInterval = 0;
    let keystrokeVariance = 0;
    if (keys.length >= 2) {
        const intervals = [];
        for (let i = 0; i < keys.length - 1; i++) {
            const dt = Number(keys[i + 1][1]) - Number(keys[i][1]);
            if (dt >= 0) intervals.push(dt);
        }
        if (intervals.length > 0) {
            keystrokeInterval = intervals.reduce((s, v) => s + v, 0) / intervals.length;
            keystrokeVariance = intervals.reduce((s, v) => s + (v - keystrokeInterval) ** 2, 0) / intervals.length;
        }
    }

    let dwellMean = 0;
    let dwellVariance = 0;
    if (dwells.length > 0) {
        const cleanDwells = dwells.map(Number).filter((v) => Number.isFinite(v) && v >= 0);
        if (cleanDwells.length > 0) {
            dwellMean = cleanDwells.reduce((s, v) => s + v, 0) / cleanDwells.length;
            dwellVariance = cleanDwells.reduce((s, v) => s + (v - dwellMean) ** 2, 0) / cleanDwells.length;
        }
    }

    const trusted = Number(payload.trusted_event_count || 0);
    const untrusted = Number(payload.untrusted_event_count || 0);
    const trustedRatio = trusted + untrusted > 0 ? trusted / (trusted + untrusted) : 1.0;

    return {
        pointer_count: pointer.length,
        touch_count: touch.length,
        scroll_count: scroll.length,
        key_count: keys.length,
        avg_deviation: avgDeviation,
        avg_speed: avgSpeed,
        speed_variance: speedVariance,
        accel_variance: accelVariance,
        keystroke_interval: keystrokeInterval,
        keystroke_variance: keystrokeVariance,
        dwell_mean: dwellMean,
        dwell_variance: dwellVariance,
        time_to_first_interaction_ms: Number(payload.time_to_first_interaction_ms || 0),
        webdriver_detected: Boolean(payload.webdriver_detected),
        has_touch_capability: Boolean(payload.has_touch_capability),
        accessible_confirmed: Boolean(payload.accessible_confirmed),
        trusted_ratio: trustedRatio
    };
}

function evaluateBehaviour(features) {
    const reasons = [];
    if (features.webdriver_detected) reasons.push('webdriver_flag');
    if (features.trusted_ratio < 0.5 && features.pointer_count + features.key_count >= 3) {
        reasons.push('untrusted_synthetic_events');
    }

    const totalSignals = features.pointer_count + features.touch_count + features.key_count + features.scroll_count;
    if (totalSignals === 0 && !features.accessible_confirmed) {
        return {
            score: 0.15,
            passed: false,
            risk_tier: 'challenge_fallback',
            reasons: ['no_interaction_telemetry'],
            message: 'Insufficient interaction telemetry. Accessible confirmation or additional interaction requested.'
        };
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
    } else if (
        features.time_to_first_interaction_ms > 0.0 &&
        features.time_to_first_interaction_ms < 25.0 &&
        features.pointer_count < 3
    ) {
        heuristic -= 0.12;
        reasons.push('instantaneous_submission');
    }

    if (features.accessible_confirmed && !features.webdriver_detected && features.trusted_ratio >= 0.8) {
        heuristic = Math.max(heuristic, 0.76);
    }

    if (features.webdriver_detected) heuristic -= 0.45;
    if (features.trusted_ratio < 0.5 && totalSignals >= 3) heuristic -= 0.40;

    let combined = Math.max(0.0, Math.min(1.0, heuristic));
    if (features.webdriver_detected || (features.trusted_ratio < 0.5 && totalSignals >= 3)) {
        combined = Math.min(combined, 0.25);
    }

    let risk_tier = 'block';
    let passed = false;
    let message = 'Verification failed. Automated behavioural pattern detected.';
    if (combined >= 0.70) {
        risk_tier = 'allow';
        passed = true;
        message = 'Verification successful. Human behavioural pattern confirmed.';
    } else if (combined >= 0.45) {
        risk_tier = 'step_up_pow';
        message = 'Borderline behaviour detected. Adaptive proof-of-work step-up requested.';
    } else if (combined >= 0.25 && !features.webdriver_detected) {
        risk_tier = 'challenge_fallback';
        message = 'Additional accessible confirmation requested.';
    }

    return { score: Number(combined.toFixed(4)), passed, risk_tier, reasons, message };
}

function verifyPow(pow, expectedPrefix, requiredDifficulty) {
    if (!pow || typeof pow !== 'object') return false;
    if (typeof pow.prefix !== 'string' || pow.prefix !== expectedPrefix) return false;
    if (typeof pow.nonce !== 'number' || !Number.isInteger(pow.nonce) || pow.nonce < 0) return false;
    const digest = crypto.createHash('sha256').update(`${pow.prefix}${pow.nonce}`).digest('hex');
    const target = '0'.repeat(requiredDifficulty);
    return digest.startsWith(target) && (!pow.hash || pow.hash === digest);
}

function decryptAesGcm(dataB64, ivB64, sessionKeyHex) {
    const key = Buffer.from(sessionKeyHex, 'hex');
    const iv = Buffer.from(ivB64, 'base64');
    const combined = Buffer.from(dataB64, 'base64');
    if (iv.length !== 12 || combined.length < 16) {
        throw new Error('Malformed encrypted payload');
    }
    const authTag = combined.subarray(combined.length - 16);
    const ciphertext = combined.subarray(0, combined.length - 16);
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(authTag);
    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return plaintext.toString('utf8');
}

function readJsonBody(req) {
    return new Promise((resolve, reject) => {
        const chunks = [];
        let size = 0;
        let finished = false;
        req.on('data', (chunk) => {
            if (finished) return;
            size += chunk.length;
            if (size > MAX_BODY_BYTES) {
                finished = true;
                req.pause();
                reject(Object.assign(new Error('Payload too large'), { statusCode: 413 }));
                return;
            }
            chunks.push(chunk);
        });
        req.on('end', () => {
            if (finished) return;
            finished = true;
            try {
                const raw = Buffer.concat(chunks).toString('utf8').trim();
                resolve(raw ? JSON.parse(raw) : {});
            } catch (_) {
                reject(Object.assign(new Error('Invalid JSON body'), { statusCode: 400 }));
            }
        });
        req.on('error', (err) => {
            if (finished) return;
            finished = true;
            reject(err);
        });
    });
}

function sendJson(res, statusCode, payload, extraHeaders) {
    const body = JSON.stringify(payload);
    res.writeHead(statusCode, Object.assign({
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        'Referrer-Policy': 'no-referrer'
    }, extraHeaders || {}));
    res.end(body);
}

function serveStaticFile(req, res, filePath) {
    fs.stat(filePath, (err, stats) => {
        if (err) {
            res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8', 'X-Content-Type-Options': 'nosniff' });
            res.end(req.method === 'HEAD' ? undefined : 'Not Found');
            return;
        }
        const target = stats.isDirectory() ? path.join(filePath, 'index.html') : filePath;
        fs.readFile(target, (readErr, data) => {
            if (readErr) {
                res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8', 'X-Content-Type-Options': 'nosniff' });
                res.end(req.method === 'HEAD' ? undefined : 'Not Found');
                return;
            }
            const ext = path.extname(target).toLowerCase();
            res.writeHead(200, {
                'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
                'Content-Length': data.length,
                'X-Content-Type-Options': 'nosniff',
                'Referrer-Policy': 'no-referrer'
            });
            res.end(req.method === 'HEAD' ? undefined : data);
        });
    });
}

function createServer(options = {}) {
    const version = options.version || '1.2.0';
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const jwk = publicKey.export({ format: 'jwk' });
    const kid = `os-dev-${crypto.createHash('sha256').update(jwk.x).digest('hex').slice(0, 12)}`;

    const challenges = new Map();
    const redeemedJtis = new Map();
    const metrics = {
        challengesIssued: 0,
        verificationsTotal: 0,
        verificationsPassed: 0,
        verificationsBlocked: 0,
        siteverifyTotal: 0
    };

    function pruneExpired(map) {
        const now = Date.now();
        for (const [k, exp] of map.entries()) {
            const expiresAt = typeof exp === 'number' ? exp : exp.expiresAt;
            if (expiresAt <= now) {
                map.delete(k);
            }
        }
        while (map.size > MAX_STORE_ENTRIES) {
            const firstKey = map.keys().next().value;
            if (firstKey === undefined) break;
            map.delete(firstKey);
        }
    }

    function signJwt(claims) {
        const header = { alg: 'Ed25519', typ: 'JWT', kid };
        const encodedHeader = base64UrlEncode(JSON.stringify(header));
        const encodedPayload = base64UrlEncode(JSON.stringify(claims));
        const signingInput = `${encodedHeader}.${encodedPayload}`;
        const sig = crypto.sign(null, Buffer.from(signingInput), privateKey);
        return `${signingInput}.${base64UrlEncode(sig)}`;
    }

    function verifyJwt(token) {
        if (typeof token !== 'string') return { ok: false, error: 'missing-input-response' };
        const parts = token.split('.');
        if (parts.length !== 3) return { ok: false, error: 'invalid-input-response' };
        const [h, p, s] = parts;
        const okSig = crypto.verify(null, Buffer.from(`${h}.${p}`), publicKey, base64UrlDecode(s));
        if (!okSig) return { ok: false, error: 'invalid-signature' };
        let claims;
        try {
            claims = JSON.parse(base64UrlDecode(p).toString('utf8'));
        } catch (_) {
            return { ok: false, error: 'malformed-claims' };
        }
        const nowSec = Math.floor(Date.now() / 1000);
        if (typeof claims.exp !== 'number' || claims.exp < nowSec) {
            return { ok: false, error: 'timeout-or-duplicate' };
        }
        return { ok: true, claims };
    }

    return http.createServer(async (req, res) => {
        const rawUrl = req.url || '/';
        const rawPathOnly = rawUrl.split('?')[0];
        if (/(^|\/)\.\.(\/|$)|%2e%2e|%00/i.test(rawPathOnly)) {
            res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8', 'X-Content-Type-Options': 'nosniff' });
            res.end(req.method === 'HEAD' ? undefined : 'Forbidden');
            return;
        }
        const parsedUrl = new URL(rawUrl, `http://${req.headers.host || 'localhost'}`);
        const pathname = parsedUrl.pathname;

        // Health & Readiness endpoints
        if (req.method === 'GET' && pathname === '/healthz') {
            return sendJson(res, 200, { status: 'ok', service: 'opensentinel-dev', version });
        }

        if (req.method === 'GET' && pathname === '/readyz') {
            return sendJson(res, 200, {
                status: 'ready',
                mode: 'local-preview',
                version,
                crypto: 'ed25519+aes-256-gcm'
            });
        }

        if (req.method === 'GET' && pathname === '/.well-known/jwks.json') {
            return sendJson(res, 200, {
                keys: [
                    {
                        kty: 'OKP',
                        crv: 'Ed25519',
                        alg: 'Ed25519',
                        use: 'sig',
                        kid,
                        x: jwk.x
                    }
                ]
            });
        }

        if (req.method === 'GET' && pathname === '/.well-known/private-token-issuer-directory') {
            return sendJson(res, 200, {
                'issuer-request-uri': '/verify',
                'token-keys': [
                    {
                        'token-type': 2,
                        'token-key': jwk.x,
                        'not-before': Math.floor(Date.now() / 1000)
                    }
                ]
            });
        }

        if (req.method === 'GET' && pathname === '/metrics') {
            const lines = [
                '# HELP opensentinel_challenges_issued_total Challenges issued by local preview server',
                '# TYPE opensentinel_challenges_issued_total counter',
                `opensentinel_challenges_issued_total ${metrics.challengesIssued}`,
                '# HELP opensentinel_verifications_total Verification attempts processed',
                '# TYPE opensentinel_verifications_total counter',
                `opensentinel_verifications_total{outcome="allow"} ${metrics.verificationsPassed}`,
                `opensentinel_verifications_total{outcome="block"} ${metrics.verificationsBlocked}`
            ].join('\n') + '\n';
            res.writeHead(200, { 'Content-Type': 'text/plain; version=0.0.4; charset=utf-8' });
            res.end(lines);
            return;
        }

        if (req.method === 'GET' && pathname === '/challenge') {
            pruneExpired(challenges);
            const stepUp = parsedUrl.searchParams.get('step_up') === 'true';
            const difficulty = stepUp ? 4 : 3;
            const challengeId = crypto.randomBytes(16).toString('hex');
            const sessionKey = crypto.randomBytes(32).toString('hex');
            const expiresAt = Date.now() + CHALLENGE_TTL_MS;

            challenges.set(challengeId, {
                sessionKey,
                difficulty,
                sitekey: parsedUrl.searchParams.get('sitekey') || null,
                action: parsedUrl.searchParams.get('action') || 'default',
                expiresAt
            });
            metrics.challengesIssued += 1;

            return sendJson(res, 200, {
                challenge_id: challengeId,
                session_key: sessionKey,
                difficulty,
                expires_in: Math.floor(CHALLENGE_TTL_MS / 1000)
            });
        }

        if (req.method === 'POST' && pathname === '/verify') {
            pruneExpired(challenges);
            let body;
            try {
                body = await readJsonBody(req);
            } catch (err) {
                const status = err.statusCode || 400;
                if (status === 413) res.once('finish', () => req.destroy());
                return sendJson(res, status, {
                    passed: false,
                    score: 0.0,
                    risk_tier: 'block',
                    message: err.message
                }, status === 413 ? { Connection: 'close' } : undefined);
            }

            const challengeId = typeof body.challenge_id === 'string' ? body.challenge_id : '';
            const challenge = challenges.get(challengeId);
            if (!challenge || challenge.expiresAt <= Date.now()) {
                return sendJson(res, 400, {
                    passed: false,
                    score: 0.0,
                    risk_tier: 'block',
                    message: 'Invalid, expired, or already redeemed challenge_id.'
                });
            }
            // Single-use challenge consumption
            challenges.delete(challengeId);

            let telemetry;
            try {
                const decrypted = decryptAesGcm(body.data, body.iv, challenge.sessionKey);
                telemetry = JSON.parse(decrypted);
            } catch (_) {
                return sendJson(res, 400, {
                    passed: false,
                    score: 0.0,
                    risk_tier: 'block',
                    message: 'Unable to decrypt telemetry payload.'
                });
            }

            if (telemetry.challenge_id !== challengeId) {
                return sendJson(res, 400, {
                    passed: false,
                    score: 0.0,
                    risk_tier: 'block',
                    message: 'Challenge binding mismatch.'
                });
            }

            if (!verifyPow(telemetry.pow, challengeId, challenge.difficulty)) {
                return sendJson(res, 400, {
                    passed: false,
                    score: 0.0,
                    risk_tier: 'block',
                    message: 'Proof-of-Work verification failed.'
                });
            }

            const features = extractFeatures(telemetry);
            const decision = evaluateBehaviour(features);
            metrics.verificationsTotal += 1;

            let token = null;
            if (decision.passed) {
                metrics.verificationsPassed += 1;
                const nowSec = Math.floor(Date.now() / 1000);
                token = signJwt({
                    iss: 'opensentinel',
                    sub: 'human_verification',
                    jti: crypto.randomBytes(16).toString('hex'),
                    iat: nowSec,
                    exp: nowSec + TOKEN_TTL_SECONDS,
                    passed: true,
                    score: decision.score,
                    risk_tier: decision.risk_tier,
                    action: telemetry.action || challenge.action || 'default',
                    sitekey: telemetry.sitekey || challenge.sitekey || null,
                    hostname: String(req.headers.host || 'localhost').split(':')[0]
                });
            } else {
                metrics.verificationsBlocked += 1;
            }

            return sendJson(res, 200, {
                passed: decision.passed,
                score: decision.score,
                risk_tier: decision.risk_tier,
                reasons: decision.reasons,
                message: decision.message,
                token
            });
        }

        if (req.method === 'POST' && pathname === '/compat/siteverify') {
            pruneExpired(redeemedJtis);
            metrics.siteverifyTotal += 1;
            let body;
            try {
                body = await readJsonBody(req);
            } catch (err) {
                const status = err.statusCode || 400;
                if (status === 413) res.once('finish', () => req.destroy());
                return sendJson(res, status, {
                    success: false,
                    'error-codes': ['invalid-input-request']
                }, status === 413 ? { Connection: 'close' } : undefined);
            }

            const token = body.response || body.token;
            const verification = verifyJwt(token);
            if (!verification.ok) {
                return sendJson(res, 200, {
                    success: false,
                    'error-codes': [verification.error]
                });
            }

            const { claims } = verification;
            if (!claims.jti || redeemedJtis.has(claims.jti)) {
                return sendJson(res, 200, {
                    success: false,
                    'error-codes': ['timeout-or-duplicate']
                });
            }
            redeemedJtis.set(claims.jti, claims.exp * 1000);

            if (body.expected_action && claims.action !== body.expected_action) {
                return sendJson(res, 200, {
                    success: false,
                    'error-codes': ['action-mismatch']
                });
            }

            return sendJson(res, 200, {
                success: true,
                score: claims.score,
                action: claims.action,
                challenge_ts: new Date(claims.iat * 1000).toISOString(),
                hostname: req.headers.host || 'localhost'
            });
        }

        // Static asset serving (GET/HEAD only)
        if (req.method !== 'GET' && req.method !== 'HEAD') {
            res.writeHead(405, { 'Content-Type': 'text/plain; charset=utf-8' });
            res.end('Method Not Allowed');
            return;
        }

        if (pathname === '/client' || pathname === '/docs') {
            res.writeHead(302, { Location: `${pathname}/` });
            res.end();
            return;
        }

        // Map /client/* and /src/sensor.js to client/ directory; /docs/* and /* to docs/
        let targetFile = null;
        if (pathname === '/client/' || pathname.startsWith('/client/')) {
            const rel = pathname === '/client/' ? 'index.html' : pathname.slice('/client/'.length);
            targetFile = resolveSafeFilePath(CLIENT_DIR, rel);
        } else if (pathname === '/src/sensor.js') {
            targetFile = resolveSafeFilePath(CLIENT_DIR, 'src/sensor.js');
        } else if (pathname === '/docs/' || pathname.startsWith('/docs/')) {
            const rel = pathname === '/docs/' ? 'index.html' : pathname.slice('/docs/'.length);
            targetFile = resolveSafeFilePath(DOCS_DIR, rel);
        } else {
            const rel = pathname === '/' ? 'index.html' : pathname.slice(1);
            targetFile = resolveSafeFilePath(DOCS_DIR, rel);
        }

        if (!targetFile) {
            res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8', 'X-Content-Type-Options': 'nosniff' });
            res.end(req.method === 'HEAD' ? undefined : 'Forbidden');
            return;
        }

        serveStaticFile(req, res, targetFile);
    });
}

if (require.main === module) {
    const port = Number(process.env.PORT || 3000);
    const host = process.env.HOST || '0.0.0.0';
    const server = createServer();
    server.listen(port, host, () => {
        console.log(`OpenSentinel dev server listening on http://${host}:${port}`);
    });
}

module.exports = {
    createServer,
    resolveSafeFilePath,
    extractFeatures,
    evaluateBehaviour,
    verifyPow
};
