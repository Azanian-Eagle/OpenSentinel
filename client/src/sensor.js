(function (root, factory) {
    if (typeof define === 'function' && define.amd) {
        define([], factory);
    } else if (typeof module === 'object' && module.exports) {
        module.exports = factory();
    } else {
        root.OpenSentinel = factory();
    }
}(typeof self !== 'undefined' ? self : this, function () {
    function bytesToBase64(bytes) {
        const CHUNK_SIZE = 0x8000;
        const parts = [];
        for (let i = 0; i < bytes.length; i += CHUNK_SIZE) {
            parts.push(String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK_SIZE)));
        }
        const binary = parts.join('');
        if (typeof btoa === 'function') {
            return btoa(binary);
        }
        return Buffer.from(bytes).toString('base64');
    }

    function getSubtleCrypto() {
        if (typeof globalThis !== 'undefined' && globalThis.crypto && globalThis.crypto.subtle) {
            return globalThis.crypto;
        }
        if (typeof crypto !== 'undefined' && crypto.subtle) {
            return crypto;
        }
        throw new Error('Web Crypto API is unavailable in this environment.');
    }

    function createPoWWorkerSource() {
        return `
            self.onmessage = async function(ev) {
                const { prefix, difficulty, maxIterations } = ev.data;
                const target = '0'.repeat(difficulty);
                const encoder = new TextEncoder();
                for (let nonce = 0; nonce <= maxIterations; nonce++) {
                    const buf = await crypto.subtle.digest('SHA-256', encoder.encode(prefix + nonce));
                    const arr = new Uint8Array(buf);
                    let hex = '';
                    for (let i = 0; i < arr.length; i++) {
                        hex += arr[i].toString(16).padStart(2, '0');
                    }
                    if (hex.startsWith(target)) {
                        self.postMessage({ prefix, nonce, hash: hex });
                        return;
                    }
                }
                self.postMessage(null);
            };
        `;
    }

    const OpenSentinel = {
        endpoints: ['/verify'],
        sitekey: null,
        action: 'default',
        mouseEvents: [],
        touchEvents: [],
        scrollEvents: [],
        keyEvents: [],
        keyDwellMs: [],
        _keyDownTimes: Object.create(null),
        trustedEventCount: 0,
        untrustedEventCount: 0,
        _initTimestamp: 0,
        _firstInteractionTimestamp: 0,
        maxEvents: 60,
        initialized: false,
        enablePoW: true,
        useWebWorker: true,
        powDifficulty: 3,
        maxStepUpAttempts: 1,
        requestTimeoutMs: 8000,
        onSuccess: null,
        onFailure: null,
        onStepUp: null,
        _boundHandlers: null,

        init: function (config) {
            if (this.initialized) return;
            this._initTimestamp = Date.now();
            this._firstInteractionTimestamp = 0;

            if (config) {
                if (config.endpoints && Array.isArray(config.endpoints) && config.endpoints.length > 0) {
                    this.endpoints = config.endpoints.slice();
                } else if (typeof config.endpoint === 'string' && config.endpoint) {
                    this.endpoints = [config.endpoint];
                }
                if (typeof config.sitekey === 'string') this.sitekey = config.sitekey;
                if (typeof config.action === 'string' && config.action) this.action = config.action;
                if (config.enablePoW !== undefined) this.enablePoW = Boolean(config.enablePoW);
                if (config.useWebWorker !== undefined) this.useWebWorker = Boolean(config.useWebWorker);
                if (typeof config.powDifficulty === 'number') this.powDifficulty = Math.max(1, Math.min(6, config.powDifficulty));
                if (typeof config.requestTimeoutMs === 'number') this.requestTimeoutMs = Math.max(1000, config.requestTimeoutMs);
                if (typeof config.onSuccess === 'function') this.onSuccess = config.onSuccess;
                if (typeof config.onFailure === 'function') this.onFailure = config.onFailure;
                if (typeof config.onStepUp === 'function') this.onStepUp = config.onStepUp;
            }

            this.startListening();
            this.initialized = true;
        },

        resetTelemetry: function () {
            this.mouseEvents = [];
            this.touchEvents = [];
            this.scrollEvents = [];
            this.keyEvents = [];
            this.keyDwellMs = [];
            this._keyDownTimes = Object.create(null);
            this.trustedEventCount = 0;
            this.untrustedEventCount = 0;
            this._firstInteractionTimestamp = 0;
        },

        destroy: function () {
            if (this._boundHandlers && typeof document !== 'undefined' && document.removeEventListener) {
                document.removeEventListener('mousemove', this._boundHandlers.mouse);
                document.removeEventListener('touchstart', this._boundHandlers.touch);
                document.removeEventListener('touchmove', this._boundHandlers.touch);
                document.removeEventListener('keydown', this._boundHandlers.keydown);
                document.removeEventListener('keyup', this._boundHandlers.keyup);
            }
            if (this._boundHandlers && typeof window !== 'undefined' && window.removeEventListener) {
                window.removeEventListener('scroll', this._boundHandlers.scroll);
            }
            this._boundHandlers = null;
            this.initialized = false;
        },

        bindEvents: function () {
            this.startListening();
        },

        startListening: function () {
            if (this._boundHandlers) return;
            const self = this;
            this._boundHandlers = {
                mouse: function (e) { self.recordMouse(e); },
                touch: function (e) { self.recordTouch(e); },
                scroll: function (e) { self.recordScroll(e); },
                keydown: function (e) { self.recordKey(e); },
                keyup: function (e) { self.recordKeyUp(e); }
            };

            if (typeof document !== 'undefined' && document.addEventListener) {
                document.addEventListener('mousemove', this._boundHandlers.mouse, { passive: true });
                document.addEventListener('touchstart', this._boundHandlers.touch, { passive: true });
                document.addEventListener('touchmove', this._boundHandlers.touch, { passive: true });
                document.addEventListener('keydown', this._boundHandlers.keydown, { passive: true });
                document.addEventListener('keyup', this._boundHandlers.keyup, { passive: true });
            }
            if (typeof window !== 'undefined' && window.addEventListener) {
                window.addEventListener('scroll', this._boundHandlers.scroll, { passive: true });
            }
        },

        _recordTrustAndTiming: function (e) {
            if (!this._firstInteractionTimestamp) {
                this._firstInteractionTimestamp = Date.now();
            }
            if (e && typeof e.isTrusted === 'boolean') {
                if (e.isTrusted) {
                    this.trustedEventCount += 1;
                } else {
                    this.untrustedEventCount += 1;
                }
            }
        },

        recordMouse: function (e) {
            this._recordTrustAndTiming(e);
            if (this.mouseEvents.length >= this.maxEvents) this.mouseEvents.shift();
            const ts = (e && typeof e.timeStamp === 'number' && e.timeStamp > 1e12) ? e.timeStamp : Date.now();
            this.mouseEvents.push([Number(e.clientX || 0), Number(e.clientY || 0), ts]);
        },

        recordTouch: function (e) {
            this._recordTrustAndTiming(e);
            const touch = (e && e.touches && e.touches[0]) || (e && e.changedTouches && e.changedTouches[0]) || e;
            if (!touch) return;
            if (this.touchEvents.length >= this.maxEvents) this.touchEvents.shift();
            this.touchEvents.push([Number(touch.clientX || 0), Number(touch.clientY || 0), Date.now()]);
        },

        recordScroll: function (e) {
            this._recordTrustAndTiming(e);
            if (this.scrollEvents.length >= this.maxEvents) this.scrollEvents.shift();
            const y = (typeof window !== 'undefined' && typeof window.scrollY === 'number') ? window.scrollY : 0;
            this.scrollEvents.push([y, Date.now()]);
        },

        recordKey: function (e) {
            this._recordTrustAndTiming(e);
            const now = Date.now();
            const code = (e && e.code) ? String(e.code) : 'Key';
            // Privacy: categorise alphanumeric characters rather than transmitting raw typed text
            const safeCode = /^Key[A-Z]$|^Digit[0-9]$/.test(code) ? 'AlphaNum' : code;
            if (this.keyEvents.length >= this.maxEvents) this.keyEvents.shift();
            this.keyEvents.push([safeCode, now]);
            this._keyDownTimes[code] = now;
        },

        recordKeyUp: function (e) {
            const code = (e && e.code) ? String(e.code) : 'Key';
            const downAt = this._keyDownTimes[code];
            if (typeof downAt === 'number') {
                const dwell = Date.now() - downAt;
                if (dwell > 0 && dwell < 5000) {
                    if (this.keyDwellMs.length >= this.maxEvents) this.keyDwellMs.shift();
                    this.keyDwellMs.push(dwell);
                }
                delete this._keyDownTimes[code];
            }
        },

        // Off-thread Web Worker PoW with automatic main-thread chunked fallback
        generatePoW: async function (serverPrefix, difficultyOverride) {
            if (!this.enablePoW) return null;

            const difficulty = typeof difficultyOverride === 'number'
                ? Math.max(1, Math.min(6, difficultyOverride))
                : this.powDifficulty;
            const prefix = (typeof serverPrefix === 'string' && serverPrefix.length > 0)
                ? serverPrefix
                : (Date.now().toString() + Math.random().toString(36).slice(2));
            const maxIterations = difficulty >= 5 ? 4000000 : 1000000;

            if (
                this.useWebWorker &&
                typeof Worker !== 'undefined' &&
                typeof Blob !== 'undefined' &&
                typeof URL !== 'undefined' &&
                typeof URL.createObjectURL === 'function'
            ) {
                try {
                    const blob = new Blob([createPoWWorkerSource()], { type: 'application/javascript' });
                    const workerUrl = URL.createObjectURL(blob);
                    const result = await new Promise((resolve, reject) => {
                        const worker = new Worker(workerUrl);
                        worker.onmessage = function (ev) {
                            worker.terminate();
                            URL.revokeObjectURL(workerUrl);
                            resolve(ev.data);
                        };
                        worker.onerror = function (err) {
                            worker.terminate();
                            URL.revokeObjectURL(workerUrl);
                            reject(err);
                        };
                        worker.postMessage({ prefix, difficulty, maxIterations });
                    });
                    if (result) return result;
                } catch (_err) {
                    // Gracefully fall back to main-thread async PoW if CSP blocks Blob Workers
                }
            }

            const cryptoApi = getSubtleCrypto();
            const encoder = new TextEncoder();
            const target = '0'.repeat(difficulty);

            for (let nonce = 0; nonce <= maxIterations; nonce++) {
                const hashBuffer = await cryptoApi.subtle.digest('SHA-256', encoder.encode(prefix + nonce));
                const hashArray = new Uint8Array(hashBuffer);
                let hash = '';
                for (let i = 0; i < hashArray.length; i++) {
                    hash += hashArray[i].toString(16).padStart(2, '0');
                }
                if (hash.startsWith(target)) {
                    return { prefix, nonce, hash };
                }
                // Yield periodically so main thread remains responsive on fallback path
                if (nonce > 0 && nonce % 250 === 0) {
                    await new Promise((r) => setTimeout(r, 0));
                }
            }
            return null;
        },

        // AES-256-GCM encryption with server-derived ephemeral session key (no hardcoded production secret)
        encryptPayload: async function (plainText, sessionKeyHex) {
            const cryptoApi = getSubtleCrypto();
            let rawKey = null;

            if (sessionKeyHex && typeof sessionKeyHex === 'string' && /^[0-9a-fA-F]{64}$/.test(sessionKeyHex)) {
                rawKey = new Uint8Array(32);
                for (let i = 0; i < 32; i++) {
                    rawKey[i] = parseInt(sessionKeyHex.slice(i * 2, i * 2 + 2), 16);
                }
            } else {
                // Ephemeral random key when called standalone without a server challenge
                rawKey = cryptoApi.getRandomValues(new Uint8Array(32));
            }

            const key = await cryptoApi.subtle.importKey(
                'raw',
                rawKey,
                { name: 'AES-GCM' },
                false,
                ['encrypt']
            );

            const iv = cryptoApi.getRandomValues(new Uint8Array(12));
            const encodedText = new TextEncoder().encode(plainText);
            const cipherBuffer = await cryptoApi.subtle.encrypt(
                { name: 'AES-GCM', iv: iv },
                key,
                encodedText
            );

            return {
                iv: bytesToBase64(iv),
                ciphertext: bytesToBase64(new Uint8Array(cipherBuffer))
            };
        },

        _fetchWithTimeout: async function (url, options) {
            const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
            const timer = controller
                ? setTimeout(() => controller.abort(), this.requestTimeoutMs)
                : null;
            try {
                const opts = Object.assign({}, options || {});
                if (controller) opts.signal = controller.signal;
                return await fetch(url, opts);
            } finally {
                if (timer) clearTimeout(timer);
            }
        },

        getChallenge: async function (options) {
            const opts = options || {};
            const params = new URLSearchParams();
            const sitekey = opts.sitekey || this.sitekey;
            const action = opts.action || this.action;
            if (sitekey) params.set('sitekey', sitekey);
            if (action) params.set('action', action);
            if (opts.stepUp) params.set('step_up', 'true');
            const qs = params.toString() ? `?${params.toString()}` : '';

            for (const ep of this.endpoints) {
                try {
                    const baseUrl = ep.replace(/\/verify\/?$/, '');
                    const res = await this._fetchWithTimeout(`${baseUrl}/challenge${qs}`, { method: 'GET' });
                    if (res.ok) {
                        return await res.json();
                    }
                } catch (_e) {
                    // Fail over to next configured endpoint
                }
            }
            return null;
        },

        // Isolated per-request transmission queue with exponential backoff and multi-endpoint failover
        offlineQueue: [],
        isTransmitting: false,

        queuePayload: function (payloadData, resolver) {
            this.offlineQueue.push({ payloadData, resolver });
            this.processQueue();
        },

        processQueue: async function () {
            if (this.isTransmitting || this.offlineQueue.length === 0) return;
            this.isTransmitting = true;

            while (this.offlineQueue.length > 0) {
                const item = this.offlineQueue.shift();
                const payloadData = item.payloadData;
                const resolver = item.resolver;

                let success = false;
                let finalResult = null;
                let lastError = null;

                const maxRetries = 3;
                let retryCount = 0;
                let backoffTime = 500;

                while (retryCount < maxRetries && !success) {
                    for (const ep of this.endpoints) {
                        try {
                            const response = await this._fetchWithTimeout(ep, {
                                method: 'POST',
                                headers: { 'Content-Type': 'application/json' },
                                body: JSON.stringify(payloadData)
                            });

                            if (response.ok) {
                                finalResult = await response.json();
                                success = true;
                                break;
                            } else if (response.status >= 400 && response.status < 500 && response.status !== 429) {
                                // Client validation failure — do not waste retries
                                try {
                                    finalResult = await response.json();
                                } catch (_) {
                                    finalResult = { passed: false, score: 0.0, risk_tier: 'block', message: `HTTP ${response.status}` };
                                }
                                success = true;
                                break;
                            }
                        } catch (err) {
                            lastError = err;
                        }
                    }

                    if (!success) {
                        retryCount++;
                        if (retryCount < maxRetries) {
                            if (typeof window !== 'undefined' && typeof CustomEvent !== 'undefined') {
                                window.dispatchEvent(new CustomEvent('opensentinel-network-unstable', {
                                    detail: { retryCount, backoffTime }
                                }));
                            }
                            await new Promise((r) => setTimeout(r, backoffTime));
                            backoffTime *= 2;
                        }
                    }
                }

                if (!success) {
                    finalResult = {
                        passed: false,
                        score: 0.0,
                        risk_tier: 'block',
                        error: 'Network failure. All endpoints unreachable.',
                        message: lastError ? String(lastError.message || lastError) : 'Network failure. All endpoints unreachable.'
                    };
                }

                if (resolver) resolver(finalResult);
            }

            this.isTransmitting = false;
        },

        _buildRawPayload: function (pow, challenge, options) {
            const opts = options || {};
            const now = Date.now();
            const ttfi = this._firstInteractionTimestamp && this._initTimestamp
                ? Math.max(0, this._firstInteractionTimestamp - this._initTimestamp)
                : 0;
            const hasTouch = (typeof window !== 'undefined' && ('ontouchstart' in window)) ||
                (typeof navigator !== 'undefined' && Number(navigator.maxTouchPoints || 0) > 0);
            const webdriverDetected = typeof navigator !== 'undefined' && Boolean(navigator.webdriver);

            return {
                mouse_events: this.mouseEvents.slice(),
                touch_events: this.touchEvents.slice(),
                scroll_events: this.scrollEvents.slice(),
                key_events: this.keyEvents.slice(),
                key_dwell_ms: this.keyDwellMs.slice(),
                trusted_event_count: this.trustedEventCount,
                untrusted_event_count: this.untrustedEventCount,
                time_to_first_interaction_ms: ttfi,
                webdriver_detected: webdriverDetected,
                has_touch_capability: Boolean(hasTouch),
                accessible_confirmed: Boolean(opts.accessibleConfirmed),
                user_agent: typeof navigator !== 'undefined' ? navigator.userAgent : 'Node.js/SSR',
                timestamp: now,
                pow: pow,
                challenge_id: challenge ? challenge.challenge_id : null,
                sitekey: opts.sitekey || this.sitekey,
                action: opts.action || this.action
            };
        },

        verify: async function (options) {
            const opts = options || {};
            let stepUp = Boolean(opts.stepUp);
            let attempts = 0;
            let result = null;

            while (attempts <= this.maxStepUpAttempts) {
                const challenge = await this.getChallenge({
                    sitekey: opts.sitekey || this.sitekey,
                    action: opts.action || this.action,
                    stepUp: stepUp
                });

                if (!challenge || !challenge.challenge_id || !challenge.session_key) {
                    result = {
                        passed: false,
                        score: 0.0,
                        risk_tier: 'block',
                        message: 'Unable to obtain verification challenge from server.'
                    };
                    break;
                }

                const pow = this.enablePoW
                    ? await this.generatePoW(challenge.challenge_id, challenge.difficulty || this.powDifficulty)
                    : null;

                const rawPayload = this._buildRawPayload(pow, challenge, opts);
                const encrypted = await this.encryptPayload(JSON.stringify(rawPayload), challenge.session_key);

                const requestBody = {
                    data: encrypted.ciphertext,
                    iv: encrypted.iv,
                    challenge_id: challenge.challenge_id,
                    sitekey: opts.sitekey || this.sitekey,
                    action: opts.action || this.action
                };

                result = await new Promise((resolve) => {
                    this.queuePayload(requestBody, resolve);
                });

                // Transparent adaptive step-up PoW retry when risk_tier requests it
                if (result && result.risk_tier === 'step_up_pow' && attempts < this.maxStepUpAttempts) {
                    if (typeof this.onStepUp === 'function') {
                        this.onStepUp(result);
                    }
                    stepUp = true;
                    attempts += 1;
                    continue;
                }
                break;
            }

            if (result && result.passed && typeof this.onSuccess === 'function') {
                this.onSuccess(result.token || result.message || 'verified', result);
            } else if ((!result || !result.passed) && typeof this.onFailure === 'function') {
                this.onFailure((result && (result.message || result.error)) || 'bot_detected', result);
            }

            return result;
        },

        /**
         * Drop-in accessible widget that injects a hidden response field into forms and provides
         * a WCAG 2.1 AA keyboard/screen-reader confirmation fallback when telemetry is sparse.
         */
        renderWidget: function (containerOrSelector, options) {
            if (typeof document === 'undefined') return null;
            const container = typeof containerOrSelector === 'string'
                ? document.querySelector(containerOrSelector)
                : containerOrSelector;
            if (!container) return null;

            const opts = options || {};
            const fieldName = opts.responseFieldName || 'opensentinel-response';
            const compatFieldName = typeof opts.compatFieldName === 'string' && opts.compatFieldName
                ? opts.compatFieldName
                : (opts.compatTurnstileField ? 'cf-turnstile-response' : null);

            container.innerHTML = '';

            const wrapper = document.createElement('div');
            wrapper.setAttribute('data-opensentinel-widget', 'true');
            wrapper.style.cssText = 'display:inline-flex;align-items:center;gap:10px;padding:10px 14px;border:1px solid #334155;border-radius:8px;background:#0f172a;color:#f8fafc;font-family:system-ui,sans-serif;font-size:14px;';

            const statusEl = document.createElement('span');
            statusEl.setAttribute('role', 'status');
            statusEl.setAttribute('aria-live', 'polite');
            statusEl.textContent = opts.initialLabel || 'Protected by OpenSentinel';

            const hiddenInput = document.createElement('input');
            hiddenInput.type = 'hidden';
            hiddenInput.name = fieldName;
            hiddenInput.value = '';

            let compatInput = null;
            if (compatFieldName) {
                compatInput = document.createElement('input');
                compatInput.type = 'hidden';
                compatInput.name = compatFieldName;
                compatInput.value = '';
            }

            const confirmBtn = document.createElement('button');
            confirmBtn.type = 'button';
            confirmBtn.textContent = opts.confirmLabel || 'Confirm you are human';
            confirmBtn.setAttribute('aria-label', 'Confirm human presence without visual puzzles');
            confirmBtn.style.cssText = 'display:none;padding:6px 12px;border-radius:6px;border:1px solid #00f3ff;background:#082f49;color:#e0f2fe;cursor:pointer;font-size:13px;';

            const self = this;
            const applyToken = (res) => {
                if (res && res.passed && res.token) {
                    hiddenInput.value = res.token;
                    if (compatInput) compatInput.value = res.token;
                    statusEl.textContent = 'Verified by OpenSentinel';
                    confirmBtn.style.display = 'none';
                    if (typeof opts.onSuccess === 'function') opts.onSuccess(res.token, res);
                } else if (res && (res.risk_tier === 'challenge_fallback' || res.risk_tier === 'step_up_pow')) {
                    statusEl.textContent = 'Additional confirmation needed';
                    confirmBtn.style.display = 'inline-block';
                } else {
                    hiddenInput.value = '';
                    if (compatInput) compatInput.value = '';
                    statusEl.textContent = (res && res.message) || 'Verification unsuccessful';
                    if (typeof opts.onFailure === 'function') opts.onFailure((res && res.message) || 'verification_failed', res);
                }
            };

            const onConfirmClick = async function (ev) {
                statusEl.textContent = 'Verifying...';
                confirmBtn.disabled = true;
                const res = await self.verify({
                    sitekey: opts.sitekey,
                    action: opts.action,
                    stepUp: true,
                    accessibleConfirmed: Boolean(ev && ev.isTrusted)
                });
                confirmBtn.disabled = false;
                applyToken(res);
            };
            confirmBtn.addEventListener('click', onConfirmClick);

            wrapper.appendChild(statusEl);
            wrapper.appendChild(confirmBtn);
            wrapper.appendChild(hiddenInput);
            if (compatInput) wrapper.appendChild(compatInput);
            container.appendChild(wrapper);

            const execute = async () => {
                statusEl.textContent = 'Verifying...';
                const res = await self.verify({ sitekey: opts.sitekey, action: opts.action });
                applyToken(res);
                return res;
            };

            // Automatically bind parent form submission if autoInterceptForm is enabled
            const parentForm = container.closest ? container.closest('form') : null;
            let onFormSubmit = null;
            if (parentForm && opts.autoInterceptForm !== false) {
                onFormSubmit = async function (ev) {
                    if (!hiddenInput.value) {
                        ev.preventDefault();
                        const res = await execute();
                        if (res && res.passed) {
                            parentForm.submit();
                        }
                    }
                };
                parentForm.addEventListener('submit', onFormSubmit);
            }

            const destroy = () => {
                confirmBtn.removeEventListener('click', onConfirmClick);
                if (parentForm && onFormSubmit) {
                    parentForm.removeEventListener('submit', onFormSubmit);
                }
                if (wrapper.parentNode) {
                    wrapper.parentNode.removeChild(wrapper);
                }
            };

            return { execute, getToken: () => hiddenInput.value, element: wrapper, destroy };
        }
    };

    return OpenSentinel;
}));
