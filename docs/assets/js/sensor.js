(function (global) {
    const OpenSentinel = {
        endpoint: '/verify',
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

        init: function (config) {
            if (this.initialized) return;
            this._initTimestamp = Date.now();
            if (config && config.endpoint) this.endpoint = config.endpoint;
            this.startListening();
            this.initialized = true;
        },

        startListening: function () {
            document.addEventListener('mousemove', (e) => this.recordMouse(e), { passive: true });
            document.addEventListener('touchstart', (e) => this.recordTouch(e), { passive: true });
            document.addEventListener('touchmove', (e) => this.recordTouch(e), { passive: true });
            document.addEventListener('keydown', (e) => this.recordKey(e), { passive: true });
            document.addEventListener('keyup', (e) => this.recordKeyUp(e), { passive: true });
            window.addEventListener('scroll', (e) => this.recordScroll(e), { passive: true });
        },

        _trackTrust: function (e) {
            if (!this._firstInteractionTimestamp) this._firstInteractionTimestamp = Date.now();
            if (e && typeof e.isTrusted === 'boolean') {
                if (e.isTrusted) this.trustedEventCount += 1;
                else this.untrustedEventCount += 1;
            }
        },

        recordMouse: function (e) {
            this._trackTrust(e);
            if (this.mouseEvents.length >= this.maxEvents) this.mouseEvents.shift();
            this.mouseEvents.push([e.clientX, e.clientY, Date.now()]);
        },

        recordTouch: function (e) {
            this._trackTrust(e);
            const t = (e.touches && e.touches[0]) || (e.changedTouches && e.changedTouches[0]);
            if (!t) return;
            if (this.touchEvents.length >= this.maxEvents) this.touchEvents.shift();
            this.touchEvents.push([t.clientX, t.clientY, Date.now()]);
        },

        recordScroll: function (e) {
            this._trackTrust(e);
            if (this.scrollEvents.length >= this.maxEvents) this.scrollEvents.shift();
            this.scrollEvents.push([window.scrollY || 0, Date.now()]);
        },

        recordKey: function (e) {
            this._trackTrust(e);
            const now = Date.now();
            const safeCode = /^Key[A-Z]$|^Digit[0-9]$/.test(e.code) ? 'AlphaNum' : e.code;
            if (this.keyEvents.length >= this.maxEvents) this.keyEvents.shift();
            this.keyEvents.push([safeCode, now]);
            this._keyDownTimes[e.code] = now;
        },

        recordKeyUp: function (e) {
            const downAt = this._keyDownTimes[e.code];
            if (typeof downAt === 'number') {
                const dwell = Date.now() - downAt;
                if (dwell > 0 && dwell < 5000) {
                    if (this.keyDwellMs.length >= this.maxEvents) this.keyDwellMs.shift();
                    this.keyDwellMs.push(dwell);
                }
                delete this._keyDownTimes[e.code];
            }
        }
    };

    global.OpenSentinel = OpenSentinel;
})(window);
