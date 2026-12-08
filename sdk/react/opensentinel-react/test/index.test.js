const test = require('node:test');
const assert = require('node:assert');
const Module = require('node:module');

// Provide a lightweight React stub when running unit tests without peerDependencies installed
let originalResolve = null;
try {
    require.resolve('react');
} catch (_err) {
    const mockReact = {
        useState(init) { return [init, () => {}]; },
        useEffect() {},
        useRef(init) { return { current: init }; },
        useCallback(fn) { return fn; },
        createElement(type, props, ...children) {
            return { type, props: props || {}, children };
        }
    };
    mockReact.default = mockReact;
    originalResolve = Module._resolveFilename;
    Module._resolveFilename = function (request, parent, isMain, options) {
        if (request === 'react') return 'react';
        return originalResolve.call(this, request, parent, isMain, options);
    };
    require.cache['react'] = { id: 'react', filename: 'react', loaded: true, exports: mockReact };
}

const opensentinelReact = require('../index.js');

test('@azanian-eagle/opensentinel-react exports useOpenSentinel, OpenSentinelWidget, and resolveSensorScriptUrl', () => {
    assert.strictEqual(typeof opensentinelReact.useOpenSentinel, 'function');
    assert.strictEqual(typeof opensentinelReact.OpenSentinelWidget, 'function');
    assert.strictEqual(typeof opensentinelReact.resolveSensorScriptUrl, 'function');
});

test('resolveSensorScriptUrl normalises trailing /verify and failover endpoints', () => {
    assert.strictEqual(
        opensentinelReact.resolveSensorScriptUrl({ endpoint: 'https://opensentinel.azanianeagle.co.za/verify' }),
        'https://opensentinel.azanianeagle.co.za/src/sensor.js'
    );
    assert.strictEqual(
        opensentinelReact.resolveSensorScriptUrl({ endpoint: 'https://opensentinel.azanianeagle.co.za/verify/' }),
        'https://opensentinel.azanianeagle.co.za/src/sensor.js'
    );
    assert.strictEqual(
        opensentinelReact.resolveSensorScriptUrl({
            endpoints: [
                'https://za.opensentinel.example.com/verify',
                'https://eu.opensentinel.example.com/verify'
            ]
        }),
        'https://za.opensentinel.example.com/src/sensor.js'
    );
    assert.strictEqual(
        opensentinelReact.resolveSensorScriptUrl({
            endpoint: 'https://opensentinel.azanianeagle.co.za/verify',
            scriptUrl: 'https://cdn.example.com/custom-sensor.js'
        }),
        'https://cdn.example.com/custom-sensor.js'
    );
    assert.strictEqual(opensentinelReact.resolveSensorScriptUrl({}), '');
});

test('useOpenSentinel returns full reactive state and OpenSentinelWidget renders accessible hidden form inputs in SSR', () => {
    assert.strictEqual(typeof global.window, 'undefined');
    assert.strictEqual(typeof global.document, 'undefined');

    const hook = opensentinelReact.useOpenSentinel({
        endpoint: 'https://opensentinel.azanianeagle.co.za/verify',
        sitekey: 'pk_live_za',
        action: 'login'
    });
    assert.strictEqual(hook.isVerified, false);
    assert.strictEqual(hook.isEvaluating, false);
    assert.strictEqual(hook.score, null);
    assert.strictEqual(hook.riskTier, null);
    assert.strictEqual(hook.token, null);
    assert.strictEqual(hook.error, null);
    assert.strictEqual(typeof hook.verify, 'function');
    assert.strictEqual(typeof hook.reset, 'function');

    const tree = opensentinelReact.OpenSentinelWidget({
        endpoint: 'https://opensentinel.azanianeagle.co.za/verify',
        compatTurnstileField: true
    });
    assert.strictEqual(tree.type, 'div');
    assert.strictEqual(tree.props['data-opensentinel-widget'], 'true');
    const [hiddenPrimary, hiddenCompat, statusSpan] = tree.children;
    assert.strictEqual(hiddenPrimary.props.name, 'opensentinel-response');
    assert.strictEqual(hiddenCompat.props.name, 'cf-turnstile-response');
    assert.strictEqual(statusSpan.props.role, 'status');
    assert.strictEqual(statusSpan.props['aria-live'], 'polite');
});
