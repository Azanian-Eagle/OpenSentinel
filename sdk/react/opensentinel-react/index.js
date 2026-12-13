"use strict";
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || (function () {
    var ownKeys = function(o) {
        ownKeys = Object.getOwnPropertyNames || function (o) {
            var ar = [];
            for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k;
            return ar;
        };
        return ownKeys(o);
    };
    return function (mod) {
        if (mod && mod.__esModule) return mod;
        var result = {};
        if (mod != null) for (var k = ownKeys(mod), i = 0; i < k.length; i++) if (k[i] !== "default") __createBinding(result, mod, k[i]);
        __setModuleDefault(result, mod);
        return result;
    };
})();
Object.defineProperty(exports, "__esModule", { value: true });
exports.resolveSensorScriptUrl = resolveSensorScriptUrl;
exports.useOpenSentinel = useOpenSentinel;
exports.OpenSentinelWidget = OpenSentinelWidget;
const react_1 = __importStar(require("react"));
function resolveSensorScriptUrl(config) {
    const rawEndpoint = config.endpoint ||
        (config.endpoints && config.endpoints.length > 0 ? config.endpoints[0] : undefined);
    const cleanBase = rawEndpoint
        ? rawEndpoint.replace(/\/verify\/?$/, '').replace(/\/$/, '')
        : undefined;
    return config.scriptUrl || (cleanBase ? `${cleanBase}/src/sensor.js` : '');
}
function useOpenSentinel(config) {
    const [isVerified, setIsVerified] = (0, react_1.useState)(false);
    const [isEvaluating, setIsEvaluating] = (0, react_1.useState)(false);
    const [score, setScore] = (0, react_1.useState)(null);
    const [riskTier, setRiskTier] = (0, react_1.useState)(null);
    const [token, setToken] = (0, react_1.useState)(null);
    const [error, setError] = (0, react_1.useState)(null);
    const configRef = (0, react_1.useRef)(config);
    configRef.current = config;
    const serializedDeps = JSON.stringify({
        endpoint: config.endpoint,
        endpoints: config.endpoints,
        sitekey: config.sitekey,
        action: config.action,
        enablePoW: config.enablePoW,
        useWebWorker: config.useWebWorker,
        powDifficulty: config.powDifficulty,
        requestTimeoutMs: config.requestTimeoutMs,
        scriptUrl: config.scriptUrl,
    });
    (0, react_1.useEffect)(() => {
        if (typeof window === 'undefined' || typeof document === 'undefined') {
            return;
        }
        const scriptUrl = resolveSensorScriptUrl(configRef.current);
        if (!scriptUrl) {
            return;
        }
        const initSensor = () => {
            if (window.OpenSentinel) {
                const { scriptUrl: _unused, ...initConfig } = configRef.current;
                window.OpenSentinel.init(initConfig);
            }
        };
        const existingScript = document.querySelector(`script[src="${scriptUrl}"]`);
        if (!existingScript) {
            const script = document.createElement('script');
            script.src = scriptUrl;
            script.async = true;
            script.onload = initSensor;
            document.body.appendChild(script);
        }
        else {
            initSensor();
        }
    }, [serializedDeps]);
    const verify = (0, react_1.useCallback)(async (overrides) => {
        if (typeof window === 'undefined' || !window.OpenSentinel) {
            setError('OpenSentinel sensor is not loaded yet.');
            return null;
        }
        setIsEvaluating(true);
        setError(null);
        try {
            const verifyOpts = {};
            const resolvedSitekey = overrides?.sitekey ?? configRef.current.sitekey;
            const resolvedAction = overrides?.action ?? configRef.current.action;
            if (resolvedSitekey !== undefined)
                verifyOpts.sitekey = resolvedSitekey;
            if (resolvedAction !== undefined)
                verifyOpts.action = resolvedAction;
            if (overrides?.accessibleConfirmed !== undefined) {
                verifyOpts.accessibleConfirmed = overrides.accessibleConfirmed;
            }
            const res = await window.OpenSentinel.verify(verifyOpts);
            setScore(typeof res.score === 'number' ? res.score : null);
            setRiskTier(res.risk_tier ?? (res.passed ? 'allow' : 'block'));
            if (res.passed) {
                setIsVerified(true);
                setToken(res.token ?? null);
                setError(null);
            }
            else {
                setIsVerified(false);
                setToken(null);
                setError(res.message || res.error || 'Verification failed.');
            }
            return res;
        }
        catch (err) {
            const msg = err instanceof Error ? err.message : 'Verification error.';
            setIsVerified(false);
            setError(msg);
            return null;
        }
        finally {
            setIsEvaluating(false);
        }
    }, []);
    const reset = (0, react_1.useCallback)(() => {
        setIsVerified(false);
        setIsEvaluating(false);
        setScore(null);
        setRiskTier(null);
        setToken(null);
        setError(null);
    }, []);
    return {
        isVerified,
        isEvaluating,
        score,
        riskTier,
        token,
        error,
        verify,
        reset,
    };
}
function OpenSentinelWidget(props) {
    const { responseFieldName = 'opensentinel-response', compatTurnstileField = false, confirmLabel = 'Confirm you are human', className, ...config } = props;
    const { isVerified, isEvaluating, riskTier, token, error, verify } = useOpenSentinel(config);
    const needsFallback = riskTier === 'challenge_fallback' || riskTier === 'step_up_pow';
    return react_1.default.createElement('div', {
        'data-opensentinel-widget': 'true',
        className,
    }, react_1.default.createElement('input', {
        type: 'hidden',
        name: responseFieldName,
        value: token || '',
        readOnly: true,
    }), compatTurnstileField
        ? react_1.default.createElement('input', {
            type: 'hidden',
            name: 'cf-turnstile-response',
            value: token || '',
            readOnly: true,
        })
        : null, react_1.default.createElement('span', { role: 'status', 'aria-live': 'polite' }, isEvaluating
        ? 'Verifying with OpenSentinel...'
        : isVerified
            ? 'Verified by OpenSentinel'
            : error || 'Protected by OpenSentinel'), needsFallback
        ? react_1.default.createElement('button', {
            type: 'button',
            disabled: isEvaluating,
            'aria-label': 'Confirm human presence without visual puzzles',
            onClick: (ev) => {
                verify({ accessibleConfirmed: Boolean(ev.nativeEvent?.isTrusted) });
            },
        }, confirmLabel)
        : null);
}
//# sourceMappingURL=index.js.map