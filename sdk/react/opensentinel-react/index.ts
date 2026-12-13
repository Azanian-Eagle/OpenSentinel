import React, { useEffect, useCallback, useState, useRef } from 'react';

export type RiskTier = 'allow' | 'step_up_pow' | 'challenge_fallback' | 'block';

export interface OpenSentinelResult {
    passed: boolean;
    score: number;
    risk_tier?: RiskTier;
    recommended_difficulty?: number;
    token?: string;
    action?: string;
    message?: string;
    error?: string;
}

export interface OpenSentinelConfig {
    endpoint?: string;
    endpoints?: string[];
    sitekey?: string;
    action?: string;
    enablePoW?: boolean;
    useWebWorker?: boolean;
    powDifficulty?: number;
    requestTimeoutMs?: number;
    onSuccess?: (token: string, result?: OpenSentinelResult) => void;
    onFailure?: (error: string, result?: OpenSentinelResult) => void;
    onStepUp?: (result: OpenSentinelResult) => void;
    scriptUrl?: string;
}

export interface OpenSentinelHookReturn {
    isVerified: boolean;
    isEvaluating: boolean;
    score: number | null;
    riskTier: RiskTier | null;
    token: string | null;
    error: string | null;
    verify: (overrides?: { action?: string; sitekey?: string; accessibleConfirmed?: boolean }) => Promise<OpenSentinelResult | null>;
    reset: () => void;
}

export interface OpenSentinelWidgetProps extends OpenSentinelConfig {
    responseFieldName?: string;
    compatTurnstileField?: boolean;
    confirmLabel?: string;
    className?: string;
}

declare global {
    interface Window {
        OpenSentinel?: {
            init: (config: Omit<OpenSentinelConfig, 'scriptUrl'>) => void;
            verify: (options?: {
                action?: string;
                sitekey?: string;
                stepUp?: boolean;
                accessibleConfirmed?: boolean;
            }) => Promise<OpenSentinelResult>;
            destroy?: () => void;
        };
    }
}

export function resolveSensorScriptUrl(config: OpenSentinelConfig): string {
    const rawEndpoint =
        config.endpoint ||
        (config.endpoints && config.endpoints.length > 0 ? config.endpoints[0] : undefined);
    const cleanBase = rawEndpoint
        ? rawEndpoint.replace(/\/verify\/?$/, '').replace(/\/$/, '')
        : undefined;
    return config.scriptUrl || (cleanBase ? `${cleanBase}/src/sensor.js` : '');
}

export function useOpenSentinel(config: OpenSentinelConfig): OpenSentinelHookReturn {
    const [isVerified, setIsVerified] = useState(false);
    const [isEvaluating, setIsEvaluating] = useState(false);
    const [score, setScore] = useState<number | null>(null);
    const [riskTier, setRiskTier] = useState<RiskTier | null>(null);
    const [token, setToken] = useState<string | null>(null);
    const [error, setError] = useState<string | null>(null);

    const configRef = useRef(config);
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

    useEffect(() => {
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
        } else {
            initSensor();
        }
    }, [serializedDeps]);

    const verify = useCallback(
        async (overrides?: { action?: string; sitekey?: string; accessibleConfirmed?: boolean }) => {
            if (typeof window === 'undefined' || !window.OpenSentinel) {
                setError('OpenSentinel sensor is not loaded yet.');
                return null;
            }
            setIsEvaluating(true);
            setError(null);
            try {
                const verifyOpts: {
                    action?: string;
                    sitekey?: string;
                    accessibleConfirmed?: boolean;
                } = {};
                const resolvedSitekey = overrides?.sitekey ?? configRef.current.sitekey;
                const resolvedAction = overrides?.action ?? configRef.current.action;
                if (resolvedSitekey !== undefined) verifyOpts.sitekey = resolvedSitekey;
                if (resolvedAction !== undefined) verifyOpts.action = resolvedAction;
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
                } else {
                    setIsVerified(false);
                    setToken(null);
                    setError(res.message || res.error || 'Verification failed.');
                }
                return res;
            } catch (err: unknown) {
                const msg = err instanceof Error ? err.message : 'Verification error.';
                setIsVerified(false);
                setError(msg);
                return null;
            } finally {
                setIsEvaluating(false);
            }
        },
        []
    );

    const reset = useCallback(() => {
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

export function OpenSentinelWidget(props: OpenSentinelWidgetProps) {
    const {
        responseFieldName = 'opensentinel-response',
        compatTurnstileField = false,
        confirmLabel = 'Confirm you are human',
        className,
        ...config
    } = props;

    const { isVerified, isEvaluating, riskTier, token, error, verify } = useOpenSentinel(config);
    const needsFallback = riskTier === 'challenge_fallback' || riskTier === 'step_up_pow';

    return React.createElement(
        'div',
        {
            'data-opensentinel-widget': 'true',
            className,
        },
        React.createElement('input', {
            type: 'hidden',
            name: responseFieldName,
            value: token || '',
            readOnly: true,
        }),
        compatTurnstileField
            ? React.createElement('input', {
                  type: 'hidden',
                  name: 'cf-turnstile-response',
                  value: token || '',
                  readOnly: true,
              })
            : null,
        React.createElement(
            'span',
            { role: 'status', 'aria-live': 'polite' },
            isEvaluating
                ? 'Verifying with OpenSentinel...'
                : isVerified
                  ? 'Verified by OpenSentinel'
                  : error || 'Protected by OpenSentinel'
        ),
        needsFallback
            ? React.createElement(
                  'button',
                  {
                      type: 'button',
                      disabled: isEvaluating,
                      'aria-label': 'Confirm human presence without visual puzzles',
                      onClick: (ev: React.MouseEvent<HTMLButtonElement>) => {
                          verify({ accessibleConfirmed: Boolean(ev.nativeEvent?.isTrusted) });
                      },
                  },
                  confirmLabel
              )
            : null
    );
}
