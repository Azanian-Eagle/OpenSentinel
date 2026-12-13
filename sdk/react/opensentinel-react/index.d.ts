import React from 'react';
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
    verify: (overrides?: {
        action?: string;
        sitekey?: string;
        accessibleConfirmed?: boolean;
    }) => Promise<OpenSentinelResult | null>;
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
export declare function resolveSensorScriptUrl(config: OpenSentinelConfig): string;
export declare function useOpenSentinel(config: OpenSentinelConfig): OpenSentinelHookReturn;
export declare function OpenSentinelWidget(props: OpenSentinelWidgetProps): React.DetailedReactHTMLElement<{
    'data-opensentinel-widget': string;
    className: string | undefined;
}, HTMLElement>;
//# sourceMappingURL=index.d.ts.map