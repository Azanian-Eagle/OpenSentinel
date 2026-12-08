export interface JwkKey {
    kty: 'OKP';
    crv: 'Ed25519';
    x: string;
    use?: string;
    alg?: string;
    kid?: string;
}

export interface JwksDocument {
    keys: JwkKey[];
}

export interface OfflineVerifyOptions {
    expectedHostname?: string;
    expectedAction?: string;
    minScore?: number;
    maxAgeSec?: number;
    enforceOneTime?: boolean;
}

export interface OfflineVerifyResult {
    valid: boolean;
    errorCode?: string;
    kid?: string;
    claims?: Record<string, unknown>;
}

export interface SiteVerifyResponse {
    success: boolean;
    challenge_ts?: string;
    hostname?: string;
    action?: string;
    score?: number;
    risk_tier?: string;
    'error-codes'?: string[];
    message?: string;
}

export interface NodeClientOptions {
    endpoint?: string;
    endpoints?: string[];
    secret?: string;
    timeoutMs?: number;
    maxRetries?: number;
    jwksTtlMs?: number;
}

export declare function verifyTokenWithJwks(
    token: string,
    jwks: JwksDocument,
    options?: OfflineVerifyOptions
): OfflineVerifyResult;

export declare class OpenSentinelNodeClient {
    constructor(options: NodeClientOptions);
    getJwks(forceRefresh?: boolean): Promise<JwksDocument>;
    siteverify(
        responseToken: string,
        opts?: {
            secret?: string;
            remoteip?: string;
            expectedHostname?: string;
            expectedAction?: string;
        }
    ): Promise<SiteVerifyResponse>;
    verifyTokenOffline(token: string, opts?: OfflineVerifyOptions): Promise<OfflineVerifyResult>;
    expressMiddleware(opts?: OfflineVerifyOptions & { fieldName?: string; mode?: 'siteverify' | 'offline' }): (
        req: any,
        res: any,
        next: any
    ) => Promise<void>;
    verifyRequest(
        request: Request,
        opts?: { expectedHostname?: string; expectedAction?: string }
    ): Promise<SiteVerifyResponse>;
}
