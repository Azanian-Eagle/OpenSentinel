/**
 * OpenSentinel Cloudflare Worker Edge Middleware
 * Validates `X-OpenSentinel-Token` via `/compat/siteverify` before forwarding to origin.
 * Bind secrets `OPENSENTINEL_ENDPOINT` and `OPENSENTINEL_SITE_SECRET` via `wrangler secret put`.
 */
export default {
    async fetch(request, env) {
        const url = new URL(request.url);
        const protectedPaths = ['/api/login', '/api/signup', '/api/checkout'];

        if (request.method === 'POST' && protectedPaths.includes(url.pathname)) {
            const token = request.headers.get('X-OpenSentinel-Token') || request.headers.get('Private-Token');
            if (!token) {
                return new Response(JSON.stringify({ error: 'Missing OpenSentinel verification token.' }), {
                    status: 400,
                    headers: { 'Content-Type': 'application/json' }
                });
            }

            const verifyResp = await fetch(`${env.OPENSENTINEL_ENDPOINT}/compat/siteverify`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    secret: env.OPENSENTINEL_SITE_SECRET,
                    response: token,
                    remoteip: request.headers.get('CF-Connecting-IP'),
                    expected_hostname: url.hostname,
                    expected_action: url.pathname.replace('/api/', '')
                })
            });

            const result = await verifyResp.json();
            if (!result.success) {
                return new Response(JSON.stringify({ error: 'Bot verification failed.', codes: result['error-codes'] }), {
                    status: 403,
                    headers: { 'Content-Type': 'application/json' }
                });
            }
        }

        return fetch(request);
    }
};
