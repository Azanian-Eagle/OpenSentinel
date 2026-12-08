import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import List, Optional, Union


class OpenSentinelClient:
    """
    Zero-dependency Python client for OpenSentinel with strict request timeouts,
    multi-endpoint failover, exponential backoff retries, JWKS caching, and
    action/hostname-bound siteverify support.
    """

    def __init__(
        self,
        endpoint: Optional[Union[str, List[str]]] = None,
        timeout: float = 5.0,
        max_retries: int = 2,
        backoff_base: float = 0.25,
        jwks_ttl: float = 300.0,
        endpoints: Optional[List[str]] = None,
        jwks_ttl_seconds: Optional[float] = None,
    ):
        source = endpoints if endpoints is not None else endpoint
        raw_endpoints = [source] if isinstance(source, str) else list(source or [])
        if not raw_endpoints:
            raise ValueError("At least one OpenSentinel endpoint must be provided.")

        self.endpoints = [
            re.sub(r"/verify/?$", "", ep.rstrip("/")) for ep in raw_endpoints if ep
        ]
        if not self.endpoints:
            raise ValueError("At least one valid OpenSentinel endpoint must be provided.")
        self.endpoint = self.endpoints[0]
        self.verify_url = f"{self.endpoint}/verify"
        self.challenge_url = f"{self.endpoint}/challenge"
        self.siteverify_url = f"{self.endpoint}/compat/siteverify"
        self.jwks_url = f"{self.endpoint}/.well-known/jwks.json"
        self.timeout = max(0.2, float(timeout))
        self.max_retries = max(0, int(max_retries))
        self.backoff_base = max(0.05, float(backoff_base))
        ttl_value = jwks_ttl_seconds if jwks_ttl_seconds is not None else jwks_ttl
        self.jwks_ttl = max(10.0, float(ttl_value))
        self._jwks_cache: Optional[dict] = None
        self._jwks_cached_at: float = 0.0

    def _request_json(
        self,
        path: str,
        payload: Optional[dict] = None,
        method: str = "GET",
    ) -> dict:
        last_error: Optional[Exception] = None
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"Content-Type": "application/json"} if body is not None else {}

        for attempt in range(self.max_retries + 1):
            for base in self.endpoints:
                url = f"{base}{path}"
                req = urllib.request.Request(url, data=body, headers=headers, method=method)
                try:
                    with urllib.request.urlopen(req, timeout=self.timeout) as response:
                        return json.loads(response.read().decode("utf-8"))
                except urllib.error.HTTPError as e:
                    raw = e.read()
                    if 400 <= e.code < 500 and e.code != 429:
                        try:
                            return json.loads(raw.decode("utf-8"))
                        except json.JSONDecodeError:
                            raise RuntimeError(f"HTTPError {e.code}: {e.reason}") from e
                    last_error = e
                except Exception as e:
                    last_error = e

            if attempt < self.max_retries:
                time.sleep(self.backoff_base * (2 ** attempt))

        raise RuntimeError(f"All OpenSentinel endpoints failed: {last_error}")

    def get_challenge(
        self,
        sitekey: Optional[str] = None,
        action: Optional[str] = None,
        step_up: bool = False,
    ) -> dict:
        """Fetch a short-lived HMAC-signed challenge and derived session key."""
        params = {}
        if sitekey:
            params["sitekey"] = sitekey
        if action:
            params["action"] = action
        if step_up:
            params["step_up"] = "true"
        qs = f"?{urllib.parse.urlencode(params)}" if params else ""
        return self._request_json(f"/challenge{qs}", method="GET")

    def get_jwks(self, force_refresh: bool = False) -> dict:
        """Fetch and cache the server's Ed25519 JWKS key set (supports key rotation)."""
        now = time.monotonic()
        if (
            not force_refresh
            and self._jwks_cache is not None
            and (now - self._jwks_cached_at) < self.jwks_ttl
        ):
            return self._jwks_cache
        jwks = self._request_json("/.well-known/jwks.json", method="GET")
        self._jwks_cache = jwks
        self._jwks_cached_at = now
        return jwks

    def verify(self, payload: dict) -> dict:
        """Verify an encrypted client telemetry payload."""
        if not isinstance(payload, dict):
            raise ValueError("Payload must be a dictionary")
        return self._request_json("/verify", payload=payload, method="POST")

    def siteverify(
        self,
        secret: Optional[str] = None,
        response_token: Optional[str] = None,
        remoteip: Optional[str] = None,
        expected_hostname: Optional[str] = None,
        expected_action: Optional[str] = None,
    ) -> dict:
        """
        Verify a one-time response token via `/compat/siteverify`, supporting
        multi-tenant secret, hostname, and action binding.
        """
        if response_token is None and secret is not None:
            response_token = secret
            secret = None

        if not response_token:
            return {"success": False, "error-codes": ["missing-input-response"]}

        payload = {"response": response_token}
        if secret:
            payload["secret"] = secret
        if remoteip:
            payload["remoteip"] = remoteip
        if expected_hostname:
            payload["expected_hostname"] = expected_hostname
        if expected_action:
            payload["expected_action"] = expected_action

        try:
            return self._request_json("/compat/siteverify", payload=payload, method="POST")
        except Exception as e:
            return {
                "success": False,
                "error-codes": ["connection-failed"],
                "message": str(e),
            }
