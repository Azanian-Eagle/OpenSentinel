#!/usr/bin/env python3
import json
import os
import sys
import urllib.error
import urllib.request


def check_endpoint(url, path, label, validator=None):
    full_url = f"{url}{path}"
    try:
        req = urllib.request.Request(full_url)
        with urllib.request.urlopen(req, timeout=5) as response:
            if response.status == 200:
                data = response.read().decode("utf-8")
                if validator is not None:
                    parsed = json.loads(data)
                    if not validator(parsed):
                        print(f"{label} validation failed for {full_url}: {data}")
                        return False
                print(f"{label} passed for {full_url}")
                return True
            print(f"{label} failed for {full_url} with status {response.status}")
            return False
    except urllib.error.URLError as e:
        print(f"Connection failed for {full_url}: {e.reason}")
        return False
    except Exception as e:
        print(f"Unexpected error for {full_url}: {e}")
        return False


if __name__ == "__main__":
    url = os.environ.get("OPENSENTINEL_URL", "http://localhost:8080").rstrip("/")
    print(f"Checking OpenSentinel deployment health at {url}...")

    checks = [
        check_endpoint(url, "/healthz", "Health check"),
        check_endpoint(url, "/readyz", "Readiness check"),
        check_endpoint(
            url,
            "/.well-known/jwks.json",
            "JWKS discovery check",
            lambda body: isinstance(body.get("keys"), list) and len(body["keys"]) >= 1,
        ),
        check_endpoint(
            url,
            "/.well-known/private-token-issuer-directory",
            "Privacy Pass directory check",
            lambda body: isinstance(body.get("token-keys"), list) and len(body["token-keys"]) >= 1,
        ),
        check_endpoint(
            url,
            "/challenge",
            "Challenge issuance check",
            lambda body: bool(body.get("challenge_id")) and bool(body.get("session_key")),
        ),
    ]

    if all(checks):
        print("All deployment health checks passed successfully.")
        sys.exit(0)
    else:
        print("Some deployment health checks failed.")
        sys.exit(1)
