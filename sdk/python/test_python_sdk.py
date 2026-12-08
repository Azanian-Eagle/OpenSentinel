import json
import os
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import MagicMock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__))))

from opensentinel.client import OpenSentinelClient
from opensentinel.middleware import OpenSentinelMiddleware


class _MockOpenSentinelHandler(BaseHTTPRequestHandler):
    jwks_fetches = 0
    seen_tokens = set()
    fail_mode = False
    slow_delay = 0.0

    def do_GET(self):
        if self.slow_delay > 0:
            time.sleep(self.slow_delay)
        if self.fail_mode:
            self.send_response(503)
            self.end_headers()
            self.wfile.write(b'{"error":"unavailable"}')
            return

        if self.path.startswith("/challenge"):
            body = {
                "challenge_id": "cid-python-test",
                "expires_at": int(time.time() * 1000) + 60000,
                "difficulty": 3,
                "session_key": "11" * 32,
                "path": self.path,
            }
            self._write_json(200, body)
            return

        if self.path == "/.well-known/jwks.json":
            type(self).jwks_fetches += 1
            body = {
                "keys": [
                    {
                        "kty": "OKP",
                        "crv": "Ed25519",
                        "x": "test_x_key",
                        "kid": f"os-key-{type(self).jwks_fetches}",
                    }
                ]
            }
            self._write_json(200, body)
            return

        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        if self.slow_delay > 0:
            time.sleep(self.slow_delay)
        if self.fail_mode:
            self.send_response(503)
            self.end_headers()
            self.wfile.write(b'{"error":"unavailable"}')
            return

        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
        data = json.loads(raw)

        if self.path == "/compat/siteverify":
            token = data.get("response", "")
            secret = data.get("secret")
            if secret != "sk_live_za":
                self._write_json(200, {"success": False, "error-codes": ["invalid-input-secret"]})
                return
            if token in type(self).seen_tokens:
                self._write_json(200, {"success": False, "error-codes": ["timeout-or-duplicate"]})
                return
            type(self).seen_tokens.add(token)
            self._write_json(
                200,
                {
                    "success": True,
                    "hostname": data.get("expected_hostname", "opensentinel.azanianeagle.co.za"),
                    "action": data.get("expected_action", "login"),
                    "score": 0.92,
                    "error-codes": [],
                },
            )
            return

        if self.path == "/verify":
            self._write_json(200, {"passed": True, "score": 0.91, "risk_tier": "allow"})
            return

        self.send_response(404)
        self.end_headers()

    def _write_json(self, code, obj):
        payload = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format, *args):
        pass


def _start_server(fail_mode=False, slow_delay=0.0):
    class Handler(_MockOpenSentinelHandler):
        pass

    Handler.fail_mode = fail_mode
    Handler.slow_delay = slow_delay
    Handler.jwks_fetches = 0
    Handler.seen_tokens = set()

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, Handler, f"http://127.0.0.1:{server.server_port}"


class TestPythonSDK(unittest.TestCase):
    def test_client_endpoint_normalisation(self):
        client1 = OpenSentinelClient("http://localhost:8080/verify")
        self.assertEqual(client1.endpoint, "http://localhost:8080")
        self.assertEqual(client1.verify_url, "http://localhost:8080/verify")

        client2 = OpenSentinelClient("http://localhost:8080/verify/")
        self.assertEqual(client2.endpoint, "http://localhost:8080")

        client3 = OpenSentinelClient(endpoints=["http://a.local/verify", "http://b.local/"])
        self.assertEqual(client3.endpoints, ["http://a.local", "http://b.local"])

    def test_multi_endpoint_failover_challenge_jwks_and_siteverify(self):
        dead_srv, _, dead_url = _start_server(fail_mode=True)
        live_srv, live_handler, live_url = _start_server(fail_mode=False)

        try:
            client = OpenSentinelClient(
                endpoints=[f"{dead_url}/verify", live_url],
                timeout=2.0,
                max_retries=1,
                backoff_base=0.05,
                jwks_ttl_seconds=60.0,
            )

            # Challenge with tenant sitekey, action, and step_up
            ch = client.get_challenge(sitekey="pk_live_za", action="checkout", step_up=True)
            self.assertEqual(ch["challenge_id"], "cid-python-test")
            self.assertIn("sitekey=pk_live_za", ch["path"])
            self.assertIn("action=checkout", ch["path"])
            self.assertIn("step_up=true", ch["path"])

            # JWKS caching and forced refresh
            j1 = client.get_jwks()
            j2 = client.get_jwks()
            self.assertEqual(live_handler.jwks_fetches, 1)
            self.assertEqual(j1["keys"][0]["kid"], j2["keys"][0]["kid"])

            j3 = client.get_jwks(force_refresh=True)
            self.assertEqual(live_handler.jwks_fetches, 2)
            self.assertEqual(j3["keys"][0]["kid"], "os-key-2")

            # Siteverify enforces secret & one-time redemption
            bad_secret = client.siteverify(secret="wrong", response_token="tok-1")
            self.assertFalse(bad_secret["success"])
            self.assertIn("invalid-input-secret", bad_secret["error-codes"])

            good = client.siteverify(
                secret="sk_live_za",
                response_token="tok-once-1",
                remoteip="127.0.0.1",
                expected_hostname="opensentinel.azanianeagle.co.za",
                expected_action="login",
            )
            self.assertTrue(good["success"])
            self.assertEqual(good["action"], "login")

            replay = client.siteverify(secret="sk_live_za", response_token="tok-once-1")
            self.assertFalse(replay["success"])
            self.assertIn("timeout-or-duplicate", replay["error-codes"])
        finally:
            dead_srv.shutdown()
            dead_srv.server_close()
            live_srv.shutdown()
            live_srv.server_close()

    def test_strict_timeout_enforced(self):
        slow_srv, _, slow_url = _start_server(fail_mode=False, slow_delay=1.2)
        try:
            client = OpenSentinelClient(endpoint=slow_url, timeout=0.25, max_retries=0)
            started = time.monotonic()
            res = client.siteverify(secret="sk_live_za", response_token="tok-slow")
            elapsed = time.monotonic() - started
            self.assertFalse(res["success"])
            self.assertIn("connection-failed", res["error-codes"])
            self.assertLess(elapsed, 1.0)
        finally:
            slow_srv.shutdown()
            slow_srv.server_close()

    def test_middleware_forwards_secret_hostname_and_action(self):
        mock_client = MagicMock()
        mock_client.siteverify.return_value = {"success": True, "score": 0.94}

        middleware = OpenSentinelMiddleware(
            mock_client,
            secret="secret_123",
            expected_hostname="opensentinel.azanianeagle.co.za",
        )
        self.assertEqual(middleware.secret, "secret_123")

        res = middleware._verify_token(
            token="jwt-abc",
            remoteip="203.0.113.5",
            expected_action="checkout",
        )
        self.assertTrue(res["success"])
        mock_client.siteverify.assert_called_once_with(
            secret="secret_123",
            response_token="jwt-abc",
            remoteip="203.0.113.5",
            expected_hostname="opensentinel.azanianeagle.co.za",
            expected_action="checkout",
        )

        # Missing token fails closed without calling server
        missing = middleware._verify_token(token=None)
        self.assertFalse(missing["success"])
        self.assertIn("missing-input-response", missing["error-codes"])


if __name__ == "__main__":
    unittest.main()
