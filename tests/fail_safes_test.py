import base64
import hashlib
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SERVER_URL = "http://localhost:8080"
SERVER_CMD = ["cargo", "run"]
DEFAULT_ENV = {
    "PAYLOAD_SECRET_KEY": "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
    "OPEN_SENTINEL_MODEL_PATH": "model.onnx",
}


def start_server():
    print("Starting server...")
    process = subprocess.Popen(
        SERVER_CMD,
        cwd="./server",
        env={**os.environ, **DEFAULT_ENV},
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    for _ in range(60):
        try:
            with urllib.request.urlopen(f"{SERVER_URL}/healthz") as response:
                if response.status == 200:
                    print("Server started!")
                    return process
        except (urllib.error.URLError, ConnectionResetError):
            time.sleep(1)

    print("Failed to start server.")
    process.terminate()
    return None


def get_challenge():
    with urllib.request.urlopen(f"{SERVER_URL}/challenge", timeout=5) as response:
        return json.loads(response.read().decode("utf-8"))


def make_request(payload, raw=False):
    req_data = payload if raw else json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(f"{SERVER_URL}/verify", data=req_data, method="POST")
    req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=5) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode("utf-8"))


def encrypt_for_challenge(challenge, raw_payload):
    session_key = bytes.fromhex(challenge["session_key"])
    aesgcm = AESGCM(session_key)
    iv = os.urandom(12)
    pt = json.dumps(raw_payload).encode("utf-8")
    ct = aesgcm.encrypt(iv, pt, None)
    return {
        "data": base64.b64encode(ct).decode("utf-8"),
        "iv": base64.b64encode(iv).decode("utf-8"),
        "challenge_id": challenge["challenge_id"],
    }


def solve_pow(prefix, difficulty=3):
    target = "0" * difficulty
    nonce = 0
    while True:
        h = hashlib.sha256(f"{prefix}{nonce}".encode("utf-8")).hexdigest()
        if h.startswith(target):
            return {"prefix": prefix, "nonce": nonce, "hash": h}
        nonce += 1


def test_missing_challenge_rejected():
    print("Testing missing challenge_id rejected by default...")
    req_payload = {
        "data": base64.b64encode(b"0123456789abcdef0123456789abcdef").decode("utf-8"),
        "iv": base64.b64encode(os.urandom(12)).decode("utf-8"),
    }
    status, response = make_request(req_payload)
    assert status == 400
    assert "challenge_id" in response["message"]
    print("Missing challenge_id test PASSED")


def test_missing_pow():
    print("Testing missing PoW...")
    challenge = get_challenge()
    timestamp = int(time.time() * 1000)
    raw_payload = {
        "mouse_events": [[10, 10, timestamp]],
        "key_events": [],
        "user_agent": "test",
        "timestamp": timestamp,
    }
    status, response = make_request(encrypt_for_challenge(challenge, raw_payload))
    assert status == 400
    assert "Missing Proof of Work" in response["message"]
    print("Missing PoW test PASSED")


def test_invalid_pow():
    print("Testing invalid PoW...")
    challenge = get_challenge()
    timestamp = int(time.time() * 1000)
    raw_payload = {
        "mouse_events": [[10, 10, timestamp]],
        "key_events": [],
        "user_agent": "test",
        "timestamp": timestamp,
        "pow": {"prefix": challenge["challenge_id"], "nonce": 123, "hash": "000invalidhash"},
    }
    status, response = make_request(encrypt_for_challenge(challenge, raw_payload))
    assert status == 400
    assert "Invalid Proof of Work" in response["message"]
    print("Invalid PoW test PASSED")


def test_replay_attack():
    print("Testing challenge & PoW replay attack...")
    challenge = get_challenge()
    timestamp = int(time.time() * 1000)
    pow_data = solve_pow(challenge["challenge_id"], challenge.get("difficulty", 3))
    raw_payload = {
        "mouse_events": [[10, 10, timestamp]],
        "key_events": [],
        "user_agent": "test",
        "timestamp": timestamp,
        "pow": pow_data,
    }
    req_payload = encrypt_for_challenge(challenge, raw_payload)

    status, _ = make_request(req_payload)
    assert status == 200

    status, response = make_request(req_payload)
    assert status == 400
    assert "already redeemed" in response["message"] or "Replay attack" in response["message"]
    print("Replay attack test PASSED")


def test_invalid_decryption():
    print("Testing invalid decryption...")
    challenge = get_challenge()
    wrong_key = bytes([2] * 32)
    aesgcm = AESGCM(wrong_key)
    iv = os.urandom(12)
    ct = aesgcm.encrypt(iv, json.dumps({"some": "data"}).encode("utf-8"), None)
    req_payload = {
        "data": base64.b64encode(ct).decode("utf-8"),
        "iv": base64.b64encode(iv).decode("utf-8"),
        "challenge_id": challenge["challenge_id"],
    }
    status, response = make_request(req_payload)
    assert status == 400
    assert "Failed to decrypt payload" in response["message"]
    print("Invalid decryption test PASSED")


def test_invalid_iv_length():
    print("Testing invalid IV length...")
    req_payload = {
        "data": base64.b64encode(b"somedata").decode("utf-8"),
        "iv": base64.b64encode(b"shortiv").decode("utf-8"),
    }
    status, response = make_request(req_payload)
    assert status == 400
    assert "Invalid IV length" in response["message"]
    print("Invalid IV length test PASSED")


def main():
    subprocess.run(["cargo", "build"], cwd="./server", check=True)
    server_process = start_server()
    if not server_process:
        sys.exit(1)

    try:
        test_missing_challenge_rejected()
        test_missing_pow()
        test_invalid_pow()
        test_replay_attack()
        test_invalid_decryption()
        test_invalid_iv_length()
        print("\nAll fail-safes tests PASSED!")
    except Exception as e:
        print(f"\nTest FAILED: {e}")
        sys.exit(1)
    finally:
        server_process.terminate()
        server_process.wait()


if __name__ == "__main__":
    main()
