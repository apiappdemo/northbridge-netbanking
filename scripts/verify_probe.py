"""Probe IBM Verify token endpoint with private_key_jwt. Prints claims only, never the token.

Usage: verify_probe.py <client_id> <key_file_in_~/.northbridge-agent-keys> [kid|-]
Runs a client_credentials request (identity-app check).
"""
import base64
import json
import sys
import time
import uuid
from pathlib import Path

import httpx
import jwt

TOKEN_URL = "https://wweelab.verify.ibm.com/oauth2/token"
KEYDIR = Path.home() / ".northbridge-agent-keys"
ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"


def assertion(client_id: str, key_file: str, kid: str | None, alg: str = "RS256") -> str:
    now = int(time.time())
    headers = {"kid": kid} if kid else {}
    return jwt.encode(
        {"iss": client_id, "sub": client_id, "aud": TOKEN_URL, "iat": now, "exp": now + 60, "jti": str(uuid.uuid4())},
        (KEYDIR / key_file).read_text(),
        algorithm=alg,
        headers=headers,
    )


def claims(token: str) -> dict:
    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


def post(data: dict):
    r = httpx.post(TOKEN_URL, data=data, timeout=30)
    try:
        return r.status_code, r.json()
    except ValueError:
        return r.status_code, r.text


if __name__ == "__main__":
    cid, keyf = sys.argv[1], sys.argv[2]
    kid = sys.argv[3] if len(sys.argv) > 3 and sys.argv[3] != "-" else None
    code, body = post({
        "grant_type": "client_credentials",
        "client_id": cid,
        "client_assertion_type": ASSERTION_TYPE,
        "client_assertion": assertion(cid, keyf, kid),
    })
    print("HTTP", code)
    if isinstance(body, dict) and "access_token" in body:
        tok = body["access_token"]
        is_jwt = tok.count(".") == 2
        print("token_type", body.get("token_type"), "expires_in", body.get("expires_in"), "is_jwt", is_jwt)
        if is_jwt:
            print(json.dumps(claims(tok), indent=2))
    else:
        print(json.dumps(body, indent=2) if isinstance(body, dict) else str(body)[:500])
