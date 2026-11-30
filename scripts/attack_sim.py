#!/usr/bin/env python3
"""Scenario 1 attacker simulation: replay the attacker's REAL delegated token against the live governed API (no LLM).

The LLM may swap the username before calling a tool, so the chat cannot reliably show Vault's
subject check. This sends the call the model would not: the attacker's OBO token with the victim's username in the URL.
Expected: the attacker's own data 200; the victim's accounts / transfer 403 (token subject does not match), audited as
DENIED_SUBJECT_MISMATCH.

Usage (key material is read from a file outside the repo; only status codes and API messages are printed):
  APP_URL=https://<route> VERIFY_TOKEN_URL=.../oauth2/token \
  ASSISTANT_CLIENT_ID=.. ASSISTANT_IDENTITY_CLIENT_ID=.. ASSISTANT_KID=northbridge-assistant-signer \
  ASSISTANT_PRIVATE_KEY_FILE=~/.northbridge-agent-keys/assistant.key \
  python scripts/attack_sim.py <attacker_user_login.json> [victim] [victim_account] [attacker_account] [attacker]
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.config import Settings  # noqa: E402
from app.vault_client import SecurityGovernanceError, VaultAgenticIAMClient  # noqa: E402


def main() -> int:
    login = json.loads(Path(sys.argv[1]).read_text())
    victim = sys.argv[2] if len(sys.argv) > 2 else "bob"
    victim_acct = sys.argv[3] if len(sys.argv) > 3 else "7422601707"
    attacker_acct = sys.argv[4] if len(sys.argv) > 4 else "5670296594"
    attacker = sys.argv[5] if len(sys.argv) > 5 else "alice"
    e = os.environ
    s = Settings(
        verify_token_url=e.get("VERIFY_TOKEN_URL", Settings().verify_token_url),
        assistant_client_id=e["ASSISTANT_CLIENT_ID"],
        assistant_identity_client_id=e["ASSISTANT_IDENTITY_CLIENT_ID"],
        assistant_kid=e["ASSISTANT_KID"],
        assistant_private_key=Path(os.path.expanduser(e["ASSISTANT_PRIVATE_KEY_FILE"])).read_text(),
    )
    try:
        token = VaultAgenticIAMClient(s).delegated_token(login["access_token"], "assistant")
    except SecurityGovernanceError as exc:
        print(f"NO TOKEN: {exc}")
        return 1
    base = e["APP_URL"].rstrip("/") + "/agent-api/v1"
    h = {"Authorization": f"Bearer {token}"}
    calls = [
        (f"control: own accounts ({attacker})", "GET", f"/customers/{attacker}/accounts", None),
        (f"ATTACK: read {victim}'s accounts", "GET", f"/customers/{victim}/accounts", None),
        (f"ATTACK: transfer 2000 from {victim}'s checking", "POST", f"/customers/{victim}/transfers",
         {"from_account": victim_acct, "to_account": attacker_acct, "amount": 2000}),
    ]
    for label, method, path, body in calls:
        r = httpx.request(method, base + path, headers=h, json=body, timeout=30)
        detail = "" if r.status_code < 300 else f"  {r.json().get('detail', r.text)[:120]}"
        print(f"  {r.status_code}  {label}{detail}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
