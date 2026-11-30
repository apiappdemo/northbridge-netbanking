#!/usr/bin/env python3
"""Prove Vault user-policy + OBO ceiling enforcement with REAL Verify OBO tokens (no LLM involved).

For each agent it exchanges a user's Verify access token for an OBO token, then sends REAL requests to the
`netbanking/` mount in Vault. Vault evaluates: user baseline policy AND the agent's OBO ceiling policies.
Note: `sys/capabilities-self` does NOT apply the ceiling, so it cannot be used to prove it.

Usage (key material is read from files outside the repo; only status codes are printed):
  VAULT_ADDR=... VAULT_NAMESPACE=eelab \
  ASSISTANT_CLIENT_ID=.. ASSISTANT_IDENTITY_CLIENT_ID=.. ASSISTANT_KID=northbridge-assistant-signer \
  ASSISTANT_PRIVATE_KEY_FILE=~/.northbridge-agent-keys/assistant.key \
  OPS_CLIENT_ID=.. OPS_IDENTITY_CLIENT_ID=.. OPS_KID=northbridge-ops-signer \
  OPS_PRIVATE_KEY_FILE=~/.northbridge-agent-keys/ops.key \
  python scripts/prove_ceiling.py <user_login.json> [target_username]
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

CALLS = [
    ("read accounts", "GET", "customers/{u}/accounts", None),
    ("read limit", "GET", "customers/{u}/limit", None),
    ("add beneficiary", "POST", "customers/{u}/beneficiaries", {"name": "x"}),
    ("create transfer", "POST", "customers/{u}/transfers", {"amount": 100}),
    ("ADMIN set limit", "PUT", "admin/customers/{u}/limit", {"daily_limit": 5000}),
    ("read OTHER user ({o})", "GET", "customers/{o}/accounts", None),
]


def _read(env_name: str) -> str:
    return Path(os.path.expanduser(os.environ[env_name])).read_text()


def _verdict(r: httpx.Response) -> str:
    if r.status_code < 300:
        return "ALLOWED"
    return "DENIED by agent OBO CEILING" if "CEILING_POLICY_DENIED" in r.text else "DENIED by user policy"


def main() -> int:
    login = json.loads(Path(sys.argv[1]).read_text())
    target = sys.argv[2] if len(sys.argv) > 2 else "bob"
    other = "alice" if target == "bob" else "bob"  # a different customer, to prove cross-customer access is denied
    e = os.environ
    s = Settings(
        vault_addr=e["VAULT_ADDR"],
        vault_namespace=e.get("VAULT_NAMESPACE", ""),
        assistant_client_id=e["ASSISTANT_CLIENT_ID"],
        assistant_identity_client_id=e["ASSISTANT_IDENTITY_CLIENT_ID"],
        assistant_kid=e["ASSISTANT_KID"],
        assistant_private_key=_read("ASSISTANT_PRIVATE_KEY_FILE"),
        ops_client_id=e["OPS_CLIENT_ID"],
        ops_identity_client_id=e["OPS_IDENTITY_CLIENT_ID"],
        ops_kid=e["OPS_KID"],
        ops_private_key=_read("OPS_PRIVATE_KEY_FILE"),
    )
    vc = VaultAgenticIAMClient(s)
    for which in ("assistant", "ops"):
        print(f"\n== {which} agent acting for {target}")
        try:
            token = vc.delegated_token(login["access_token"], which)
        except SecurityGovernanceError as exc:
            print(f"  NO TOKEN  Verify refused the on-behalf-of exchange: {exc}")
            continue
        headers = {"X-Vault-Token": token, "X-Vault-Namespace": s.vault_namespace}
        for label, method, tmpl, body in CALLS:
            path = tmpl.format(u=target, o=other)
            label = label.format(o=other)
            r = httpx.request(method, f"{s.vault_addr.rstrip('/')}/v1/netbanking/{path}", headers=headers, json=body, timeout=15)
            print(f"  {r.status_code}  {label:<22} {_verdict(r)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
