"""IBM Agent Identity (Verify) on-behalf-of exchange and HashiCorp Vault Enterprise enforcement.

Flow (see current_status.md):
1. The signed-in customer's Verify access token is kept server-side (it carries ``may_act``).
2. For every assistant request the app obtains the agent identity app's ``client_credentials`` token
   (actor token) and exchanges it with the customer token for an OBO task token
   (RFC 8693, ``private_key_jwt`` client authentication, OBO application).
3. The tools present that OBO JWT to this API. Vault validates it (JWT profile ``verify``),
   resolves the customer entity (``auth/token/lookup-self``) and enforces, on a REAL request to the
   ``netbanking/`` mount, the ``nb-customer-delegated`` user policy AND the agent's OBO ceiling
   policy. (``sys/capabilities-self`` ignores ceilings, so it is not used.) The app never trusts a
   username from a prompt or from the URL.
"""
from __future__ import annotations

import logging
import time
import uuid
from dataclasses import dataclass
from typing import Any

import httpx
import jwt

from .config import Settings

log = logging.getLogger("netbanking.vault")

ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"


class SecurityGovernanceError(Exception):
    """Raised when token exchange, validation or a governance policy check fails."""


@dataclass(frozen=True)
class AgentCreds:
    name: str
    client_id: str  # OBO application
    identity_client_id: str  # agent identity application (actor)
    kid: str
    private_key: str


def username_from_claims(claims: dict[str, Any]) -> str:
    raw = str(claims.get("preferred_username") or claims.get("sub") or "")
    return raw.split("@")[0].strip().lower()


class VaultAgenticIAMClient:
    def __init__(self, settings: Settings):
        self.s = settings
        self._actor_cache: dict[str, tuple[str, float]] = {}

    # ------------------------------------------------------------------ agent registry
    def agent(self, which: str) -> AgentCreds:
        s = self.s
        if which == "ops":
            c = AgentCreds(s.ops_agent_id, s.ops_client_id, s.ops_identity_client_id, s.ops_kid, s.ops_private_key)
        else:
            c = AgentCreds(
                s.assistant_agent_id, s.assistant_client_id, s.assistant_identity_client_id,
                s.assistant_kid, s.assistant_private_key,
            )
        if not (c.client_id and c.identity_client_id and c.private_key):
            raise SecurityGovernanceError(f"Agent identity for '{which}' is not configured.")
        return c

    def agent_name_for(self, identity_client_id: str) -> str:
        s = self.s
        if identity_client_id and identity_client_id == s.ops_identity_client_id:
            return s.ops_agent_id
        if identity_client_id and identity_client_id == s.assistant_identity_client_id:
            return s.assistant_agent_id
        return identity_client_id or "unknown_agent"

    # ------------------------------------------------------------------ Verify: actor token + OBO exchange
    def _assertion(self, client_id: str, creds: AgentCreds) -> dict[str, str]:
        now = int(time.time())
        token = jwt.encode(
            {"iss": client_id, "sub": client_id, "aud": self.s.verify_token_url,
             "iat": now, "exp": now + 60, "jti": str(uuid.uuid4())},
            creds.private_key,
            algorithm="RS256",
            headers={"kid": creds.kid},
        )
        return {"client_id": client_id, "client_assertion_type": ASSERTION_TYPE, "client_assertion": token}

    def _post_token(self, data: dict[str, str]) -> dict[str, Any]:
        try:
            r = httpx.post(self.s.verify_token_url, data=data, timeout=20)
        except httpx.HTTPError as exc:
            raise SecurityGovernanceError(f"Verify token endpoint unreachable: {exc}") from exc
        if r.status_code != 200:
            try:
                err = r.json()
            except ValueError:
                err = {}
            log.warning("Verify token request failed: %s %s", r.status_code, err.get("error_description", ""))
            raise SecurityGovernanceError(
                f"Verify rejected the token request ({r.status_code}): {err.get('error_description') or err.get('error') or 'unknown'}"
            )
        return r.json()

    def actor_token(self, creds: AgentCreds) -> str:
        cached = self._actor_cache.get(creds.name)
        if cached and cached[1] - 30 > time.time():
            return cached[0]
        body = self._post_token({"grant_type": "client_credentials", **self._assertion(creds.identity_client_id, creds)})
        tok = body["access_token"]
        self._actor_cache[creds.name] = (tok, time.time() + int(body.get("expires_in", 300)))
        return tok

    def delegated_token(self, user_access_token: str, which: str = "assistant") -> str:
        """Exchange the customer's token + the agent's actor token for an OBO task token."""
        creds = self.agent(which)
        body = self._post_token({
            "grant_type": TOKEN_EXCHANGE,
            "subject_token": user_access_token,
            "subject_token_type": ACCESS_TOKEN_TYPE,
            "actor_token": self.actor_token(creds),
            "actor_token_type": ACCESS_TOKEN_TYPE,
            **self._assertion(creds.client_id, creds),
        })
        return body["access_token"]

    # ------------------------------------------------------------------ Vault: validation + policy enforcement
    def _vault_headers(self, token: str) -> dict[str, str]:
        h = {"X-Vault-Token": token}
        if self.s.vault_namespace:
            h["X-Vault-Namespace"] = self.s.vault_namespace
        return h

    def _lookup(self, token: str) -> dict[str, Any]:
        """Return Vault's token lookup data. Vault validates signature, issuer, expiry and actor."""
        try:
            r = httpx.get(
                f"{self.s.vault_addr.rstrip('/')}/v1/auth/token/lookup-self",
                headers=self._vault_headers(token), timeout=10,
            )
        except httpx.HTTPError as exc:
            raise SecurityGovernanceError(f"Vault unreachable: {exc}") from exc
        if r.status_code != 200:
            raise SecurityGovernanceError("Token rejected by Vault (invalid, expired or unknown agent/user).")
        return r.json().get("data", {})

    def _probe(self, token: str, path: str, capability: str) -> tuple[int, str]:
        """Send a real request to ``netbanking/<path>`` with the OBO token; return (status, body text).

        Vault evaluates the user policy and the agent ceiling before the engine runs, so 403 means
        denied and anything else (200/204/404) means the ACL layers allowed it. Writes only store a
        harmless marker in the demo KV mount; the banking change itself is done by this API.
        """
        method, body = ("GET", None) if capability == "read" else ("PUT", {"probe": "authorize"})
        try:
            r = httpx.request(
                method, f"{self.s.vault_addr.rstrip('/')}/v1/netbanking/{path}",
                headers=self._vault_headers(token), json=body, timeout=10,
            )
        except httpx.HTTPError as exc:
            raise SecurityGovernanceError(f"Vault unreachable: {exc}") from exc
        return r.status_code, r.text

    def verify_token(self, token: str) -> dict[str, Any]:
        """Validate the presented Bearer token with Vault and return its security context."""
        info = self._lookup(token)
        try:
            claims = jwt.decode(token, options={"verify_signature": False})  # already validated by Vault
        except jwt.PyJWTError as exc:
            raise SecurityGovernanceError(f"Malformed token: {exc}") from exc
        act = claims.get("act") or {}
        actor_cid = act.get("client_id") or act.get("sub") or ""
        return {
            "sub": username_from_claims(claims),
            "verify_sub": claims.get("sub"),
            "act": {"sub": self.agent_name_for(actor_cid), "client_id": actor_cid},
            "entity_id": info.get("entity_id"),
            "policies": info.get("policies") or [],
            "jti": claims.get("jti"),
            "raw_token": token,
        }

    def authorize(self, ctx: dict[str, Any], path: str, capability: str) -> tuple[bool, str]:
        """Return (allowed, layer) for ``capability`` on ``netbanking/<path>``.

        ``layer`` is ``""`` when allowed, ``"ceiling"`` when the agent's OBO ceiling denied it
        (``CEILING_POLICY_DENIED``) and ``"policy"`` when the user policy denied it.
        """
        status, text = self._probe(ctx["raw_token"], path, capability)
        if status in (200, 204, 404):
            return True, ""
        if status == 403:
            return False, "ceiling" if "CEILING_POLICY_DENIED" in text else "policy"
        raise SecurityGovernanceError(f"Vault policy check failed (HTTP {status}).")
