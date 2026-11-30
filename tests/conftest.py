from __future__ import annotations

import base64
import json
import time

import jwt
import pytest
from fastapi.testclient import TestClient
from itsdangerous import TimestampSigner
from sqlalchemy.orm import Session

from app import services as svc
from app.config import Settings
from app.main import create_app
from app.vault_client import SecurityGovernanceError, VaultAgenticIAMClient

SECRET = "test-secret"


def make_settings(**kw) -> Settings:
    base = dict(
        public_base_url="http://testserver",
        oidc_client_id="cid",
        oidc_client_secret="csecret",
        session_secret=SECRET,
        jwt_secret=SECRET,
        database_url="sqlite://",
        daily_limit_cents=100_000,
    )
    base.update(kw)
    return Settings(**base)


@pytest.fixture()
def app():
    application = create_app(make_settings())
    application.state.vault = FakeVault(application.state.settings)
    with TestClient(application):
        yield application


@pytest.fixture()
def db(app) -> Session:
    with app.state.session_factory() as s:
        yield s


def claims(name: str, sub: str | None = None) -> dict:
    return {
        "sub": sub or f"sub-{name}",
        "preferred_username": name,
        "name": name.title(),
        "email": f"{name}@example.org",
    }


@pytest.fixture()
def provision(app, db):
    def _p(name: str):
        return svc.provision_customer(db, claims(name), app.state.settings)

    return _p


def login_client(app, customer_id: int, iat: float | None = None) -> TestClient:
    """Client carrying a validly signed session cookie, as if the OIDC callback had succeeded."""
    c = TestClient(app, follow_redirects=False)
    session = {"cid": customer_id, "csrf": "tok"}
    if iat is not None:
        session["iat"] = iat
    payload = base64.b64encode(json.dumps(session).encode())
    c.cookies.set("nb_session", TimestampSigner(SECRET).sign(payload).decode())
    return c


class FakeVault(VaultAgenticIAMClient):
    """Offline stand-in for Vault: mirrors the nb-customer-delegated policy (templated on entity name)."""

    @staticmethod
    def _claims(token: str) -> dict:
        try:
            return jwt.decode(token, options={"verify_signature": False})
        except jwt.PyJWTError:
            raise SecurityGovernanceError("Token rejected by Vault (invalid, expired or unknown agent/user).") from None

    def _lookup(self, token: str) -> dict:
        c = self._claims(token)
        if c.get("exp", 0) < time.time():
            raise SecurityGovernanceError("Token rejected by Vault (invalid, expired or unknown agent/user).")
        return {"entity_id": "ent-" + c["preferred_username"], "policies": ["default"]}

    def _probe(self, token: str, path: str, capability: str) -> tuple[int, str]:
        """Mirror Vault: user policy first, then the (simulated) agent ceiling."""
        c = self._claims(token)
        name = c["preferred_username"].split("@")[0]
        if c.get("test_role") == "admin":
            return 204, ""
        rules = {
            "accounts": ["read"], "limit": ["read"], "beneficiaries": ["read", "create", "update"],
            "transfers": ["create", "update"],
        }
        need = "read" if capability == "read" else ("create", "update")
        parts = path.split("/")
        if not (len(parts) >= 3 and parts[0] == "customers" and parts[1] == name):
            return 403, "permission denied"
        granted = rules.get(parts[2], [])
        if not (need in granted if isinstance(need, str) else any(n in granted for n in need)):
            return 403, "permission denied"
        if c.get("test_ceiling") == "read-only" and capability != "read":
            return 403, "CEILING_POLICY_DENIED: actor ceiling policy denied permission"
        return 204, ""


def create_test_token(
    settings: Settings,
    username: str,
    role: str = "customer",
    agent_id: str = "northbridge_assistant_new",
    scopes: list[str] | None = None,
    ttl: int = 300,
    ceiling: str = "",
) -> str:
    """Mint a stand-in for the Verify OBO token (Vault is faked in tests)."""
    now = int(time.time())
    return jwt.encode(
        {
            "sub": "verify-" + username,
            "preferred_username": f"{username}@example.org",
            "act": {"client_id": settings.assistant_identity_client_id or agent_id},
            "test_role": role,
            "test_ceiling": ceiling,
            "iat": now,
            "exp": now + ttl,
            "jti": "t-" + username,
        },
        "test",
        algorithm="HS256",
    )
