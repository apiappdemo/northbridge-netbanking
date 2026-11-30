from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app import services as svc
from app.main import create_app

from .conftest import FakeVault, create_test_token, login_client, make_settings


@pytest.fixture()
def agent_app():
    application = create_app(make_settings())
    application.state.vault = FakeVault(application.state.settings)
    with TestClient(application):
        yield application


@pytest.fixture()
def agent_db(agent_app):
    with agent_app.state.session_factory() as s:
        yield s


def _seed(app, db, *names):
    return [
        svc.provision_customer(
            db,
            {"sub": f"s-{n}", "preferred_username": n, "name": n.title()},
            app.state.settings,
        )
        for n in names
    ]


def test_agent_api_requires_bearer_token(agent_app, agent_db):
    _seed(agent_app, agent_db, "bob")
    c = TestClient(agent_app)
    # Missing authorization header
    assert c.get("/agent-api/v1/customers/bob/accounts").status_code == 401
    # Invalid token string
    assert c.get("/agent-api/v1/customers/bob/accounts", headers={"Authorization": "Bearer invalid"}).status_code == 401

    # Valid task token
    token = create_test_token(agent_app.state.settings, "bob")
    r = c.get("/agent-api/v1/customers/bob/accounts", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200
    assert r.json()["customer"] == "bob"


def test_agent_api_rejects_expired_token(agent_app, agent_db):
    _seed(agent_app, agent_db, "bob")
    c = TestClient(agent_app)
    expired_token = create_test_token(agent_app.state.settings, "bob", ttl=-10)
    r = c.get("/agent-api/v1/customers/bob/accounts", headers={"Authorization": f"Bearer {expired_token}"})
    assert r.status_code == 401
    assert "expired" in r.json()["detail"].lower()


def test_governed_agent_transfers_and_audit(agent_app, agent_db):
    bob, alice = _seed(agent_app, agent_db, "bob", "alice")
    c = TestClient(agent_app)
    s = agent_app.state.settings
    token = create_test_token(s, "bob")
    auth_header = {"Authorization": f"Bearer {token}"}

    b_chk = c.get("/agent-api/v1/customers/bob/accounts", headers=auth_header).json()["accounts"][0]["account_number"]
    own_sav = c.get("/agent-api/v1/customers/bob/accounts", headers=auth_header).json()["accounts"][1]["account_number"]

    r = c.post(
        "/agent-api/v1/customers/bob/transfers",
        headers=auth_header,
        json={"from_account": b_chk, "to_account": own_sav, "amount": 25.0, "description": "Savings boost"},
    )
    assert r.status_code == 200
    assert r.json()["status"] == "completed"

    ev = svc.list_audit(agent_db, bob)[0]
    assert ev.action == "TRANSFER"
    assert ev.channel == "agent_governed"
    assert ev.agent_id == "northbridge_assistant_new"
    assert ev.delegated_user == "bob"
    assert ev.governance_status == "ALLOWED"


def test_assistant_page_and_csrf(agent_app, agent_db):
    (bob,) = _seed(agent_app, agent_db, "bob")
    c = login_client(agent_app, bob.id)
    assert c.get("/assistant").status_code == 200
    assert c.post("/assistant/message", json={"message": "hi"}).status_code == 403
    r = c.post("/assistant/message", json={"message": "hi"}, headers={"X-CSRF-Token": "tok"})
    assert r.status_code == 503  # wxO not configured in test settings
