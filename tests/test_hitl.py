"""Human-in-the-loop (HITL) approval tests for agent transfers above the threshold."""
from __future__ import annotations

import threading
import time

import pytest
from fastapi.testclient import TestClient

from app import services as svc
from app.main import create_app

from .conftest import FakeVault, create_test_token, login_client, make_settings


def _make_app(**kw):
    application = create_app(make_settings(hitl_wait_seconds=0.3, **kw))
    application.state.vault = FakeVault(application.state.settings)
    return application


@pytest.fixture()
def app():
    application = _make_app()
    with TestClient(application):
        yield application


@pytest.fixture()
def db(app):
    with app.state.session_factory() as s:
        yield s


def _seed(app, db):
    alice = svc.provision_customer(db, {"sub": "s-alice", "preferred_username": "alice", "name": "Alice"}, app.state.settings)
    bob = svc.provision_customer(db, {"sub": "s-bob", "preferred_username": "bob", "name": "Bob"}, app.state.settings)
    bob_chk = svc.list_accounts(db, bob)[0].number
    svc.add_beneficiary(db, alice, "Bob", bob_chk)
    return alice, bob, svc.list_accounts(db, alice)[0].number, bob_chk


def _post(c, token, src, dst, amount):
    return c.post(
        "/agent-api/v1/customers/alice/transfers",
        headers={"Authorization": f"Bearer {token}"},
        json={"from_account": src, "to_account": dst, "amount": amount},
    )


def test_agent_transfer_at_or_below_threshold_needs_no_approval(app, db):
    alice, _bob, src, dst = _seed(app, db)
    c = TestClient(app)
    token = create_test_token(app.state.settings, "alice")
    r = _post(c, token, src, dst, 100.0)  # exactly the threshold: not above it
    assert r.status_code == 200
    assert svc.list_approvals(db, alice, app.state.settings) == ([], [])


def test_agent_transfer_above_threshold_pauses_until_human_approves(app, db):
    alice, _bob, src, dst = _seed(app, db)
    s = app.state.settings
    c = TestClient(app)
    token = create_test_token(s, "alice")

    r = _post(c, token, src, dst, 200.0)  # nobody approves within the wait window
    assert r.status_code == 409
    assert "Human approval required" in r.json()["detail"]
    assert svc.account_by_number(db, alice, src).balance_cents == 250_000  # nothing moved

    pending, _ = svc.list_approvals(db, alice, s)
    assert len(pending) == 1 and pending[0].amount_cents == 20_000

    # A retry by the agent reuses the same request instead of stacking a new one
    assert _post(c, token, src, dst, 200.0).status_code == 409
    assert len(svc.list_approvals(db, alice, s)[0]) == 1

    svc.decide_approval(db, alice, s, pending[0].id, True)
    r = _post(c, token, src, dst, 200.0)
    assert r.status_code == 200 and r.json()["status"] == "completed"
    db.expire_all()
    assert svc.account_by_number(db, alice, src).balance_cents == 230_000

    audited = {e.governance_status for e in svc.list_audit(db, alice)}
    assert {"PENDING_HUMAN_APPROVAL", "APPROVED_BY_HUMAN", "ALLOWED_HUMAN_APPROVED"} <= audited

    # The approval releases exactly one transfer: the next identical request needs a fresh approval
    assert _post(c, token, src, dst, 200.0).status_code == 409


def test_human_denial_blocks_the_transfer(app, db):
    alice, _bob, src, dst = _seed(app, db)
    s = app.state.settings
    c = TestClient(app)
    token = create_test_token(s, "alice")
    assert _post(c, token, src, dst, 150.0).status_code == 409
    req = svc.list_approvals(db, alice, s)[0][0]
    svc.decide_approval(db, alice, s, req.id, False)

    r = _post(c, token, src, dst, 150.0)
    assert r.status_code == 403
    assert "Human approval declined" in r.json()["detail"]
    db.expire_all()
    assert svc.account_by_number(db, alice, src).balance_cents == 250_000
    assert "DENIED_BY_HUMAN" in {e.governance_status for e in svc.list_audit(db, alice)}


def test_approval_during_the_wait_releases_the_blocked_call(db):
    application = _make_app()
    application.state.settings = make_settings(hitl_wait_seconds=8.0)
    application.state.vault = FakeVault(application.state.settings)
    with TestClient(application) as c:
        with application.state.session_factory() as s0:
            alice, _bob, src, dst = _seed(application, s0)
            alice_id = alice.id
        token = create_test_token(application.state.settings, "alice")

        def approve_soon():
            sf = application.state.session_factory
            deadline = time.time() + 6
            while time.time() < deadline:
                with sf() as s:
                    cust = s.get(svc.Customer, alice_id)
                    pending, _ = svc.list_approvals(s, cust, application.state.settings)
                    if pending:
                        svc.decide_approval(s, cust, application.state.settings, pending[0].id, True)
                        return
                time.sleep(0.2)

        t = threading.Thread(target=approve_soon)
        t.start()
        r = _post(c, token, src, dst, 300.0)
        t.join()
    assert r.status_code == 200
    assert r.json()["amount"] == 300.0


def test_only_the_account_holder_can_decide(app, db):
    alice, bob, src, dst = _seed(app, db)
    s = app.state.settings
    c = TestClient(app)
    assert _post(c, create_test_token(s, "alice"), src, dst, 200.0).status_code == 409
    req = svc.list_approvals(db, alice, s)[0][0]
    with pytest.raises(svc.NotFound):
        svc.decide_approval(db, bob, s, req.id, True)


def test_pre_checks_run_before_asking_the_human(app, db):
    alice, _bob, src, dst = _seed(app, db)
    c = TestClient(app)
    r = _post(c, create_test_token(app.state.settings, "alice"), src, dst, 5000.0)  # over the daily limit and funds
    assert r.status_code == 400
    assert svc.list_approvals(db, alice, app.state.settings) == ([], [])


def test_threshold_zero_disables_hitl():
    application = _make_app(hitl_threshold_cents=0)
    with TestClient(application) as c:
        with application.state.session_factory() as s0:
            _alice, _bob, src, dst = _seed(application, s0)
        r = _post(c, create_test_token(application.state.settings, "alice"), src, dst, 500.0)
        assert r.status_code == 200


def test_hitl_web_page_data_and_decision(app, db):
    alice, _bob, src, dst = _seed(app, db)
    s = app.state.settings
    agent = TestClient(app)
    assert _post(agent, create_test_token(s, "alice"), src, dst, 200.0).status_code == 409

    web = login_client(app, alice.id)
    assert web.get("/hitl").status_code == 200
    assert 'href="/hitl"' in web.get("/hitl").text
    data = web.get("/hitl/data").json()
    assert len(data["pending"]) == 1
    rid = data["pending"][0]["id"]

    assert web.post(f"/hitl/{rid}/decision", json={"approve": True}).status_code == 403  # CSRF required
    ok = web.post(f"/hitl/{rid}/decision", json={"approve": True}, headers={"X-CSRF-Token": "tok"})
    assert ok.status_code == 200 and ok.json()["status"] == "APPROVED"
    again = web.post(f"/hitl/{rid}/decision", json={"approve": False}, headers={"X-CSRF-Token": "tok"})
    assert again.status_code == 409


def test_assistant_conversation_survives_navigation_while_waiting_for_approval(monkeypatch):
    import base64
    import json

    from itsdangerous import TimestampSigner

    from app.vault_client import VaultAgenticIAMClient
    from app.wxo import AgentReply, WxoClient

    release = threading.Event()

    async def slow_ask(self, message, thread_id=None, task_token=None, signed_in_user=None, timeout=120.0):
        import asyncio

        while not release.is_set():
            await asyncio.sleep(0.05)
        return AgentReply("Transfer of $200.00 completed.", "thread-1", [{"name": "transfer_money_new", "args": {}}])

    monkeypatch.setattr(WxoClient, "ask", slow_ask)
    monkeypatch.setattr(VaultAgenticIAMClient, "delegated_token", lambda self, tok, which="assistant": "obo")

    application = create_app(make_settings(wxo_url="http://wxo", wxo_api_key="k", wxo_agent_id="a"))
    with TestClient(application):
        with application.state.session_factory() as s:
            alice = svc.provision_customer(s, {"sub": "s-alice", "preferred_username": "alice", "name": "Alice"}, application.state.settings)
            alice_id = alice.id
        application.state.user_tokens["sid"] = ("user-token", time.time() + 600)
        cookie = TimestampSigner("test-secret").sign(
            base64.b64encode(json.dumps({"cid": alice_id, "csrf": "tok", "tsid": "sid"}).encode())
        ).decode()

        def client():
            c = TestClient(application, follow_redirects=False)
            c.cookies.set("nb_session", cookie)
            return c

        result = {}

        def send():
            result["r"] = client().post("/assistant/message", json={"message": "send 200"}, headers={"X-CSRF-Token": "tok"})

        t = threading.Thread(target=send)
        t.start()
        try:
            c2 = client()  # "the user opened the HITL tab and came back": a brand-new page load
            deadline = time.time() + 5
            while time.time() < deadline:
                h = c2.get("/assistant/history").json()
                if h["pending"]:
                    break
                time.sleep(0.05)
            assert h["pending"] is True
            assert h["messages"] == [{"role": "me", "text": "send 200"}]
        finally:
            release.set()
            t.join(timeout=10)

        assert result["r"].status_code == 200
        h = c2.get("/assistant/history").json()
        assert h["pending"] is False
        assert [m["role"] for m in h["messages"]] == ["me", "bot"]
        assert h["messages"][1]["text"] == "Transfer of $200.00 completed."

        assert c2.post("/assistant/reset", headers={"X-CSRF-Token": "tok"}).status_code == 200
        assert c2.get("/assistant/history").json() == {"messages": [], "pending": False}
