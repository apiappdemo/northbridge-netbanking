from __future__ import annotations

import re

from fastapi.testclient import TestClient

from app import services as svc

from .conftest import login_client


def test_health(app):
    c = TestClient(app)
    assert c.get("/healthz").json() == {"status": "ok"}
    assert c.get("/readyz").json()["status"] == "ready"


def test_unauthenticated_redirects_to_login(app):
    c = TestClient(app, follow_redirects=False)
    for path in ("/dashboard", "/transfer", "/bills", "/beneficiaries", "/admin", "/accounts/1"):
        r = c.get(path)
        assert r.status_code == 303 and r.headers["location"] == "/login", path
    page = c.get("/login")
    assert page.status_code == 200 and "Sign in with IBM Verify" in page.text


def test_auth_login_redirects_to_verify_with_pkce(app):
    c = TestClient(app, follow_redirects=False)
    client = app.state.oauth.verify
    client.server_metadata = {
        "issuer": "https://wweelab.verify.ibm.com/oauth2",
        "authorization_endpoint": "https://wweelab.verify.ibm.com/oauth2/authorize",
        "token_endpoint": "https://wweelab.verify.ibm.com/oauth2/token",
        "jwks_uri": "https://wweelab.verify.ibm.com/oauth2/jwks",
    }
    r = c.get("/auth/login")
    assert r.status_code == 302
    loc = r.headers["location"]
    assert loc.startswith("https://wweelab.verify.ibm.com/oauth2/authorize?")
    assert "code_challenge_method=S256" in loc and "redirect_uri=http%3A%2F%2Ftestserver%2Fauth%2Fcallback" in loc
    assert "client_id=cid" in loc and "scope=openid+profile+email" in loc


def test_dashboard_and_pages_render(app, db, provision):
    bob = provision("bob")
    c = login_client(app, bob.id)
    r = c.get("/dashboard")
    assert r.status_code == 200 and "Everyday Checking" in r.text and "Welcome, Bob" in r.text
    assert "Content-Security-Policy" in r.headers and r.headers["X-Frame-Options"] == "DENY"
    acct = svc.list_accounts(db, bob)[0]
    for path in (f"/accounts/{acct.id}", "/transfer", "/bills", "/beneficiaries", "/activity", "/profile"):
        assert c.get(path).status_code == 200, path
    assert c.get("/admin").status_code == 403


def test_admin_user_sees_admin(app, db, provision):
    admin = provision("admin")
    assert login_client(app, admin.id).get("/admin").status_code == 200


def test_cannot_view_other_customers_account(app, db, provision):
    bob, alice = provision("bob"), provision("alice")
    other = svc.list_accounts(db, alice)[0]
    assert login_client(app, bob.id).get(f"/accounts/{other.id}").status_code == 404


def test_post_requires_csrf(app, db, provision):
    bob = provision("bob")
    chk, sav = svc.list_accounts(db, bob)
    c = login_client(app, bob.id)
    data = {"from_account": chk.id, "to_number": sav.number, "amount": "10.00"}
    assert c.post("/transfer", data=data).status_code == 403
    assert c.post("/transfer", data={**data, "csrf_token": "wrong"}).status_code == 403
    r = c.post("/transfer", data={**data, "csrf_token": "tok"})
    assert r.status_code == 303 and r.headers["location"] == "/receipt"
    page = c.get("/receipt")
    assert "Transfer successful" in page.text and re.search(r"TX[0-9A-F]{14}", page.text)
    assert c.get("/receipt").status_code == 303


def test_transfer_error_is_shown(app, db, provision):
    bob = provision("bob")
    chk, sav = svc.list_accounts(db, bob)
    c = login_client(app, bob.id)
    r = c.post("/transfer", data={"from_account": chk.id, "to_number": sav.number,
                                  "amount": "99999.00", "csrf_token": "tok"})
    assert r.status_code == 400 and "Insufficient funds" in r.text


def test_logout_clears_session(app, db, provision):
    bob = provision("bob")
    c = login_client(app, bob.id)
    r = c.post("/logout", data={"csrf_token": "tok"})
    assert r.status_code == 303 and r.headers["location"] == "/signed-out"
    assert "nb_session=null" in r.headers["set-cookie"] and "1970" in r.headers["set-cookie"]
    c.cookies.clear()
    assert c.get("/dashboard").headers["location"] == "/login"
    events = [e.action for e in svc.list_audit(db, bob)]
    assert "LOGOUT" in events and "LOGIN" in events


def test_html_is_escaped(app, db, provision):
    bob = provision("bob")
    svc.add_payee(db, bob, "<script>alert(1)</script>", "ref")
    body = login_client(app, bob.id).get("/bills").text
    assert "<script>alert(1)" not in body and "&lt;script&gt;" in body
