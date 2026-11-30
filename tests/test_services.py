from __future__ import annotations

import pytest

from app import services as svc


def test_parse_amount():
    assert svc.parse_amount("12.34") == 1234
    assert svc.parse_amount("1,000") == 100_000
    for bad in ("", "abc", "0", "-5", "1.234", "nan", "inf", "99999999"):
        with pytest.raises(svc.BankingError):
            svc.parse_amount(bad)


def test_first_login_provisions_accounts_once(app, db):
    s = app.state.settings
    c1 = svc.provision_customer(db, {"sub": "s1", "preferred_username": "bob", "name": "Bob"}, s)
    accts = svc.list_accounts(db, c1)
    assert [a.type for a in accts] == ["CHECKING", "SAVINGS"]
    c2 = svc.provision_customer(db, {"sub": "s1", "preferred_username": "bob", "name": "Bob B"}, s)
    assert c2.id == c1.id and c2.display_name == "Bob B"
    assert len(svc.list_accounts(db, c1)) == 2


def test_username_fallbacks():
    assert svc._username_from_claims({"sub": "x", "email": "a@b.c"}) == "a"
    assert svc._username_from_claims({"sub": "x", "uid": "alice@openldap"}) == "alice"
    assert svc._username_from_claims({"sub": "x"}) == "x"


def test_own_account_transfer(app, db, provision):
    bob = provision("bob")
    chk, sav = svc.list_accounts(db, bob)
    r = svc.transfer(db, bob, app.state.settings, from_account_id=chk.id, to_number=sav.number, amount_cents=5_000)
    db.refresh(chk), db.refresh(sav)
    assert chk.balance_cents == 245_000 and sav.balance_cents == 1_005_000
    assert r.reference.startswith("TX")
    page = svc.list_transactions(db, bob, chk)
    assert page.items[0].balance_after_cents == 245_000


def test_external_transfer_requires_beneficiary_and_funds(app, db, provision):
    bob, alice = provision("bob"), provision("alice")
    b_chk = svc.list_accounts(db, bob)[0]
    a_chk = svc.list_accounts(db, alice)[0]
    s = app.state.settings
    with pytest.raises(svc.BankingError, match="beneficiary"):
        svc.transfer(db, bob, s, from_account_id=b_chk.id, to_number=a_chk.number, amount_cents=100)
    svc.add_beneficiary(db, bob, "Alice", a_chk.number)
    with pytest.raises(svc.BankingError, match="Insufficient"):
        svc.transfer(db, bob, s, from_account_id=b_chk.id, to_number=svc.list_accounts(db, bob)[1].number,
                     amount_cents=99_999_999)
    svc.transfer(db, bob, s, from_account_id=b_chk.id, to_number=a_chk.number, amount_cents=10_000)
    db.refresh(b_chk), db.refresh(a_chk)
    assert b_chk.balance_cents == 240_000 and a_chk.balance_cents == 260_000


def test_daily_limit_and_bills(app, db, provision):
    bob, alice = provision("bob"), provision("alice")
    s = app.state.settings  # limit 1000.00
    chk = svc.list_accounts(db, bob)[0]
    payee = svc.add_payee(db, bob, "Power Co", "ACC-1")
    svc.pay_bill(db, bob, s, from_account_id=chk.id, payee_id=payee.id, amount_cents=60_000)
    a_chk = svc.list_accounts(db, alice)[0]
    svc.add_beneficiary(db, bob, "Alice", a_chk.number)
    with pytest.raises(svc.BankingError, match="Daily limit"):
        svc.transfer(db, bob, s, from_account_id=chk.id, to_number=a_chk.number, amount_cents=50_000)
    assert svc.outgoing_today_cents(db, bob) == 60_000


def test_ownership_isolation(app, db, provision):
    bob, alice = provision("bob"), provision("alice")
    a_acct = svc.list_accounts(db, alice)[0]
    with pytest.raises(svc.NotFound):
        svc.get_account(db, bob, a_acct.id)
    with pytest.raises(svc.NotFound):
        svc.transfer(db, bob, app.state.settings, from_account_id=a_acct.id,
                     to_number=svc.list_accounts(db, bob)[0].number, amount_cents=100)
    ben = svc.add_beneficiary(db, bob, "A", a_acct.number)
    with pytest.raises(svc.NotFound):
        svc.delete_beneficiary(db, alice, ben.id)


def test_beneficiary_validation(app, db, provision):
    bob = provision("bob")
    own = svc.list_accounts(db, bob)[0]
    for number in ("123", "9999999999", own.number):
        with pytest.raises(svc.BankingError):
            svc.add_beneficiary(db, bob, "X", number)


def test_admin_flag(app, db, provision):
    s = app.state.settings
    assert svc.is_admin(provision("admin"), s)
    assert not svc.is_admin(provision("bob"), s)
