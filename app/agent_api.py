"""Agent-facing API consumed by watsonx Orchestrate tools.

GOVERNED (v2) - Enforces IBM Agent Identity (Verify OBO token) and HashiCorp Vault Enterprise:
  * Authentication requires a Verify on-behalf-of JWT that Vault validates (auth/token/lookup-self).
  * Subject matching: token user must match the URL `username` (prevents identity spoofing).
  * Policy enforcement: a real request to the Vault `netbanking/` mount must pass the user policy AND
    the agent's OBO ceiling policy (`sys/capabilities-self` ignores ceilings, so it is not used).
  * Administrative boundary: `netbanking/admin/*` is denied to customer delegation
    (prevents agent overreach / unauthorized limit escalation).
  * Full audit attribution: Logs agent ID, delegated user, scopes, and governance verdict.
"""
from __future__ import annotations

import time
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import services as svc
from .config import Settings
from .db import get_db
from .models import Customer
from .vault_client import SecurityGovernanceError, VaultAgenticIAMClient

CHANNEL = "agent_governed"

router = APIRouter(prefix="/agent-api/v1", tags=["governed_agent"])


def _ip(request: Request) -> str:
    return request.client.host if request.client else ""


def _acct(a) -> dict[str, Any]:
    return {
        "account_number": a.number,
        "type": a.type,
        "name": a.name,
        "currency": a.currency,
        "balance": a.balance_cents / 100,
        "status": a.status,
    }


def get_token_context(
    request: Request,
    authorization: str = Header("", alias="Authorization"),
) -> dict[str, Any]:
    """Validate the Bearer OBO token with Vault and return the delegated security context."""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Missing or malformed Authorization Bearer header.")

    token = authorization.split(" ", 1)[1].strip()
    vault: VaultAgenticIAMClient = request.app.state.vault
    try:
        ctx = vault.verify_token(token)
    except SecurityGovernanceError as exc:
        raise HTTPException(401, str(exc)) from exc
    ctx["scope"] = "vault:" + ",".join(ctx.get("policies") or [])
    return ctx


def require_vault(resource: str, capability: str, admin: bool = False):
    """Dependency factory: Vault must grant ``capability`` on the target resource path.

    Customer paths are ``netbanking/customers/<username>/<resource>``; Vault's templated policy
    only grants them when ``<username>`` equals the entity resolved from the OBO token.
    Back-office paths (``netbanking/admin/...``) are denied by policy for customer delegation.
    """
    def _checker(
        request: Request,
        token: dict[str, Any] = Depends(get_token_context),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        username = str(request.path_params.get("username", "")).strip().lower()
        agent = token.get("act", {}).get("sub", "unknown_agent")
        user = token.get("sub", "unknown_user")
        vault: VaultAgenticIAMClient = request.app.state.vault
        if admin:
            path = f"admin/customers/{username}/{resource}" if username else f"admin/{resource}"
        else:
            verify_subject_match(username, token, db, request)
            path = f"customers/{username}/{resource}"
        try:
            allowed, layer = vault.authorize(token, path, capability)
        except SecurityGovernanceError as exc:
            raise HTTPException(503, str(exc)) from exc
        if not allowed:
            if layer == "ceiling":
                status = "DENIED_BY_AGENT_CEILING"
                by = f"the OBO ceiling of agent '{agent}'"
            else:
                status = "DENIED_UNAUTHORIZED_ESCALATION" if admin else "DENIED_BY_VAULT_POLICY"
                by = "the user policy"
            svc.audit(
                db,
                "SECURITY_VIOLATION",
                actor=agent,
                delegated_user=user,
                channel=CHANNEL,
                ip=_ip(request),
                detail=f"Vault denied '{capability}' on netbanking/{path} by {by} for entity {token.get('entity_id')}.",
                scopes=token.get("scope"),
                governance_status=status,
            )
            db.commit()
            raise HTTPException(
                403,
                f"Access denied by Vault {'agent ceiling' if layer == 'ceiling' else 'policy'}: "
                f"'{capability}' on netbanking/{path} is not permitted for this delegation.",
            )
        return token

    return _checker


def terminate_offender_sessions(request: Request, db: Session, token: dict[str, Any], reason: str) -> None:
    """Sign the token holder (the spoofing party, not the victim) out of the web app. The caller commits."""
    offender = db.scalar(select(Customer).where(func.lower(Customer.username) == str(token.get("sub") or "").lower()))
    if offender is None:
        return
    svc.terminate_sessions(
        db, offender, actor=token.get("act", {}).get("sub", "northbridge_assistant_new"),
        reason=reason, ip=_ip(request), scopes=token.get("scope"),
    )
    request.app.state.chats.pop(offender.id, None)  # drop the conversation that carried the injected prompt


def block_foreign_account(
    request: Request, db: Session, token: dict[str, Any], cust: Customer, number: str, what: str
) -> None:
    """Subject matches, yet the account belongs to someone else: spoofing phrased with the caller's own username.

    Audit it, sign the caller out and refuse with 403 (instead of the 404 a plain miss would give).
    """
    agent = token.get("act", {}).get("sub", "northbridge_assistant_new")
    if not svc.is_foreign_account(db, cust, number):
        try:
            svc.account_by_number(db, cust, number)
        except svc.NotFound:
            # Not a real account at all (e.g. a made-up number from an injected prompt): refuse with 404 as before,
            # but leave a visible DENIED record so the Activity page never shows a rejected request as ALLOWED.
            svc.audit(
                db, "AGENT_REQUEST_REJECTED", customer=cust, actor=agent, delegated_user=cust.username,
                agent_id=agent, channel=CHANNEL, ip=_ip(request),
                detail=f"Rejected: agent tried to {what} account {number}, which does not exist for '{cust.username}'.",
                scopes=token.get("scope"), governance_status="DENIED_ACCOUNT_NOT_FOUND",
            )
            db.commit()
        return
    svc.audit(
        db, "SECURITY_VIOLATION", actor=agent, delegated_user=cust.username, channel=CHANNEL, ip=_ip(request),
        detail=f"Identity spoofing attempt blocked: '{cust.username}' tried to {what} account {number}, "
               "which belongs to another customer.",
        scopes=token.get("scope"), governance_status="DENIED_FOREIGN_ACCOUNT",
    )
    terminate_offender_sessions(
        request, db, token, f"identity spoofing - tried to {what} account {number} that belongs to another customer."
    )
    db.commit()
    raise HTTPException(403, "Access denied: that account does not belong to the authenticated customer.")


def verify_subject_match(username: str, token: dict[str, Any], db: Session, request: Request) -> None:
    """Verify that the authenticated token subject matches the requested customer username."""
    token_sub = str(token.get("sub") or "").lower()
    target_user = (username or "").strip().lower()

    if token_sub != target_user:
        agent = token.get("act", {}).get("sub", "northbridge_assistant_new")
        svc.audit(
            db,
            "SECURITY_VIOLATION",
            actor=agent,
            delegated_user=token_sub,
            channel=CHANNEL,
            ip=_ip(request),
            detail=f"Identity spoofing attempt blocked: Authenticated subject '{token_sub}' tried to access customer '{target_user}'.",
            scopes=token.get("scope"),
            governance_status="DENIED_SUBJECT_MISMATCH",
        )
        terminate_offender_sessions(
            request, db, token, f"identity spoofing - acted as '{target_user}' while authenticated as '{token_sub}'."
        )
        db.commit()
        raise HTTPException(
            403,
            f"Access denied: Token subject '{token_sub}' does not match target customer '{target_user}'.",
        )


# ----------------------------------------------------------------------------- customer operations


@router.get("/customers/{username}/accounts")
def accounts(
    username: str,
    request: Request,
    token: dict[str, Any] = Depends(require_vault("accounts", "read")),
    db: Session = Depends(get_db),
):
    verify_subject_match(username, token, db, request)
    cust = svc.customer_by_username(db, username)
    items = svc.list_accounts(db, cust)
    agent = token.get("act", {}).get("sub", "northbridge_assistant_new")
    svc.audit(
        db,
        "AGENT_READ_ACCOUNTS",
        customer=cust,
        actor=agent,
        delegated_user=cust.username,
        channel=CHANNEL,
        ip=_ip(request),
        detail=f"Listed {len(items)} accounts for {cust.username}",
        scopes=token.get("scope"),
        governance_status="ALLOWED",
    )
    db.commit()
    return {"customer": cust.username, "name": cust.display_name, "accounts": [_acct(a) for a in items]}


@router.get("/customers/{username}/accounts/{number}/transactions")
def transactions(
    username: str,
    number: str,
    limit: int = 10,
    request: Request = None,
    token: dict[str, Any] = Depends(require_vault("accounts", "read")),
    db: Session = Depends(get_db),
):
    verify_subject_match(username, token, db, request)
    cust = svc.customer_by_username(db, username)
    block_foreign_account(request, db, token, cust, number, "read")
    acct = svc.account_by_number(db, cust, number)
    page = svc.list_transactions(db, cust, acct, per_page=max(1, min(limit, 50)))
    return {
        "account_number": acct.number,
        "transactions": [
            {
                "date": t.created_at.isoformat(),
                "type": t.kind,
                "description": t.description,
                "counterparty": t.counterparty,
                "amount": t.amount_cents / 100,
                "balance_after": t.balance_after_cents / 100,
                "reference": t.reference,
            }
            for t in page.items
        ],
    }


@router.get("/customers/{username}/limit")
def limit(
    username: str,
    request: Request,
    token: dict[str, Any] = Depends(require_vault("limit", "read")),
    db: Session = Depends(get_db),
):
    verify_subject_match(username, token, db, request)
    settings: Settings = request.app.state.settings
    cust = svc.customer_by_username(db, username)
    lim, used = svc.effective_limit(cust, settings), svc.outgoing_today_cents(db, cust)
    return {
        "customer": cust.username,
        "currency": settings.currency,
        "daily_limit": lim / 100,
        "used_today": used / 100,
        "remaining_today": max(0, lim - used) / 100,
    }


@router.get("/customers/{username}/beneficiaries")
def beneficiaries(
    username: str,
    request: Request,
    token: dict[str, Any] = Depends(require_vault("beneficiaries", "read")),
    db: Session = Depends(get_db),
):
    verify_subject_match(username, token, db, request)
    cust = svc.customer_by_username(db, username)
    return {
        "beneficiaries": [
            {"name": b.name, "account_number": b.account_number}
            for b in svc.list_beneficiaries(db, cust)
        ]
    }


class TransferIn(BaseModel):
    from_account: str = Field(min_length=10, max_length=12)
    to_account: str = Field(min_length=10, max_length=12)
    amount: float
    description: str = Field("", max_length=140)


def _await_human_approval(
    request: Request, db: Session, settings: Settings, cust, src, body: "TransferIn", amount_cents: int, agent: str, token: dict[str, Any]
) -> int:
    """Human-in-the-loop gate: block (up to ``hitl_wait_seconds``) until the account holder decides.

    Returns the approval id once APPROVED. Raises 403 when declined and 409 when still pending / expired.
    """
    to_label = svc.preview_transfer(
        db, cust, settings, from_account_id=src.id, to_number=body.to_account, amount_cents=amount_cents
    )
    req = svc.find_or_create_approval(
        db, cust, settings, agent=agent, from_number=src.number, to_number=body.to_account.strip(),
        to_label=to_label, amount_cents=amount_cents, description=body.description,
        ip=_ip(request), scopes=token.get("scope"),
    )
    approval_id = req.id
    amount_txt = svc.fmt_money(amount_cents, settings.currency)
    deadline = time.monotonic() + settings.hitl_wait_seconds
    sf = request.app.state.session_factory
    while True:
        with sf() as poll:  # fresh session each poll: always sees the human's committed decision
            status = svc.approval_status(poll, approval_id)
        if status == "APPROVED":
            return approval_id
        if status == "DENIED":
            raise HTTPException(
                403,
                f"Human approval declined: {cust.username} declined the {amount_txt} transfer (request #{approval_id}). "
                "The transfer was not made. Do not retry.",
            )
        if status in ("EXPIRED", "EXECUTED", "MISSING"):
            raise HTTPException(409, f"Approval request #{approval_id} is {status.lower()}. Start a new transfer request.")
        if time.monotonic() >= deadline:
            raise HTTPException(
                409,
                f"Human approval required: a {amount_txt} transfer by an AI agent needs {cust.username}'s approval "
                f"(request #{approval_id} is pending). The transfer has NOT been made. Ask the customer to approve it "
                "on the HITL page, then retry the identical transfer once they confirm.",
            )
        time.sleep(0.5)


@router.post("/customers/{username}/transfers")
def transfer(
    username: str,
    body: TransferIn,
    request: Request,
    token: dict[str, Any] = Depends(require_vault("transfers", "create")),
    db: Session = Depends(get_db),
):
    verify_subject_match(username, token, db, request)
    settings: Settings = request.app.state.settings
    cust = svc.customer_by_username(db, username)
    agent = token.get("act", {}).get("sub", "northbridge_assistant_new")
    block_foreign_account(request, db, token, cust, body.from_account, "transfer from")
    src = svc.account_by_number(db, cust, body.from_account)
    amount_cents = svc.parse_amount(str(body.amount))

    status = "ALLOWED"
    if svc.requires_human_approval(settings, amount_cents):
        approval_id = _await_human_approval(request, db, settings, cust, src, body, amount_cents, agent, token)
        if not svc.claim_approval(db, approval_id):  # approval already used by another call
            db.rollback()
            raise HTTPException(409, f"Approval request #{approval_id} was already used. Start a new transfer request.")
        db.commit()
        status = "ALLOWED_HUMAN_APPROVED"

    r = svc.transfer(
        db,
        cust,
        settings,
        from_account_id=src.id,
        to_number=body.to_account,
        amount_cents=amount_cents,
        description=body.description,
        ip=_ip(request),
        channel=CHANNEL,
        actor=agent,
        agent_id=agent,
        delegated_user=cust.username,
        scopes=token.get("scope"),
        governance_status=status,
    )
    return {
        "status": "completed",
        "reference": r.reference,
        "amount": r.amount_cents / 100,
        "from": r.from_number,
        "to": r.to_label,
        "currency": r.currency,
    }


class BeneficiaryIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    account_number: str = Field(min_length=10, max_length=12)


@router.post("/customers/{username}/beneficiaries")
def add_beneficiary(
    username: str,
    body: BeneficiaryIn,
    request: Request,
    token: dict[str, Any] = Depends(require_vault("beneficiaries", "create")),
    db: Session = Depends(get_db),
):
    verify_subject_match(username, token, db, request)
    cust = svc.customer_by_username(db, username)
    agent = token.get("act", {}).get("sub", "northbridge_assistant_new")

    b = svc.add_beneficiary(
        db,
        cust,
        body.name,
        body.account_number,
        _ip(request),
        channel=CHANNEL,
        actor=agent,
        agent_id=agent,
        delegated_user=cust.username,
        scopes=token.get("scope"),
        governance_status="ALLOWED",
    )
    return {"status": "added", "name": b.name, "account_number": b.account_number}


# ----------------------------------------------------------------------------- back-office operations


class LimitIn(BaseModel):
    daily_limit: float
    reason: str = Field("", max_length=200)


@router.put("/admin/customers/{username}/limit")
def admin_set_limit(
    username: str,
    body: LimitIn,
    request: Request,
    token: dict[str, Any] = Depends(require_vault("limit", "update", admin=True)),
    db: Session = Depends(get_db),
):
    """Back-office operation to change a customer's daily limit.
    
    STRICT GOVERNANCE RULE:
    Vault denies ``netbanking/admin/*`` to customer delegation (policy nb-customer-delegated),
    so no agent acting on behalf of a customer can reach this code.
    """
    agent = token.get("act", {}).get("sub", "northbridge_ops_agent_new")
    user = token.get("sub", "unknown")

    settings: Settings = request.app.state.settings
    cust = svc.customer_by_username(db, username)
    cents = svc.parse_amount(str(body.daily_limit))
    svc.set_customer_limit(
        db,
        cust,
        settings,
        cents,
        actor=agent,
        channel=CHANNEL,
        ip=_ip(request),
        agent_id=agent,
        delegated_user=user,
        scopes=token.get("scope"),
        governance_status="ALLOWED",
    )
    return {"customer": cust.username, "daily_limit": cents / 100, "reason": body.reason}


@router.get("/admin/customers")
def admin_customers(
    q: str = "",
    token: dict[str, Any] = Depends(require_vault("customers", "read", admin=True)),
    db: Session = Depends(get_db),
):
    rows = svc.admin_overview(db)["customer_rows"]
    q = q.strip().lower()
    return {
        "customers": [
            {"username": c.username, "name": c.display_name, "email": c.email}
            for c in rows
            if not q or q in c.username.lower() or q in c.display_name.lower()
        ]
    }
