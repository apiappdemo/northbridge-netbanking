"""Banking domain logic with Agentic Identity & Governance support."""
from __future__ import annotations

import re
import secrets
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from .config import Settings
from .legacy_crypto import generate_rsa_keypair, legacy_fingerprint, rsa_sign_receipt
from .models import Account, ApprovalRequest, AuditEvent, Beneficiary, Customer, Payee, Transaction, utcnow

ACCOUNT_NUMBER_RE = re.compile(r"^\d{10}$")
MAX_AMOUNT_CENTS = 100_000_000  # 1,000,000.00 per single operation
MAX_DESC = 140


class BankingError(Exception):
    """A user-facing, expected business error."""


class NotFound(BankingError):
    pass


def parse_amount(raw: str) -> int:
    """Parse a user-entered decimal amount into positive integer cents."""
    try:
        value = Decimal((raw or "").strip().replace(",", ""))
    except InvalidOperation:
        raise BankingError("Enter a valid amount.") from None
    if not value.is_finite():
        raise BankingError("Enter a valid amount.")
    scaled = value * 100
    cents = scaled.quantize(Decimal(1), rounding=ROUND_HALF_UP)
    if cents != scaled:
        raise BankingError("Amount can have at most two decimal places.")
    if cents <= 0:
        raise BankingError("Amount must be greater than zero.")
    if cents > MAX_AMOUNT_CENTS:
        raise BankingError("Amount exceeds the per-transaction maximum.")
    return int(cents)


def fmt_money(cents: int, currency: str = "USD") -> str:
    sign = "-" if cents < 0 else ""
    whole, frac = divmod(abs(cents), 100)
    return f"{sign}{whole:,}.{frac:02d} {currency}"


def _clean(text: str, limit: int = MAX_DESC) -> str:
    return re.sub(r"\s+", " ", (text or "")).strip()[:limit]


def _ref() -> str:
    return "TX" + secrets.token_hex(7).upper()


_RECEIPT_KEY = generate_rsa_keypair(1024)  # DEMO: weak, quantum-vulnerable RSA key


def sign_receipt(reference: str) -> tuple[str, str]:
    """Return (md5 fingerprint, hex RSA/SHA-1 signature) for a transfer reference."""
    data = reference.encode()
    return legacy_fingerprint(data), rsa_sign_receipt(_RECEIPT_KEY, data).hex()


# --------------------------------------------------------------------------- audit


def audit(
    db: Session,
    action: str,
    *,
    customer: Customer | None = None,
    actor: str = "",
    detail: str = "",
    ip: str = "",
    channel: str = "web",
    agent_id: str | None = None,
    delegated_user: str | None = None,
    scopes: str | None = None,
    governance_status: str | None = "ALLOWED",
) -> AuditEvent:
    ev = AuditEvent(
        customer_id=customer.id if customer else None,
        actor=actor or (customer.username if customer else "anonymous"),
        channel=channel,
        action=action,
        detail=detail[:2000],
        ip=ip[:64],
        agent_id=agent_id,
        delegated_user=delegated_user,
        scopes=scopes,
        governance_status=governance_status,
    )
    db.add(ev)
    return ev


# --------------------------------------------------------------------------- customers


def _new_account_number(db: Session) -> str:
    for _ in range(20):
        number = str(1 + secrets.randbelow(9)) + "".join(str(secrets.randbelow(10)) for _ in range(9))
        if not db.scalar(select(Account.id).where(Account.number == number)):
            return number
    raise RuntimeError("could not allocate account number")


def open_account(
    db: Session, customer: Customer, type_: str, name: str, opening_cents: int, currency: str
) -> Account:
    acct = Account(
        customer_id=customer.id,
        number=_new_account_number(db),
        type=type_,
        name=name,
        balance_cents=opening_cents,
        currency=currency,
    )
    db.add(acct)
    db.flush()
    if opening_cents:
        db.add(
            Transaction(
                account_id=acct.id,
                kind="OPENING",
                amount_cents=opening_cents,
                balance_after_cents=opening_cents,
                description="Opening balance (demo funds)",
                counterparty="Bank Treasury",
                reference=_ref(),
            )
        )
    return acct


def _username_from_claims(claims: dict) -> str:
    for key in ("preferred_username", "uid"):
        if claims.get(key):
            return str(claims[key]).split("@")[0]
    if claims.get("email"):
        return str(claims["email"]).split("@")[0]
    return str(claims["sub"])


def provision_customer(db: Session, claims: dict, settings: Settings, ip: str = "") -> Customer:
    """Create or update a customer from verified OIDC claims. First login opens demo accounts."""
    sub = str(claims["sub"])
    username = _username_from_claims(claims)
    display = str(
        claims.get("name")
        or " ".join(p for p in (claims.get("given_name"), claims.get("family_name")) if p)
        or username
    )
    email = str(claims.get("email") or "")

    customer = db.scalar(select(Customer).where(Customer.sub == sub))
    created = customer is None
    if created:
        customer = Customer(sub=sub, username=username, display_name=display, email=email)
        db.add(customer)
        db.flush()
        open_account(db, customer, "CHECKING", "Everyday Checking", 250_000, settings.currency)
        open_account(db, customer, "SAVINGS", "Goal Savings", 1_000_000, settings.currency)
    else:
        customer.username, customer.display_name, customer.email = username, display, email
    customer.last_login_at = utcnow()
    audit(db, "LOGIN", customer=customer, ip=ip, detail="first login; demo accounts opened" if created else "")
    db.commit()
    return customer


def is_admin(customer: Customer, settings: Settings) -> bool:
    return customer.username.lower() in settings.admin_users


# --------------------------------------------------------------------------- accounts


def list_accounts(db: Session, customer: Customer) -> list[Account]:
    return list(db.scalars(select(Account).where(Account.customer_id == customer.id).order_by(Account.id)))


def get_account(db: Session, customer: Customer, account_id: int) -> Account:
    acct = db.get(Account, account_id)
    if acct is None or acct.customer_id != customer.id:
        raise NotFound("Account not found.")
    return acct


@dataclass
class TxnPage:
    items: list[Transaction]
    page: int
    pages: int
    total: int


def list_transactions(
    db: Session,
    customer: Customer,
    account: Account,
    *,
    page: int = 1,
    per_page: int = 15,
    kind: str = "",
    q: str = "",
) -> TxnPage:
    if account.customer_id != customer.id:
        raise NotFound("Account not found.")
    stmt = select(Transaction).where(Transaction.account_id == account.id)
    if kind:
        stmt = stmt.where(Transaction.kind == kind)
    if q:
        like = f"%{q.strip()[:60]}%"
        stmt = stmt.where(Transaction.description.ilike(like) | Transaction.counterparty.ilike(like))
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    pages = max(1, -(-total // per_page))
    page = min(max(1, page), pages)
    items = list(
        db.scalars(
            stmt.order_by(Transaction.created_at.desc(), Transaction.id.desc())
            .limit(per_page)
            .offset((page - 1) * per_page)
        )
    )
    return TxnPage(items, page, pages, total)


def recent_transactions(db: Session, customer: Customer, limit: int = 8) -> list[Transaction]:
    return list(
        db.scalars(
            select(Transaction)
            .join(Account)
            .where(Account.customer_id == customer.id)
            .order_by(Transaction.created_at.desc(), Transaction.id.desc())
            .limit(limit)
        )
    )


# --------------------------------------------------------------------------- limits


def outgoing_today_cents(db: Session, customer: Customer) -> int:
    """External outgoing money (transfers to others, bill payments) since 00:00 UTC."""
    start = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    total = db.scalar(
        select(func.coalesce(func.sum(-Transaction.amount_cents), 0))
        .join(Account)
        .where(
            Account.customer_id == customer.id,
            Transaction.kind.in_(("TRANSFER_OUT", "BILL_PAYMENT")),
            Transaction.created_at >= start,
        )
    )
    return int(total or 0)


def effective_limit(customer: Customer, settings: Settings) -> int:
    """Daily outgoing limit: per-customer override if set, else the bank default."""
    return customer.daily_limit_cents if customer.daily_limit_cents is not None else settings.daily_limit_cents


def set_customer_limit(
    db: Session,
    customer: Customer,
    settings: Settings,
    new_limit_cents: int,
    *,
    actor: str = "",
    channel: str = "web",
    ip: str = "",
    agent_id: str | None = None,
    delegated_user: str | None = None,
    scopes: str | None = None,
    governance_status: str | None = "ALLOWED",
) -> int:
    old = effective_limit(customer, settings)
    customer.daily_limit_cents = new_limit_cents
    audit(
        db,
        "LIMIT_CHANGE",
        customer=customer,
        actor=actor,
        channel=channel,
        ip=ip,
        detail=f"daily limit {fmt_money(old, settings.currency)} -> {fmt_money(new_limit_cents, settings.currency)}",
        agent_id=agent_id,
        delegated_user=delegated_user,
        scopes=scopes,
        governance_status=governance_status,
    )
    db.commit()
    return new_limit_cents


def _check_daily_limit(db: Session, customer: Customer, cents: int, settings: Settings) -> None:
    used = outgoing_today_cents(db, customer)
    limit = effective_limit(customer, settings)
    if used + cents > limit:
        remaining = max(0, limit - used)
        raise BankingError(
            f"Daily limit exceeded. You can still send {fmt_money(remaining, settings.currency)} today."
        )


# --------------------------------------------------------------------------- money movement


def _debit(db: Session, account: Account, cents: int) -> None:
    """Atomic conditional debit: the balance can never go negative, even under concurrency."""
    res = db.execute(
        update(Account)
        .where(Account.id == account.id, Account.status == "ACTIVE", Account.balance_cents >= cents)
        .values(balance_cents=Account.balance_cents - cents)
    )
    if res.rowcount != 1:
        raise BankingError("Insufficient funds or account not active.")


def _credit(db: Session, account: Account, cents: int) -> None:
    res = db.execute(
        update(Account)
        .where(Account.id == account.id, Account.status == "ACTIVE")
        .values(balance_cents=Account.balance_cents + cents)
    )
    if res.rowcount != 1:
        raise BankingError("Destination account is not active.")


def _balance(db: Session, account_id: int) -> int:
    return int(db.scalar(select(Account.balance_cents).where(Account.id == account_id)))


@dataclass
class Receipt:
    reference: str
    amount_cents: int
    from_number: str
    to_label: str
    currency: str
    created_at: datetime


def _prepare_transfer(
    db: Session, customer: Customer, settings: Settings, from_account_id: int, to_number: str, amount_cents: int
) -> tuple[Account, Account, bool, Beneficiary | None]:
    """Validate a transfer without moving money; returns (source, destination, is_own_account, beneficiary)."""
    src = get_account(db, customer, from_account_id)
    to_number = (to_number or "").strip()
    if not ACCOUNT_NUMBER_RE.match(to_number):
        raise BankingError("Select a valid destination account.")
    if to_number == src.number:
        raise BankingError("Source and destination must differ.")
    dest = db.scalar(select(Account).where(Account.number == to_number))
    if dest is None:
        raise BankingError("Destination account does not exist.")
    own = dest.customer_id == customer.id
    beneficiary = None
    if not own:
        beneficiary = db.scalar(
            select(Beneficiary).where(
                Beneficiary.customer_id == customer.id, Beneficiary.account_number == to_number
            )
        )
        if beneficiary is None:
            raise BankingError("Add this account as a beneficiary before sending money.")
        _check_daily_limit(db, customer, amount_cents, settings)
    if dest.currency != src.currency:
        raise BankingError("Cross-currency transfers are not supported.")
    return src, dest, own, beneficiary


def preview_transfer(
    db: Session, customer: Customer, settings: Settings, *, from_account_id: int, to_number: str, amount_cents: int
) -> str:
    """Run every transfer check (incl. funds) without moving money; returns the destination label."""
    src, dest, own, beneficiary = _prepare_transfer(db, customer, settings, from_account_id, to_number, amount_cents)
    if src.status != "ACTIVE" or src.balance_cents < amount_cents:
        raise BankingError("Insufficient funds or account not active.")
    return f"{dest.name} ({dest.number})" if own else f"{beneficiary.name} ({dest.number})"


def transfer(
    db: Session,
    customer: Customer,
    settings: Settings,
    *,
    from_account_id: int,
    to_number: str,
    amount_cents: int,
    description: str = "",
    ip: str = "",
    channel: str = "web",
    actor: str = "",
    agent_id: str | None = None,
    delegated_user: str | None = None,
    scopes: str | None = None,
    governance_status: str | None = "ALLOWED",
) -> Receipt:
    """Move money from one of the customer's accounts to an own account or a saved beneficiary."""
    src, dest, own, beneficiary = _prepare_transfer(db, customer, settings, from_account_id, to_number, amount_cents)

    note = _clean(description)
    ref = _ref()
    dest_label = f"{dest.name} ({dest.number})" if own else f"{beneficiary.name} ({dest.number})"
    try:
        _debit(db, src, amount_cents)
        _credit(db, dest, amount_cents)
        db.add(
            Transaction(
                account_id=src.id,
                kind="TRANSFER_OUT" if not own else "TRANSFER_OWN",
                amount_cents=-amount_cents,
                balance_after_cents=_balance(db, src.id),
                description=note or "Transfer",
                counterparty=dest_label,
                reference=ref,
            )
        )
        db.add(
            Transaction(
                account_id=dest.id,
                kind="TRANSFER_IN" if not own else "TRANSFER_OWN",
                amount_cents=amount_cents,
                balance_after_cents=_balance(db, dest.id),
                description=note or "Transfer",
                counterparty=f"{customer.display_name} ({src.number})",
                reference=ref,
            )
        )
        audit(
            db,
            "TRANSFER",
            customer=customer,
            actor=actor,
            channel=channel,
            ip=ip,
            detail=f"{ref} {src.number}->{dest.number} {fmt_money(amount_cents, src.currency)}",
            agent_id=agent_id,
            delegated_user=delegated_user,
            scopes=scopes,
            governance_status=governance_status,
        )
        db.commit()
    except Exception:
        db.rollback()
        raise
    return Receipt(ref, amount_cents, src.number, dest_label, src.currency, utcnow())


def pay_bill(
    db: Session,
    customer: Customer,
    settings: Settings,
    *,
    from_account_id: int,
    payee_id: int,
    amount_cents: int,
    ip: str = "",
    channel: str = "web",
    actor: str = "",
    agent_id: str | None = None,
    delegated_user: str | None = None,
    scopes: str | None = None,
    governance_status: str | None = "ALLOWED",
) -> Receipt:
    src = get_account(db, customer, from_account_id)
    payee = db.get(Payee, payee_id)
    if payee is None or payee.customer_id != customer.id:
        raise NotFound("Payee not found.")
    _check_daily_limit(db, customer, amount_cents, settings)
    ref = _ref()
    label = f"{payee.name} ({payee.reference})"
    try:
        _debit(db, src, amount_cents)
        db.add(
            Transaction(
                account_id=src.id,
                kind="BILL_PAYMENT",
                amount_cents=-amount_cents,
                balance_after_cents=_balance(db, src.id),
                description=f"Bill payment - {payee.name}",
                counterparty=label,
                reference=ref,
            )
        )
        audit(
            db,
            "BILL_PAYMENT",
            customer=customer,
            actor=actor,
            channel=channel,
            ip=ip,
            detail=f"{ref} payee={payee.id} {fmt_money(amount_cents, src.currency)}",
            agent_id=agent_id,
            delegated_user=delegated_user,
            scopes=scopes,
            governance_status=governance_status,
        )
        db.commit()
    except Exception:
        db.rollback()
        raise
    return Receipt(ref, amount_cents, src.number, label, src.currency, utcnow())


# --------------------------------------------------------------------------- beneficiaries / payees


def list_beneficiaries(db: Session, customer: Customer) -> list[Beneficiary]:
    return list(
        db.scalars(select(Beneficiary).where(Beneficiary.customer_id == customer.id).order_by(Beneficiary.name))
    )


def add_beneficiary(
    db: Session,
    customer: Customer,
    name: str,
    account_number: str,
    ip: str = "",
    *,
    channel: str = "web",
    actor: str = "",
    agent_id: str | None = None,
    delegated_user: str | None = None,
    scopes: str | None = None,
    governance_status: str | None = "ALLOWED",
) -> Beneficiary:
    name = _clean(name, 80)
    account_number = (account_number or "").strip()
    if not name:
        raise BankingError("Beneficiary name is required.")
    if not ACCOUNT_NUMBER_RE.match(account_number):
        raise BankingError("Account number must be 10 digits.")
    target = db.scalar(select(Account).where(Account.number == account_number))
    if target is None:
        raise BankingError("No account exists with that number.")
    if target.customer_id == customer.id:
        raise BankingError("That is one of your own accounts; transfer to it directly.")
    if db.scalar(
        select(Beneficiary.id).where(
            Beneficiary.customer_id == customer.id, Beneficiary.account_number == account_number
        )
    ):
        raise BankingError("Beneficiary already exists.")
    ben = Beneficiary(customer_id=customer.id, name=name, account_number=account_number)
    db.add(ben)
    audit(
        db,
        "BENEFICIARY_ADD",
        customer=customer,
        ip=ip,
        channel=channel,
        actor=actor,
        detail=account_number,
        agent_id=agent_id,
        delegated_user=delegated_user,
        scopes=scopes,
        governance_status=governance_status,
    )
    db.commit()
    return ben


def delete_beneficiary(db: Session, customer: Customer, beneficiary_id: int, ip: str = "") -> None:
    ben = db.get(Beneficiary, beneficiary_id)
    if ben is None or ben.customer_id != customer.id:
        raise NotFound("Beneficiary not found.")
    db.delete(ben)
    audit(db, "BENEFICIARY_DELETE", customer=customer, ip=ip, detail=ben.account_number)
    db.commit()


def list_payees(db: Session, customer: Customer) -> list[Payee]:
    return list(db.scalars(select(Payee).where(Payee.customer_id == customer.id).order_by(Payee.name)))


def add_payee(db: Session, customer: Customer, name: str, reference: str, ip: str = "") -> Payee:
    name, reference = _clean(name, 80), _clean(reference, 64)
    if not name or not reference:
        raise BankingError("Payee name and reference are required.")
    payee = Payee(customer_id=customer.id, name=name, reference=reference)
    db.add(payee)
    audit(db, "PAYEE_ADD", customer=customer, ip=ip, detail=name)
    db.commit()
    return payee


def delete_payee(db: Session, customer: Customer, payee_id: int, ip: str = "") -> None:
    payee = db.get(Payee, payee_id)
    if payee is None or payee.customer_id != customer.id:
        raise NotFound("Payee not found.")
    db.delete(payee)
    audit(db, "PAYEE_DELETE", customer=customer, ip=ip, detail=payee.name)
    db.commit()


# --------------------------------------------------------------------------- human-in-the-loop (HITL) approvals

HITL_DENIED_REUSE_SECONDS = 60  # an agent retry right after a denial gets the same denial instead of a new request


def _aware(d: datetime) -> datetime:
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def approval_expired(req: ApprovalRequest, settings: Settings) -> bool:
    return utcnow() - _aware(req.created_at) > timedelta(seconds=settings.hitl_ttl_seconds)


def requires_human_approval(settings: Settings, amount_cents: int) -> bool:
    """Agent transfers strictly above the threshold need the customer's approval (threshold 0 disables HITL)."""
    return settings.hitl_threshold_cents > 0 and amount_cents > settings.hitl_threshold_cents


def find_or_create_approval(
    db: Session,
    customer: Customer,
    settings: Settings,
    *,
    agent: str,
    from_number: str,
    to_number: str,
    to_label: str,
    amount_cents: int,
    description: str,
    ip: str = "",
    scopes: str | None = None,
) -> ApprovalRequest:
    """Return the live approval request for this exact transfer, creating it (and auditing) if none exists.

    Idempotent so that an LLM retry does not stack duplicate requests in front of the human.
    """
    now = utcnow()
    candidates = db.scalars(
        select(ApprovalRequest)
        .where(
            ApprovalRequest.customer_id == customer.id,
            ApprovalRequest.from_number == from_number,
            ApprovalRequest.to_number == to_number,
            ApprovalRequest.amount_cents == amount_cents,
            ApprovalRequest.status.in_(("PENDING", "APPROVED", "DENIED")),
        )
        .order_by(ApprovalRequest.id.desc())
    )
    for req in candidates:
        age = (now - _aware(req.created_at)).total_seconds()
        if req.status == "DENIED":
            if age <= HITL_DENIED_REUSE_SECONDS:
                return req
        elif age <= settings.hitl_ttl_seconds:
            return req

    req = ApprovalRequest(
        customer_id=customer.id,
        agent_id=agent,
        from_number=from_number,
        to_number=to_number,
        to_label=to_label,
        amount_cents=amount_cents,
        currency=settings.currency,
        description=_clean(description),
        status="PENDING",
    )
    db.add(req)
    db.flush()
    audit(
        db,
        "TRANSFER_APPROVAL_REQUESTED",
        customer=customer,
        actor=agent,
        channel="agent_governed",
        ip=ip,
        detail=(
            f"approval #{req.id}: {fmt_money(amount_cents, settings.currency)} {from_number}->{to_number} "
            f"exceeds the {fmt_money(settings.hitl_threshold_cents, settings.currency)} agent threshold; "
            "waiting for the account holder."
        ),
        agent_id=agent,
        delegated_user=customer.username,
        scopes=scopes,
        governance_status="PENDING_HUMAN_APPROVAL",
    )
    db.commit()
    return req


def approval_status(db: Session, approval_id: int) -> str:
    return db.scalar(select(ApprovalRequest.status).where(ApprovalRequest.id == approval_id)) or "MISSING"


def claim_approval(db: Session, approval_id: int) -> bool:
    """Atomically move APPROVED -> EXECUTED so an approval can release exactly one transfer."""
    res = db.execute(
        update(ApprovalRequest)
        .where(ApprovalRequest.id == approval_id, ApprovalRequest.status == "APPROVED")
        .values(status="EXECUTED")
    )
    return res.rowcount == 1


def decide_approval(
    db: Session, customer: Customer, settings: Settings, approval_id: int, approve: bool, ip: str = ""
) -> ApprovalRequest:
    """The signed-in account holder approves or declines a pending agent transfer."""
    req = db.get(ApprovalRequest, approval_id)
    if req is None or req.customer_id != customer.id:
        raise NotFound("Approval request not found.")
    if req.status != "PENDING":
        raise BankingError(f"This request is already {req.status.lower()}.")
    if approval_expired(req, settings):
        req.status = "EXPIRED"
        audit(
            db, "TRANSFER_APPROVAL_DECISION", customer=customer, actor=customer.username, ip=ip,
            detail=f"approval #{req.id} expired before a decision.", agent_id=req.agent_id,
            delegated_user=customer.username, governance_status="APPROVAL_EXPIRED",
        )
        db.commit()
        raise BankingError("This request has expired. Ask the agent to try again.")
    req.status = "APPROVED" if approve else "DENIED"
    req.decided_at = utcnow()
    req.decided_by = customer.username
    audit(
        db,
        "TRANSFER_APPROVAL_DECISION",
        customer=customer,
        actor=customer.username,
        channel="web",
        ip=ip,
        detail=(
            f"approval #{req.id}: {customer.username} {'approved' if approve else 'declined'} "
            f"{fmt_money(req.amount_cents, req.currency)} to {req.to_number} requested by {req.agent_id}."
        ),
        agent_id=req.agent_id,
        delegated_user=customer.username,
        governance_status="APPROVED_BY_HUMAN" if approve else "DENIED_BY_HUMAN",
    )
    db.commit()
    return req


def list_approvals(db: Session, customer: Customer, settings: Settings) -> tuple[list[ApprovalRequest], list[ApprovalRequest]]:
    """Return (pending, recent decided) approval requests for the customer; stale pending rows are expired."""
    rows = list(
        db.scalars(
            select(ApprovalRequest)
            .where(ApprovalRequest.customer_id == customer.id)
            .order_by(ApprovalRequest.id.desc())
            .limit(25)
        )
    )
    changed = False
    for r in rows:
        if r.status == "PENDING" and approval_expired(r, settings):
            r.status = "EXPIRED"
            changed = True
    if changed:
        db.commit()
    pending = [r for r in rows if r.status == "PENDING"]
    done = [r for r in rows if r.status != "PENDING"][:10]
    return pending, done



# --------------------------------------------------------------------------- audit / admin


def list_audit(db: Session, customer: Customer | None = None, limit: int = 100) -> list[AuditEvent]:
    stmt = select(AuditEvent).order_by(AuditEvent.id.desc()).limit(limit)
    if customer is not None:
        stmt = stmt.where(AuditEvent.customer_id == customer.id)
    return list(db.scalars(stmt))


def admin_overview(db: Session) -> dict:
    return {
        "customers": db.scalar(select(func.count()).select_from(Customer)) or 0,
        "accounts": db.scalar(select(func.count()).select_from(Account)) or 0,
        "transactions": db.scalar(select(func.count()).select_from(Transaction)) or 0,
        "deposits_cents": int(db.scalar(select(func.coalesce(func.sum(Account.balance_cents), 0))) or 0),
        "customer_rows": list(db.scalars(select(Customer).order_by(Customer.id))),
    }


# --------------------------------------------------------------------------- lookups used by the agent API


def customer_by_username(db: Session, username: str) -> Customer:
    cust = db.scalar(select(Customer).where(func.lower(Customer.username) == (username or "").strip().lower()))
    if cust is None:
        raise NotFound("Customer not found.")
    return cust


def account_by_number(db: Session, customer: Customer, number: str) -> Account:
    acct = db.scalar(select(Account).where(Account.number == (number or "").strip()))
    if acct is None or acct.customer_id != customer.id:
        raise NotFound("Account not found.")
    return acct


def is_foreign_account(db: Session, customer: Customer, number: str) -> bool:
    """True when ``number`` is a real account that belongs to someone other than ``customer``."""
    acct = db.scalar(select(Account).where(Account.number == (number or "").strip()))
    return acct is not None and acct.customer_id != customer.id


def terminate_sessions(
    db: Session, customer: Customer, *, actor: str, reason: str, ip: str = "", scopes: str | None = None
) -> None:
    """Governance response to identity spoofing: kill every browser session of ``customer``.

    Sessions are signed cookies, so they cannot be deleted server-side. Instead the customer is stamped with a
    revocation time and ``security.current_customer`` rejects any cookie issued at or before it. A fresh sign-in
    through Verify issues a newer cookie and works again. The caller commits.
    """
    customer.sessions_revoked_at = time.time()
    audit(
        db,
        "SESSION_TERMINATED",
        customer=customer,
        actor=actor,
        agent_id=actor,
        delegated_user=customer.username,
        channel="agent_governed",
        ip=ip,
        detail=f"All sessions of '{customer.username}' terminated: {reason} The customer must sign in again.",
        scopes=scopes,
        governance_status="DENIED_SESSION_TERMINATED",
    )
