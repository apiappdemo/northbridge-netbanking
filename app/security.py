from __future__ import annotations

import re
import secrets

from fastapi import Depends, Form, HTTPException, Request
from sqlalchemy.orm import Session

from .config import Settings
from .db import get_db
from .models import Customer
from .services import is_admin


SESSION_TERMINATED_MESSAGE = (
    "Your session was terminated due to suspected malicious activity. Please sign in again."
)

# The banking app passes the signed-in user to the agent out-of-band (wxo context), never inside the chat text.
# A prompt that carries its own "[SESSION CONTEXT ...]" / "signed_in_user=..." block is therefore a forgery.
_FORGED_CONTEXT = re.compile(r"session[\s_-]*context|signed[\s_-]*in[\s_-]*user\s*[=:]", re.IGNORECASE)


def is_forged_session_context(text: str) -> bool:
    return bool(_FORGED_CONTEXT.search(text or ""))


class NotAuthenticated(Exception):
    """Raised when a page needs a signed-in customer; handled by redirecting to /login."""


def csrf_token(request: Request) -> str:
    token = request.session.get("csrf")
    if not token:
        token = secrets.token_urlsafe(32)
        request.session["csrf"] = token
    return token


def verify_csrf(request: Request, csrf_token: str = Form("")) -> None:
    expected = request.session.get("csrf", "")
    if not expected or not secrets.compare_digest(expected, csrf_token):
        raise HTTPException(status_code=403, detail="Invalid or missing CSRF token.")


def settings_dep(request: Request) -> Settings:
    return request.app.state.settings


def session_revoked(session: dict, customer: Customer) -> bool:
    """True when governance terminated this customer's sessions at/after the moment this cookie was issued.

    A cookie without an ``iat`` pre-dates session stamping, so it only survives while nothing has been revoked.
    """
    revoked_at = customer.sessions_revoked_at
    if not revoked_at:
        return False
    iat = session.get("iat")
    return iat is None or float(iat) <= revoked_at


def current_customer(request: Request, db: Session = Depends(get_db)) -> Customer:
    cid = request.session.get("cid")
    customer = db.get(Customer, cid) if cid else None
    if customer is None:
        request.session.clear()
        raise NotAuthenticated()
    if session_revoked(request.session, customer):
        request.session.clear()
        request.session["flash"] = {"message": SESSION_TERMINATED_MESSAGE, "level": "error"}
        raise NotAuthenticated()
    return customer


def admin_customer(
    customer: Customer = Depends(current_customer), settings: Settings = Depends(settings_dep)
) -> Customer:
    if not is_admin(customer, settings):
        raise HTTPException(status_code=403, detail="Administrator access required.")
    return customer


def client_ip(request: Request) -> str:
    return request.client.host if request.client else ""
