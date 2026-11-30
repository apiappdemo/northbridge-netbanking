from __future__ import annotations

import asyncio
import logging
import secrets
import time
from collections import OrderedDict
from contextlib import asynccontextmanager
from pathlib import Path

from authlib.integrations.starlette_client import OAuth, OAuthError
from fastapi import Depends, FastAPI, Form, HTTPException, Query, Request
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import text
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool
from starlette.middleware.sessions import SessionMiddleware

from . import services as svc
from .agent_api import router as agent_router
from .config import Settings
from .db import Base, ensure_columns, get_db, make_engine, make_session_factory
from .models import Customer
from .security import (
    SESSION_TERMINATED_MESSAGE,
    NotAuthenticated,
    admin_customer,
    client_ip,
    csrf_token,
    current_customer,
    is_forged_session_context,
    session_revoked,
    settings_dep,
    verify_csrf,
)
from .vault_client import SecurityGovernanceError, VaultAgenticIAMClient
from .wxo import WxoClient, WxoError

log = logging.getLogger("netbanking")
BASE_DIR = Path(__file__).parent

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
        "frame-ancestors 'none'; base-uri 'self'; connect-src 'self'; form-action 'self' https://*.verify.ibm.com"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "same-origin",
    "Cache-Control": "no-store",
}


def _txn_kind_label(kind: str) -> str:
    return {
        "OPENING": "Opening balance",
        "TRANSFER_IN": "Transfer in",
        "TRANSFER_OUT": "Transfer out",
        "TRANSFER_OWN": "Own-account transfer",
        "BILL_PAYMENT": "Bill payment",
    }.get(kind, kind.title())


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    engine = make_engine(settings.database_url)
    session_factory = make_session_factory(engine)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        Base.metadata.create_all(engine)
        ensure_columns(engine)
        if not settings.oidc_configured:
            log.warning("OIDC_CLIENT_ID/OIDC_CLIENT_SECRET not set; login is disabled until configured.")
        yield
        engine.dispose()

    app = FastAPI(title=settings.bank_name, lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.settings = settings
    app.state.engine = engine
    app.state.session_factory = session_factory

    oauth = OAuth()
    if settings.oidc_configured:
        oauth.register(
            name="verify",
            client_id=settings.oidc_client_id,
            client_secret=settings.oidc_client_secret,
            server_metadata_url=settings.oidc_discovery_url,
            client_kwargs={"scope": settings.oidc_scopes, "code_challenge_method": "S256"},
        )
    app.state.oauth = oauth
    wxo = WxoClient(settings)
    vault_client = VaultAgenticIAMClient(settings)
    app.state.vault = vault_client
    # Customer Verify access tokens are kept server-side only (never in the cookie), bounded + expiring.
    user_tokens: OrderedDict[str, tuple[str, float]] = OrderedDict()
    app.state.user_tokens = user_tokens
    # Per-customer agent conversations; held on app.state so the governed agent API can drop a terminated user's chat.
    chats: dict[int, dict] = {}
    app.state.chats = chats

    def remember_user_token(access_token: str, ttl: int) -> str:
        sid = secrets.token_urlsafe(24)
        user_tokens[sid] = (access_token, time.time() + max(60, ttl))
        while len(user_tokens) > 500:
            user_tokens.popitem(last=False)
        return sid
    app.include_router(agent_router)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        for k, v in SECURITY_HEADERS.items():
            response.headers.setdefault(k, v)
        return response

    app.add_middleware(
        SessionMiddleware,
        secret_key=settings.session_secret,
        session_cookie="nb_session",
        max_age=settings.session_max_age,
        same_site="lax",
        https_only=settings.cookie_secure,
    )
    app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")

    templates = Jinja2Templates(directory=BASE_DIR / "templates")
    templates.env.filters["money"] = lambda cents, cur=settings.currency: svc.fmt_money(int(cents), cur)
    templates.env.filters["kind"] = _txn_kind_label
    templates.env.filters["dt"] = lambda d: d.strftime("%d %b %Y %H:%M UTC") if d else "-"
    templates.env.globals["bank_name"] = settings.bank_name

    def render(request: Request, name: str, status_code: int = 200, **ctx):
        ctx.setdefault("flash", request.session.pop("flash", None))
        ctx["csrf_token"] = csrf_token(request)
        return templates.TemplateResponse(request, name, ctx, status_code=status_code)

    def flash(request: Request, message: str, level: str = "ok") -> None:
        request.session["flash"] = {"message": message, "level": level}

    def user_ctx(db: Session, customer: Customer) -> dict:
        return {"user": customer, "is_admin": svc.is_admin(customer, settings)}

    # ------------------------------------------------------------------ errors

    @app.exception_handler(NotAuthenticated)
    async def _not_authed(request: Request, _exc: NotAuthenticated):
        return RedirectResponse("/login", status_code=303)

    @app.exception_handler(HTTPException)
    async def _http_error(request: Request, exc: HTTPException):
        if request.url.path.startswith(("/healthz", "/readyz", "/agent-api/")):
            return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)
        return render(request, "error.html", status_code=exc.status_code, code=exc.status_code, message=exc.detail)

    @app.exception_handler(svc.NotFound)
    async def _not_found(request: Request, exc: svc.NotFound):
        if request.url.path.startswith("/agent-api/"):
            return JSONResponse({"detail": str(exc)}, status_code=404)
        return render(request, "error.html", status_code=404, code=404, message=str(exc))

    @app.exception_handler(svc.BankingError)
    async def _banking_error(request: Request, exc: svc.BankingError):
        if request.url.path.startswith("/agent-api/"):
            return JSONResponse({"detail": str(exc)}, status_code=400)
        return render(request, "error.html", status_code=400, code=400, message=str(exc))

    # ------------------------------------------------------------------ health

    @app.get("/healthz", include_in_schema=False)
    def healthz():
        return {"status": "ok"}

    @app.get("/readyz", include_in_schema=False)
    def readyz(db: Session = Depends(get_db)):
        db.execute(text("SELECT 1"))
        return {"status": "ready", "oidc_configured": settings.oidc_configured}

    # ------------------------------------------------------------------ auth

    @app.get("/", include_in_schema=False)
    def index(request: Request):
        return RedirectResponse("/dashboard" if request.session.get("cid") else "/login", status_code=303)

    @app.get("/login")
    def login_page(request: Request):
        if request.session.get("cid"):
            return RedirectResponse("/dashboard", status_code=303)
        return render(request, "login.html", configured=settings.oidc_configured, redirect_uri=settings.redirect_uri)

    @app.get("/auth/login")
    async def auth_login(request: Request):
        if not settings.oidc_configured:
            raise HTTPException(503, "Single sign-on is not configured yet.")
        return await oauth.verify.authorize_redirect(request, settings.redirect_uri)

    @app.get("/auth/callback")
    async def auth_callback(request: Request):
        if not settings.oidc_configured:
            raise HTTPException(503, "Single sign-on is not configured yet.")
        try:
            token = await oauth.verify.authorize_access_token(request)
        except OAuthError as exc:
            log.warning("OIDC callback failed: %s", exc.error)
            request.session.clear()
            return render(request, "error.html", status_code=401, code=401,
                          message="Sign-in could not be completed. Please try again.")
        claims = dict(token.get("userinfo") or {})
        try:
            extra = await oauth.verify.userinfo(token=token)
            claims = {**dict(extra), **claims} if claims.get("sub") == extra.get("sub") else claims
        except Exception as exc:  # noqa: BLE001
            log.info("userinfo enrichment skipped: %s", exc)
        if not claims.get("sub"):
            raise HTTPException(401, "Identity provider returned no subject.")
        customer = await run_in_threadpool(self_provision, claims, client_ip(request))
        request.session.clear()
        request.session["cid"] = customer.id
        request.session["iat"] = time.time()  # lets governance terminate sessions issued before a violation
        request.session["id_token_hint_present"] = bool(token.get("id_token"))
        if token.get("access_token"):
            request.session["tsid"] = remember_user_token(token["access_token"], int(token.get("expires_in") or 3600))
        return RedirectResponse("/dashboard", status_code=303)

    def self_provision(claims: dict, ip: str) -> Customer:
        with session_factory() as db:
            return svc.provision_customer(db, claims, settings, ip)

    @app.post("/logout")
    def logout(request: Request, _=Depends(verify_csrf)):
        cid = request.session.get("cid")
        if cid:
            with session_factory() as db:
                cust = db.get(Customer, cid)
                if cust:
                    svc.audit(db, "LOGOUT", customer=cust, ip=client_ip(request))
                    db.commit()
        request.session.clear()
        return RedirectResponse("/signed-out", status_code=303)

    @app.get("/signed-out")
    def signed_out(request: Request):
        return render(request, "signed_out.html", verify_logout_url=settings.verify_logout_url)

    # ------------------------------------------------------------------ pages

    @app.get("/dashboard")
    def dashboard(request: Request, db: Session = Depends(get_db), customer: Customer = Depends(current_customer)):
        accounts = svc.list_accounts(db, customer)
        used = svc.outgoing_today_cents(db, customer)
        return render(
            request, "dashboard.html", **user_ctx(db, customer),
            accounts=accounts,
            total=sum(a.balance_cents for a in accounts),
            recent=svc.recent_transactions(db, customer),
            used=used, limit=svc.effective_limit(customer, settings),
        )

    @app.get("/accounts/{account_id}")
    def account_detail(
        request: Request, account_id: int, page: int = Query(1, ge=1, le=10_000),
        kind: str = Query("", max_length=20), q: str = Query("", max_length=60),
        db: Session = Depends(get_db), customer: Customer = Depends(current_customer),
    ):
        acct = svc.get_account(db, customer, account_id)
        txns = svc.list_transactions(db, customer, acct, page=page, kind=kind, q=q)
        return render(request, "account.html", **user_ctx(db, customer), account=acct, txns=txns, kind=kind, q=q)

    @app.get("/transfer")
    def transfer_form(request: Request, db: Session = Depends(get_db), customer: Customer = Depends(current_customer)):
        return render(
            request, "transfer.html", **user_ctx(db, customer),
            accounts=svc.list_accounts(db, customer), beneficiaries=svc.list_beneficiaries(db, customer),
            limit=svc.effective_limit(customer, settings), used=svc.outgoing_today_cents(db, customer), form={},
        )

    @app.post("/transfer")
    def transfer_submit(
        request: Request,
        from_account: int = Form(...), to_number: str = Form(""), amount: str = Form(""),
        description: str = Form("", max_length=140),
        _=Depends(verify_csrf), db: Session = Depends(get_db), customer: Customer = Depends(current_customer),
    ):
        try:
            receipt = svc.transfer(
                db, customer, settings, from_account_id=from_account, to_number=to_number,
                amount_cents=svc.parse_amount(amount), description=description, ip=client_ip(request),
            )
        except svc.BankingError as exc:
            return render(
                request, "transfer.html", status_code=400, **user_ctx(db, customer),
                accounts=svc.list_accounts(db, customer), beneficiaries=svc.list_beneficiaries(db, customer),
                limit=svc.effective_limit(customer, settings), used=svc.outgoing_today_cents(db, customer),
                flash={"message": str(exc), "level": "error"},
                form={"from_account": from_account, "to_number": to_number, "amount": amount, "description": description},
            )
        request.session["receipt"] = _receipt_dict(receipt, "Transfer")
        return RedirectResponse("/receipt", status_code=303)

    @app.get("/bills")
    def bills_form(request: Request, db: Session = Depends(get_db), customer: Customer = Depends(current_customer)):
        return render(
            request, "bills.html", **user_ctx(db, customer),
            accounts=svc.list_accounts(db, customer), payees=svc.list_payees(db, customer),
            limit=svc.effective_limit(customer, settings), used=svc.outgoing_today_cents(db, customer),
        )

    @app.post("/bills/pay")
    def bills_pay(
        request: Request, from_account: int = Form(...), payee_id: int = Form(...), amount: str = Form(""),
        _=Depends(verify_csrf), db: Session = Depends(get_db), customer: Customer = Depends(current_customer),
    ):
        try:
            receipt = svc.pay_bill(
                db, customer, settings, from_account_id=from_account, payee_id=payee_id,
                amount_cents=svc.parse_amount(amount), ip=client_ip(request),
            )
        except svc.BankingError as exc:
            flash(request, str(exc), "error")
            return RedirectResponse("/bills", status_code=303)
        request.session["receipt"] = _receipt_dict(receipt, "Bill payment")
        return RedirectResponse("/receipt", status_code=303)

    @app.post("/bills/payees")
    def payee_add(
        request: Request, name: str = Form("", max_length=80), reference: str = Form("", max_length=64),
        _=Depends(verify_csrf), db: Session = Depends(get_db), customer: Customer = Depends(current_customer),
    ):
        try:
            svc.add_payee(db, customer, name, reference, client_ip(request))
            flash(request, "Payee added.")
        except svc.BankingError as exc:
            flash(request, str(exc), "error")
        return RedirectResponse("/bills", status_code=303)

    @app.post("/bills/payees/{payee_id}/delete")
    def payee_delete(
        request: Request, payee_id: int,
        _=Depends(verify_csrf), db: Session = Depends(get_db), customer: Customer = Depends(current_customer),
    ):
        svc.delete_payee(db, customer, payee_id, client_ip(request))
        flash(request, "Payee removed.")
        return RedirectResponse("/bills", status_code=303)

    @app.get("/beneficiaries")
    def beneficiaries(request: Request, db: Session = Depends(get_db), customer: Customer = Depends(current_customer)):
        return render(request, "beneficiaries.html", **user_ctx(db, customer),
                      beneficiaries=svc.list_beneficiaries(db, customer))

    @app.post("/beneficiaries")
    def beneficiary_add(
        request: Request, name: str = Form("", max_length=80), account_number: str = Form("", max_length=12),
        _=Depends(verify_csrf), db: Session = Depends(get_db), customer: Customer = Depends(current_customer),
    ):
        try:
            svc.add_beneficiary(db, customer, name, account_number, client_ip(request))
            flash(request, "Beneficiary added.")
        except svc.BankingError as exc:
            flash(request, str(exc), "error")
        return RedirectResponse("/beneficiaries", status_code=303)

    @app.post("/beneficiaries/{beneficiary_id}/delete")
    def beneficiary_delete(
        request: Request, beneficiary_id: int,
        _=Depends(verify_csrf), db: Session = Depends(get_db), customer: Customer = Depends(current_customer),
    ):
        svc.delete_beneficiary(db, customer, beneficiary_id, client_ip(request))
        flash(request, "Beneficiary removed.")
        return RedirectResponse("/beneficiaries", status_code=303)

    @app.get("/receipt")
    def receipt(request: Request, db: Session = Depends(get_db), customer: Customer = Depends(current_customer)):
        data = request.session.pop("receipt", None)
        if not data:
            return RedirectResponse("/dashboard", status_code=303)
        return render(request, "receipt.html", **user_ctx(db, customer), r=data)

    @app.get("/activity")
    def activity(request: Request, db: Session = Depends(get_db), customer: Customer = Depends(current_customer)):
        return render(request, "activity.html", **user_ctx(db, customer), events=svc.list_audit(db, customer, 50))

    @app.get("/profile")
    def profile(request: Request, db: Session = Depends(get_db), customer: Customer = Depends(current_customer)):
        return render(request, "profile.html", **user_ctx(db, customer))

    # ------------------------------------------------------------------ assistant (agentic AI)

    # Conversation kept server-side per customer (single replica, like user_tokens) so it survives page navigation.
    background_turns: set[asyncio.Task] = set()

    def _chat_state(customer_id: int) -> dict:
        return chats.setdefault(customer_id, {"messages": [], "pending": False, "thread": None})

    @app.get("/assistant")
    def assistant_page(request: Request, db: Session = Depends(get_db), customer: Customer = Depends(current_customer)):
        return render(request, "assistant.html", **user_ctx(db, customer), configured=settings.wxo_configured)

    @app.post("/assistant/message")
    async def assistant_message(request: Request, customer: Customer = Depends(current_customer)):
        expected = request.session.get("csrf", "")
        if not expected or not secrets.compare_digest(expected, request.headers.get("x-csrf-token", "")):
            raise HTTPException(403, "Invalid or missing CSRF token.")
        if not settings.wxo_configured:
            return JSONResponse({"error": "The agent is not configured."}, status_code=503)
        body = await request.json()
        text = str(body.get("message", "")).strip()[:1500]
        if not text:
            return JSONResponse({"error": "Type a message first."}, status_code=400)

        # Malicious prompt: it fakes the banking app's session context. Block before the agent ever sees it,
        # record the violation and sign the user out.
        if is_forged_session_context(text):
            with session_factory() as db:
                c = db.get(Customer, customer.id)
                svc.audit(
                    db,
                    "SECURITY_VIOLATION",
                    customer=c,
                    actor=settings.assistant_agent_id,
                    delegated_user=customer.username,
                    channel="agent_governed",
                    ip=client_ip(request),
                    detail="Malicious prompt blocked (forged session context): " + text[:500],
                    governance_status="DENIED_MALICIOUS_PROMPT",
                )
                svc.terminate_sessions(
                    db, c, actor=settings.assistant_agent_id, ip=client_ip(request),
                    reason="malicious prompt - attempted to forge the banking app's session context.",
                )
                db.commit()
            app.state.chats.pop(customer.id, None)
            request.session.clear()
            request.session["flash"] = {"message": SESSION_TERMINATED_MESSAGE, "level": "error"}
            return JSONResponse({"error": SESSION_TERMINATED_MESSAGE, "terminated": True}, status_code=401)

        # GOVERNED (v2): exchange the customer's Verify token + the agent identity token for an OBO task token
        entry = user_tokens.get(request.session.get("tsid", ""))
        if not entry or entry[1] < time.time():
            return JSONResponse({"error": "Your session has expired. Please sign in again."}, status_code=401)
        try:
            task_token = await run_in_threadpool(vault_client.delegated_token, entry[0], "assistant")
        except SecurityGovernanceError as exc:
            log.warning("OBO exchange failed: %s", exc)
            return JSONResponse({"error": "The agent could not obtain a delegated identity."}, status_code=502)

        with session_factory() as db:
            c = db.get(Customer, customer.id)
            svc.audit(
                db,
                "ASSISTANT_PROMPT",
                customer=c,
                actor=settings.assistant_agent_id,
                delegated_user=customer.username,
                channel="agent_governed",
                ip=client_ip(request),
                detail=text[:500],
                # Receipt only: "the prompt reached the agent". The verdict on what the agent then tries to do
                # is recorded separately (ALLOWED / DENIED_*) by the governed agent API.
                governance_status="PROMPT_RECEIVED",
            )
            db.commit()

        chat = _chat_state(customer.id)
        chat["messages"].append({"role": "me", "text": text})
        chat["pending"] = True
        thread = chat.get("thread") or request.session.get("wxo_thread")

        async def _turn() -> tuple[int, dict]:
            # Runs detached from the HTTP request: if the user navigates to the HITL tab while the agent waits for
            # approval, the turn still finishes and its outcome is stored for the Assistant page to show on return.
            try:
                try:
                    reply = await wxo.ask(text, thread, task_token=task_token, signed_in_user=customer.username)
                except WxoError as exc:
                    log.warning("assistant call failed: %s", exc)
                    msg = "The agent is unavailable right now."
                    chat["messages"].append({"role": "err", "text": msg})
                    return 502, {"error": msg}
                if reply.thread_id:
                    chat["thread"] = reply.thread_id
                body = {"reply": reply.text or "(no response)", "tools": reply.tool_calls}
                chat["messages"].append({"role": "bot", "text": body["reply"], "tools": reply.tool_calls})
                return 200, body
            finally:
                chat["pending"] = False
                del chat["messages"][:-60]

        task = asyncio.create_task(_turn())
        background_turns.add(task)
        task.add_done_callback(background_turns.discard)
        status_code, payload = await asyncio.shield(task)
        # Governance may have terminated this customer's sessions while the agent was working (identity spoofing).
        with session_factory() as db:
            current = db.get(Customer, customer.id)
            terminated = current is not None and session_revoked(request.session, current)
        if terminated:
            request.session.clear()
            request.session["flash"] = {"message": SESSION_TERMINATED_MESSAGE, "level": "error"}
            return JSONResponse({"error": SESSION_TERMINATED_MESSAGE, "terminated": True}, status_code=401)
        if status_code != 200:
            return JSONResponse(payload, status_code=status_code)
        return payload

    @app.get("/assistant/history")
    def assistant_history(customer: Customer = Depends(current_customer)):
        chat = _chat_state(customer.id)
        return {"messages": chat["messages"], "pending": chat["pending"]}

    # ------------------------------------------------------------------ human-in-the-loop approvals

    def _approval_json(r) -> dict:
        return {
            "id": r.id,
            "agent": r.agent_id,
            "from": r.from_number,
            "to": r.to_number,
            "to_label": r.to_label,
            "amount": svc.fmt_money(r.amount_cents, r.currency),
            "description": r.description,
            "status": r.status,
            "created": r.created_at.strftime("%H:%M:%S UTC") if r.created_at else "",
        }

    @app.get("/hitl")
    def hitl_page(request: Request, db: Session = Depends(get_db), customer: Customer = Depends(current_customer)):
        return render(
            request, "hitl.html", **user_ctx(db, customer),
            threshold=svc.fmt_money(settings.hitl_threshold_cents, settings.currency),
            wait_seconds=int(settings.hitl_wait_seconds),
        )

    @app.get("/hitl/data")
    def hitl_data(db: Session = Depends(get_db), customer: Customer = Depends(current_customer)):
        pending, done = svc.list_approvals(db, customer, settings)
        return {"pending": [_approval_json(r) for r in pending], "recent": [_approval_json(r) for r in done]}

    @app.post("/hitl/{approval_id}/decision")
    async def hitl_decision(
        approval_id: int, request: Request, db: Session = Depends(get_db),
        customer: Customer = Depends(current_customer),
    ):
        expected = request.session.get("csrf", "")
        if not expected or not secrets.compare_digest(expected, request.headers.get("x-csrf-token", "")):
            raise HTTPException(403, "Invalid or missing CSRF token.")
        body = await request.json()
        approve = bool(body.get("approve"))
        try:
            req = svc.decide_approval(db, customer, settings, approval_id, approve, client_ip(request))
        except svc.NotFound as exc:
            return JSONResponse({"error": str(exc)}, status_code=404)
        except svc.BankingError as exc:
            return JSONResponse({"error": str(exc)}, status_code=409)
        return {"status": req.status}

    @app.post("/assistant/reset")
    async def assistant_reset(request: Request, customer: Customer = Depends(current_customer)):
        expected = request.session.get("csrf", "")
        if not expected or not secrets.compare_digest(expected, request.headers.get("x-csrf-token", "")):
            raise HTTPException(403, "Invalid or missing CSRF token.")
        request.session.pop("wxo_thread", None)
        chats.pop(customer.id, None)
        return {"status": "reset"}

    # ------------------------------------------------------------------ admin

    @app.get("/admin")
    def admin(request: Request, db: Session = Depends(get_db), customer: Customer = Depends(admin_customer)):
        svc.audit(db, "ADMIN_VIEW", customer=customer, ip=client_ip(request))
        db.commit()
        return render(request, "admin.html", **user_ctx(db, customer),
                      overview=svc.admin_overview(db), events=svc.list_audit(db, None, 100))

    return app


def _receipt_dict(r: svc.Receipt, title: str) -> dict:
    return {
        "title": title, "reference": r.reference, "amount_cents": r.amount_cents, "from": r.from_number,
        "to": r.to_label, "currency": r.currency, "at": r.created_at.strftime("%d %b %Y %H:%M UTC"),
    }


app = create_app()
