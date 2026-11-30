from __future__ import annotations

from collections.abc import Iterator

from fastapi import Request
from sqlalchemy import Engine, create_engine, event, inspect, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from sqlalchemy.pool import StaticPool


class Base(DeclarativeBase):
    pass


def make_engine(url: str) -> Engine:
    kwargs: dict = {}
    is_sqlite = url.startswith("sqlite")
    in_memory = is_sqlite and (url in ("sqlite://", "sqlite:///:memory:") or ":memory:" in url)
    if is_sqlite:
        kwargs["connect_args"] = {"check_same_thread": False, "timeout": 30}
        if in_memory:
            kwargs["poolclass"] = StaticPool
    engine = create_engine(url, **kwargs)

    if is_sqlite:

        @event.listens_for(engine, "connect")
        def _pragmas(dbapi_conn, _record):  # pragma: no cover - trivial
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            if not in_memory:
                cur.execute("PRAGMA journal_mode=WAL")
            cur.close()

    return engine


def make_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def get_db(request: Request) -> Iterator[Session]:
    db = request.app.state.session_factory()
    try:
        yield db
    finally:
        db.close()


def ensure_columns(engine: Engine) -> None:
    """Additive schema upgrade for existing databases (create_all never alters tables)."""
    insp = inspect(engine)
    if "customers" in insp.get_table_names():
        cols = {c["name"] for c in insp.get_columns("customers")}
        if "daily_limit_cents" not in cols:
            with engine.begin() as conn:
                conn.execute(text("ALTER TABLE customers ADD COLUMN daily_limit_cents BIGINT"))
        if "sessions_revoked_at" not in cols:
            with engine.begin() as conn:
                conn.execute(text("ALTER TABLE customers ADD COLUMN sessions_revoked_at FLOAT"))
    if "audit_events" in insp.get_table_names():
        cols = {c["name"] for c in insp.get_columns("audit_events")}
        if "agent_id" not in cols:
            with engine.begin() as conn:
                conn.execute(text("ALTER TABLE audit_events ADD COLUMN agent_id VARCHAR(128)"))
        if "delegated_user" not in cols:
            with engine.begin() as conn:
                conn.execute(text("ALTER TABLE audit_events ADD COLUMN delegated_user VARCHAR(128)"))
        if "scopes" not in cols:
            with engine.begin() as conn:
                conn.execute(text("ALTER TABLE audit_events ADD COLUMN scopes VARCHAR(255)"))
        if "governance_status" not in cols:
            with engine.begin() as conn:
                conn.execute(text("ALTER TABLE audit_events ADD COLUMN governance_status VARCHAR(32)"))
