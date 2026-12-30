"""SQLAlchemy engine/session setup."""
from __future__ import annotations

from collections.abc import Iterator

from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import get_settings


class Base(DeclarativeBase):
    pass


def _make_engine(url: str):
    is_sqlite = url.startswith("sqlite")
    connect_args = {"check_same_thread": False} if is_sqlite else {}
    kwargs: dict = {"connect_args": connect_args, "pool_pre_ping": True}
    if not is_sqlite:
        # Recover cleanly from idle disconnects on managed serverless PostgreSQL (e.g. Neon)
        kwargs["pool_recycle"] = 300
    eng = create_engine(url, **kwargs)
    if is_sqlite:
        @event.listens_for(eng, "connect")
        def _sqlite_pragmas(dbapi_conn, _):  # pragma: no cover - trivial
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            cur.execute("PRAGMA journal_mode=WAL")
            cur.close()
    return eng


engine = _make_engine(get_settings().resolved_database_url)
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def configure_engine(url: str) -> None:
    """Re-point the engine (used by tests)."""
    global engine
    engine = _make_engine(url)
    SessionLocal.configure(bind=engine)


def _migrate_schema() -> None:
    """Idempotent, non-destructive schema upgrades for databases created before multi-user support."""
    insp = inspect(engine)
    tables = set(insp.get_table_names())
    if "users" in tables:
        user_cols = {c["name"] for c in insp.get_columns("users")}
        if "token_version" not in user_cols:
            with engine.begin() as conn:
                conn.execute(text("ALTER TABLE users ADD COLUMN token_version INTEGER NOT NULL DEFAULT 0"))
    if "scans" not in tables:
        return
    cols = {c["name"] for c in insp.get_columns("scans")}
    if "user_id" not in cols:
        with engine.begin() as conn:
            conn.execute(text(
                "ALTER TABLE scans ADD COLUMN user_id VARCHAR(32) REFERENCES users(id) ON DELETE CASCADE"
            ))
    with engine.begin() as conn:
        conn.execute(text("CREATE INDEX IF NOT EXISTS ix_scans_user_id ON scans (user_id)"))


def init_db() -> None:
    from app import models  # noqa: F401  (register models)

    Base.metadata.create_all(bind=engine)
    _migrate_schema()


def get_db() -> Iterator[Session]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
