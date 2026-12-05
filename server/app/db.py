"""Engine + session. SQLite (WAL) by default; set DATABASE_URL to a postgresql+psycopg:// URL for Postgres.

The DB is also the job queue - see app/queue.py for the atomic claim."""
from __future__ import annotations

import os

from sqlmodel import Session, SQLModel, create_engine

from .config import settings

_is_sqlite = settings.database_url.startswith("sqlite")
# SQLite: wait up to 30s for the write lock instead of failing. The pool is sized for a fleet of scanners
# posting events/results while the UI polls (the default 5 + 10 runs dry under load).
_connect_args = {"check_same_thread": False, "timeout": 30} if _is_sqlite else {}
engine = create_engine(settings.database_url, echo=False, pool_pre_ping=True, connect_args=_connect_args,
                       pool_size=settings.db_pool_size, max_overflow=settings.db_pool_size * 2, pool_timeout=60)

if _is_sqlite:
    from sqlalchemy import event

    @event.listens_for(engine, "connect")
    def _sqlite_pragmas(dbapi_conn, _record):
        """Per connection: WAL (readers never block the writer), NORMAL sync (safe in WAL mode, no fsync per
        commit), and wait for the write lock instead of failing."""
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA synchronous=NORMAL")
        cur.execute("PRAGMA busy_timeout=30000")
        cur.close()


def init_db() -> None:
    if _is_sqlite:
        path = settings.database_url.split("///", 1)[-1]
        d = os.path.dirname(path)
        if d:
            os.makedirs(d, exist_ok=True)
    from . import models  # noqa: F401 - populate the metadata before create_all
    assert models
    SQLModel.metadata.create_all(engine)
    _add_missing_columns()


def _add_missing_columns() -> None:
    """Tiny forward-only migration: add columns a newer version introduced to tables an older one created
    (create_all never alters an existing table). New columns are nullable or carry a default."""
    from sqlalchemy import inspect, text
    insp = inspect(engine)
    with engine.begin() as conn:
        for table in SQLModel.metadata.sorted_tables:
            if not insp.has_table(table.name):
                continue
            have = {c["name"] for c in insp.get_columns(table.name)}
            for col in table.columns:
                if col.name in have:
                    continue
                ddl = col.type.compile(dialect=engine.dialect)
                default = col.default.arg if col.default is not None and not callable(col.default.arg) else None
                if isinstance(default, bool):
                    default = int(default)
                clause = ""
                if isinstance(default, (int, float)):
                    clause = f" DEFAULT {default}"
                elif isinstance(default, str) and ddl.upper().startswith(("VARCHAR", "CHAR")):
                    clause = " DEFAULT '" + default.replace("'", "''") + "'"
                conn.execute(text(f'ALTER TABLE {table.name} ADD COLUMN {col.name} {ddl}{clause}'))


def get_session():
    with Session(engine) as session:
        yield session
