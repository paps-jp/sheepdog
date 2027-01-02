"""SQLAlchemy engine/session. Sync ORM (endpoints run in FastAPI's threadpool).

DB-agnostic: SQLite for dev, MariaDB (mysql+pymysql) for prod — same models.
"""
import logging
from contextlib import contextmanager

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker
from sqlalchemy.schema import CreateIndex

from .config import settings

log = logging.getLogger("sheepdog")

connect_args = {}
engine_args = {}
if settings.db_url.startswith("sqlite"):
    connect_args = {"check_same_thread": False}
else:
    # MariaDB closes idle connections (wait_timeout); do not keep one longer than 30 minutes
    engine_args = {"pool_recycle": 1800}

engine = create_engine(
    settings.db_url,
    connect_args=connect_args,
    pool_pre_ping=True,
    future=True,
    **engine_args,
)

SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


# create_all() never alters an existing table, so columns added after a database
# was first created are applied here at startup (idempotent).
_ADDED_COLUMNS = {
    "tenant": [("contact_name", "VARCHAR(80) NOT NULL DEFAULT ''"),
               ("contact_phone", "VARCHAR(40) NOT NULL DEFAULT ''"),
               ("notify_email", "VARCHAR(500) NOT NULL DEFAULT ''"),
               ("auto_update", "INTEGER NOT NULL DEFAULT 1"),
               ("notice", "VARCHAR(400) NOT NULL DEFAULT ''"),
               ("notice_at", "DATETIME NULL"),
               ("ai_on", "INTEGER NOT NULL DEFAULT 0"),
               ("ai_points", "INTEGER NOT NULL DEFAULT 0"),
               ("solo", "INTEGER NOT NULL DEFAULT 0"),
               ("net_policy", "VARCHAR(8) NOT NULL DEFAULT ''"),
               ("net_release", "INTEGER NOT NULL DEFAULT 1"),
               ("share_at", "DATETIME NULL"), ("share_said_at", "DATETIME NULL")],
    "user": [("name", "VARCHAR(80) NOT NULL DEFAULT ''"),
             ("disabled", "INTEGER NOT NULL DEFAULT 0"),
             ("lang", "VARCHAR(8) NOT NULL DEFAULT ''")],
    "agent": [("display_name", "VARCHAR(80) NOT NULL DEFAULT ''"),
              ("sensor", "VARCHAR(16) NOT NULL DEFAULT ''"),
              ("isolated", "INTEGER NULL"),
              ("rules_version", "VARCHAR(32) NOT NULL DEFAULT ''"),
              ("update_first", "INTEGER NOT NULL DEFAULT 0"),
              ("update_note", "VARCHAR(24) NOT NULL DEFAULT ''"),
              ("update_note_at", "DATETIME NULL"),
              ("diag", "TEXT NULL"),
              ("diag_at", "DATETIME NULL"),
              ("hw_id", "VARCHAR(64) NOT NULL DEFAULT ''"),
              ("os_id", "VARCHAR(64) NOT NULL DEFAULT ''"),
              ("hw_seen_at", "DATETIME NULL"),
              ("dup_hw", "VARCHAR(64) NOT NULL DEFAULT ''"),
              ("dup_at", "DATETIME NULL"),
              ("removed_at", "DATETIME NULL"),
              ("terms_ver", "VARCHAR(20) NOT NULL DEFAULT ''"),
              ("terms_at", "DATETIME NULL"),
              ("net_policy", "VARCHAR(8) NOT NULL DEFAULT ''"),
              ("purpose", "VARCHAR(2) NOT NULL DEFAULT ''"),
              ("purpose_wish", "VARCHAR(2) NOT NULL DEFAULT ''"),
              ("purpose_held", "VARCHAR(1) NOT NULL DEFAULT ''"),
              ("purpose_said_at", "DATETIME NULL")],
    "alert": [("act", "INTEGER NOT NULL DEFAULT 0"),
              ("status", "VARCHAR(16) NOT NULL DEFAULT 'open'"),
              ("resolution", "VARCHAR(16) NOT NULL DEFAULT ''"),
              ("resolved_by", "INTEGER NULL"),
              ("resolved_at", "DATETIME NULL"),
              ("resolve_note", "VARCHAR(200) NOT NULL DEFAULT ''"),
              ("quiet_id", "INTEGER NULL"),
              ("private", "INTEGER NOT NULL DEFAULT 0")],
    "command": [("sent_at", "DATETIME NULL")],
    "enrollment_token": [("max_uses", "INTEGER NOT NULL DEFAULT 0"),
                         ("uses", "INTEGER NOT NULL DEFAULT 0"),
                         ("invitee_name", "VARCHAR(80) NOT NULL DEFAULT ''"),
                         ("invitee_email", "VARCHAR(255) NOT NULL DEFAULT ''"),
                         ("mailed_at", "DATETIME NULL"),
                         ("agent_id", "INTEGER NULL")],
    "support_thread": [("shown_at", "DATETIME NULL")],
    "checkout": [("amount", "INTEGER NULL"),
                 ("currency", "VARCHAR(3) NOT NULL DEFAULT ''")],
    "known_shape": [("seen", "INTEGER NOT NULL DEFAULT 0")],
}


def ensure_columns(bind=None) -> list[str]:
    """Add the columns of _ADDED_COLUMNS that a table does not have yet.
    Returns the ones this call added, as "table.column"."""
    bind = bind or engine
    insp = inspect(bind)
    quote = bind.dialect.identifier_preparer.quote   # "user" is a reserved word on some databases
    added = []
    with bind.connect() as conn:
        for table, cols in _ADDED_COLUMNS.items():
            if not insp.has_table(table):
                continue
            have = {c["name"] for c in insp.get_columns(table)}
            for name, ddl in cols:
                if name in have:
                    continue
                # One transaction per ALTER and no savepoint: MariaDB commits on DDL, which
                # discards savepoints, so releasing one afterwards fails although the ALTER worked.
                try:
                    conn.execute(text(f"ALTER TABLE {quote(table)} ADD COLUMN {quote(name)} {ddl}"))
                    conn.commit()
                except Exception:
                    conn.rollback()
                    # started without init_schema's lock: another process may have just added it
                    now = {c["name"] for c in inspect(conn).get_columns(table)}
                    conn.rollback()
                    if name not in now:
                        raise
                else:
                    added.append(f"{table}.{name}")
    return added


def ensure_indexes(bind=None) -> list[str]:
    """Create the indexes of the models that an existing table does not have yet: create_all()
    makes an index only together with its table, so one added to the models later never reaches
    a database that already exists. Returns the ones this call created, as "table.index".

    An index that cannot be created (a unique one over rows that are not unique) is logged and
    left out: the app works without it, only slower or less strict, and must still start."""
    bind = bind or engine
    insp = inspect(bind)
    added = []
    with bind.connect() as conn:
        for table in Base.metadata.sorted_tables:
            if not insp.has_table(table.name):
                continue
            have = {i["name"] for i in insp.get_indexes(table.name)}
            for index in sorted(table.indexes, key=lambda i: i.name or ""):
                if not index.name or index.name in have:
                    continue
                try:
                    conn.execute(CreateIndex(index))
                    conn.commit()
                except Exception as exc:
                    conn.rollback()
                    # started without init_schema's lock: another process may have just made it
                    now = {i["name"] for i in inspect(conn).get_indexes(table.name)}
                    conn.rollback()
                    if index.name not in now:
                        log.error("schema: could not create index %s on %s: %s",
                                  index.name, table.name, str(exc).splitlines()[0][:200])
                else:
                    added.append(f"{table.name}.{index.name}")
    return added


@contextmanager
def _schema_lock(bind, timeout_s: int = 60):
    """One process at a time changes the schema. gunicorn starts several workers at once and
    each runs the startup code; without this, two of them CREATE the same table and one dies.
    MariaDB/MySQL: a named server-side lock, released by itself if the holder's connection drops.
    SQLite (dev, one process): nothing to do."""
    if bind.dialect.name not in ("mysql", "mariadb"):
        yield
        return
    name = f"sheepdog.schema.{bind.url.database}"[:64]
    with bind.connect() as conn:
        got = conn.execute(text("SELECT GET_LOCK(:n, :t)"), {"n": name, "t": timeout_s}).scalar()
        if got != 1:
            raise RuntimeError(f"could not get the schema lock {name!r} within {timeout_s}s")
        try:
            yield
        finally:
            conn.execute(text("SELECT RELEASE_LOCK(:n)"), {"n": name})


def init_schema(bind=None) -> list[str]:
    """Create missing tables, add missing columns, then create missing indexes. Safe to call
    from every worker at startup. Returns the columns it added."""
    bind = bind or engine
    with _schema_lock(bind):
        Base.metadata.create_all(bind=bind)
        added = ensure_columns(bind)
        indexes = ensure_indexes(bind)
        if indexes:
            log.warning("schema: created indexes %s", ", ".join(indexes))
        return added


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
