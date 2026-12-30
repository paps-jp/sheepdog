"""Run the smoke test against MariaDB, then check the startup schema code there.

    SHEEPDOG_SMOKE_DB_URL='mysql+pymysql://USER:PASSWORD@HOST:PORT/sheepdog_smoke?charset=utf8mb4' \
        python tools/smoke_mariadb.py            (from the server/ directory)

Every table in that database is DROPPED, several times. To make a mistake harmless the
database name must end in "_smoke"; this never runs against a database named anything else.

What it does:
  1. tools/smoke_test.py with the app pointed at MariaDB
  2. a database with the old schema gets the missing columns and indexes, existing rows read back ''
  3. several processes starting at the same moment on an empty database all succeed
  4. the same on an old-schema database: every column is added exactly once
"""
import json
import os
import pathlib
import subprocess
import sys
import time

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import make_url

ROOT = pathlib.Path(__file__).resolve().parents[1]
WORKERS = 6
OLD_TABLES = ("tenant", "agent")   # what old_schema() below creates

url = os.environ.get("SHEEPDOG_SMOKE_DB_URL", "")
if not url:
    sys.exit(__doc__)
parsed = make_url(url)
if parsed.get_backend_name() not in ("mysql", "mariadb"):
    sys.exit("SHEEPDOG_SMOKE_DB_URL must be a mysql+pymysql:// URL (for SQLite just run tools/smoke_test.py)")
if not (parsed.database or "").endswith("_smoke"):
    sys.exit(f"refusing: database {parsed.database!r} does not end in '_smoke' (its tables would be dropped)")

# What the app itself says it has: the tables of its models, and the columns it adds to an
# existing table. Read from the app so that this keeps up when a column or a table is added.
os.environ["SHEEPDOG_DB_URL"] = url
os.environ.pop("SHEEPDOG_DB_PASSWORD", None)
os.environ["SHEEPDOG_ENV"] = "dev"
sys.path.insert(0, str(ROOT))
from app import models  # noqa: E402,F401  (registers the tables)
from app import db as appdb  # noqa: E402

TABLES = sorted(appdb.Base.metadata.tables)
INDEXES = sorted(f"{t.name}.{i.name}" for t in appdb.Base.metadata.sorted_tables for i in t.indexes)
EXPECTED = sorted(f"{t}.{name}" for t in OLD_TABLES for name, _ in appdb._ADDED_COLUMNS.get(t, []))
appdb.engine.dispose()

eng = create_engine(url)
ok = 0


def check(cond, label):
    global ok
    assert cond, f"FAIL: {label}"
    print(f"  ok: {label}")
    ok += 1


def wipe():
    with eng.connect() as c:
        c.execute(text("SET FOREIGN_KEY_CHECKS=0"))
        for t in inspect(c).get_table_names():
            c.execute(text(f"DROP TABLE `{t}`"))
        c.execute(text("SET FOREIGN_KEY_CHECKS=1"))
        c.commit()


def indexes_now():
    insp = inspect(eng)
    return {f"{t}.{i['name']}" for t in insp.get_table_names() for i in insp.get_indexes(t)}


def old_schema():
    """tenant and agent as they were at first, before any column of _ADDED_COLUMNS existed."""
    with eng.begin() as c:
        c.execute(text("CREATE TABLE tenant (id INTEGER PRIMARY KEY AUTO_INCREMENT, name VARCHAR(120), "
                       "created_at DATETIME)"))
        c.execute(text("CREATE TABLE agent (id INTEGER PRIMARY KEY AUTO_INCREMENT, tenant_id INTEGER, "
                       "hostname VARCHAR(255), key_hash VARCHAR(64), os VARCHAR(120), version VARCHAR(40), "
                       "enrolled_at DATETIME, last_seen DATETIME)"))
        c.execute(text("INSERT INTO tenant (id, name) VALUES (1, 'old')"))
        c.execute(text("INSERT INTO agent (id, tenant_id, hostname) VALUES (1, 1, 'OLD-PC')"))


# what one gunicorn worker does at startup, in a process of its own
STARTUP = (
    "import json, sys, time; sys.path.insert(0, sys.argv[1]); "
    "from app import models; from app.db import init_schema; "
    "time.sleep(max(0.0, float(sys.argv[2]) - time.time())); "
    "print(json.dumps(init_schema()))"
)


def start_together(n):
    """n processes call init_schema at the same instant. Returns [(exit code, added, stderr)]."""
    env = dict(os.environ, SHEEPDOG_DB_URL=url, SHEEPDOG_ENV="dev")
    env.pop("SHEEPDOG_DB_PASSWORD", None)
    at = time.time() + 4.0  # late enough for every interpreter to have imported the app
    procs = [subprocess.Popen([sys.executable, "-c", STARTUP, str(ROOT), str(at)], env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
             for _ in range(n)]
    out = []
    for p in procs:
        so, se = p.communicate(timeout=120)
        added = json.loads(so.strip().splitlines()[-1]) if p.returncode == 0 and so.strip() else None
        out.append((p.returncode, added, se.strip()[-400:]))
    return out


with eng.connect() as c:
    version = c.execute(text("SELECT VERSION()")).scalar()
print(f"server: {version}, database: {parsed.database}")

print("\n[1] tools/smoke_test.py against MariaDB")
wipe()
r = subprocess.run([sys.executable, str(ROOT / "tools" / "smoke_test.py")],
                   cwd=str(ROOT), env=dict(os.environ, SHEEPDOG_SMOKE_DB_URL=url))
check(r.returncode == 0, "smoke_test.py passes with the app on MariaDB")

print("\n[2] old schema, one process")
wipe()
old_schema()
res = start_together(1)
check(res[0][0] == 0 and sorted(res[0][1]) == EXPECTED, f"the missing columns are added and reported: {res[0][1]}")
with eng.connect() as c:
    check(c.execute(text("SELECT contact_name FROM tenant WHERE id=1")).scalar() == ""
          and c.execute(text("SELECT sensor FROM agent WHERE id=1")).scalar() == "",
          "existing rows read back '' in the new columns")
    check(sorted(inspect(c).get_table_names()) == TABLES,
          f"the tables the old database lacked are created ({len(TABLES)} in all)")
check(set(INDEXES) <= indexes_now(),
      f"every index of the models exists, also on the tables that were there before ({len(INDEXES)} in all)")
res = start_together(1)
check(res[0][0] == 0 and res[0][1] == [], "a second start adds nothing")

print(f"\n[3] empty database, {WORKERS} processes at once (x5)")
for i in range(5):
    wipe()
    res = start_together(WORKERS)
    bad = [r for r in res if r[0] != 0]
    check(not bad, f"round {i + 1}: all {WORKERS} started" + (f" -- {bad[0][2]}" if bad else ""))
    check(sorted(inspect(eng).get_table_names()) == TABLES, f"round {i + 1}: {len(TABLES)} tables exist")

print(f"\n[4] old schema, {WORKERS} processes at once (x5)")
for i in range(5):
    wipe()
    old_schema()
    res = start_together(WORKERS)
    bad = [r for r in res if r[0] != 0]
    check(not bad, f"round {i + 1}: all {WORKERS} started" + (f" -- {bad[0][2]}" if bad else ""))
    added = sorted(a for r in res for a in (r[1] or []))
    check(added == EXPECTED, f"round {i + 1}: each column added exactly once, by one process")
    check(set(INDEXES) <= indexes_now(), f"round {i + 1}: every index of the models exists")

wipe()
eng.dispose()
print(f"\nALL {ok} MARIADB CHECKS PASSED ({version})")
