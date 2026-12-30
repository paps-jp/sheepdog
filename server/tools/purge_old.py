"""Delete alerts and command records that are older than the retention period.

    python tools/purge_old.py [--dry-run] [--alert-days N] [--command-days N] [--lookup-days N]   (from server/)

The periods come from the environment (see app/config.py) unless given on the command line:
    SHEEPDOG_RETAIN_ALERT_DAYS     alerts, counted from when the server received them
    SHEEPDOG_RETAIN_COMMAND_DAYS   kill / isolate records, counted from when they were queued
    SHEEPDOG_RETAIN_LOOKUP_DAYS    lines a PC sent out of its own record when somebody asked (default 30)
0 (the default of the first two) keeps that table forever. Deleting cannot be undone: try --dry-run first.

In production the "purge" service of deploy/compose.yml runs this once a day. Rows go in small
batches, each its own transaction, so the app keeps answering while a large backlog is removed.
A command record is deleted by age whatever its state, so one that no PC ever picked up
cannot be executed months later.
"""
import argparse
import datetime as dt
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from sqlalchemy import delete, func, select, text  # noqa: E402

from app.config import settings  # noqa: E402
from app.db import engine  # noqa: E402
from app.models import Alert, Command, Lookup, StartList, utcnow  # noqa: E402

MIN_DAYS = 7  # a typo such as "1" must not empty the table


def purge(conn, model, ts_col, days: int, batch: int, dry_run: bool) -> int:
    """Delete rows of `model` whose `ts_col` is older than `days`. Returns how many
    (with dry_run: how many would be)."""
    table = model.__tablename__
    if days <= 0:
        print(f"purge: {table}: kept forever (period is 0)")
        return 0
    cutoff = utcnow() - dt.timedelta(days=days)
    stamp = cutoff.strftime("%Y-%m-%dT%H:%M:%SZ")
    if dry_run:
        n = conn.execute(select(func.count()).select_from(model).where(ts_col < cutoff)).scalar()
        conn.rollback()
        print(f"purge: {table}: {n} row(s) older than {days} days (before {stamp}) WOULD be deleted")
        return n
    total = 0
    while True:
        # oldest rows have the lowest ids, so this stops after `batch` hits instead of scanning
        ids = conn.execute(
            select(model.id).where(ts_col < cutoff).order_by(model.id).limit(batch)
        ).scalars().all()
        if not ids:
            conn.rollback()
            break
        conn.execute(delete(model).where(model.id.in_(ids)))
        conn.commit()
        total += len(ids)
    print(f"purge: {table}: deleted {total} row(s) older than {days} days (before {stamp})")
    return total


def main() -> int:
    ap = argparse.ArgumentParser(description="Delete alerts and command records past their retention period.")
    ap.add_argument("--dry-run", action="store_true", help="count what would be deleted, delete nothing")
    ap.add_argument("--alert-days", type=int, default=settings.retain_alert_days)
    ap.add_argument("--command-days", type=int, default=settings.retain_command_days)
    ap.add_argument("--lookup-days", type=int, default=settings.retain_lookup_days)
    ap.add_argument("--batch", type=int, default=2000, help="rows per transaction")
    ap.add_argument("--allow-short", action="store_true", help=f"allow a period under {MIN_DAYS} days")
    args = ap.parse_args()

    for name, days in (("alert", args.alert_days), ("command", args.command_days), ("lookup", args.lookup_days)):
        if days < 0 or (0 < days < MIN_DAYS and not args.allow_short):
            print(f"purge: refusing: {name} period of {days} day(s) is under {MIN_DAYS} "
                  f"(a typo? pass --allow-short if it is meant)", file=sys.stderr)
            return 2

    with engine.connect() as conn:
        mysql = conn.dialect.name in ("mysql", "mariadb")
        if mysql:
            # one purge at a time, e.g. a manual run while the daily one is going
            got = conn.execute(text("SELECT GET_LOCK(:n, 0)"),
                               {"n": f"sheepdog.purge.{engine.url.database}"[:64]}).scalar()
            if got != 1:
                print("purge: another purge is running; nothing done")
                return 0
        purge(conn, Alert, Alert.received_at, args.alert_days, args.batch, args.dry_run)
        purge(conn, Command, Command.created_at, args.command_days, args.batch, args.dry_run)
        purge(conn, Lookup, Lookup.created_at, args.lookup_days, min(args.batch, 200), args.dry_run)
        # what a PC listed as starting by itself: asked for like a look into its record, kept as long
        purge(conn, StartList, StartList.created_at, args.lookup_days, min(args.batch, 200), args.dry_run)
        # the named lock goes away with the connection
    return 0


if __name__ == "__main__":
    sys.exit(main())
