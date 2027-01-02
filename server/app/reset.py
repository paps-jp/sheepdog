"""「テスト用のリセット」: putting what an organization has recorded back to the start, to try things out.

Somebody who is trying sheepdog (how a notice arrives, what is settled by itself, what the AI
says) wants to begin again from nothing, and nothing at the console deletes a notice otherwise.
So this is offered only where the operator says so:

    SHEEPDOG_DEBUG_TENANTS   "" = nobody (the page shows nothing), "all", or organization numbers ("1,4")

What can be put back, each on its own (Settings -> Reset for testing, routes/members.py):

    alerts   every notice of the organization, settled or not, with what hangs on them: the mails
             counted for them, and what was looked up around one
    quiet    every 「今後も問題なしにする」 (app/quiet.py)
    known    what the organization judged to be fine or bad in the ledger of shapes (app/known.py):
             after this nothing is settled for it "because it was fine before". What the operator
             approved for everybody is not the organization's, and stays.

What is NOT touched: the readings of the AI (they are what the month's share and the readings
bought are counted from - they only lose the number of their notices), the PCs, the people, and
what each PC keeps on its own disk (its own list of detections).
"""
from __future__ import annotations

import logging

from sqlalchemy.orm import Session

from . import known, quiet
from .config import settings
from .models import Alert, Analysis, GateAllow, Lookup, Notification, Quiet, Stored, utcnow

log = logging.getLogger("sheepdog.reset")

PARTS = ("alerts", "quiet", "known")


def offered(tenant_id: int) -> bool:
    who = settings.debug_tenants
    return who == "all" or (bool(who) and str(tenant_id) in [w.strip() for w in who.split(",")])


def counts(db: Session, tid: int) -> dict:
    """How much there is of each part (what the page says beside each choice)."""
    return {"alerts": db.query(Alert).filter(Alert.tenant_id == tid).count(),
            "quiet": db.query(Quiet).filter(Quiet.tenant_id == tid).count(),
            "known": known.judged(db, tid)}


def run(db: Session, tid: int, parts, user_id: int) -> dict:
    """Put these parts back to the start; how many of each went. The caller commits."""
    done = {}
    if "alerts" in parts:
        done["alerts"] = db.query(Alert).filter(Alert.tenant_id == tid).delete(synchronize_session=False)
        db.query(Notification).filter(Notification.tenant_id == tid).delete(synchronize_session=False)
        db.query(Lookup).filter(Lookup.tenant_id == tid, Lookup.alert_id.isnot(None)).delete(synchronize_session=False)
        # what names a notice by its number and stays: the number may be given to another one later
        db.query(Stored).filter(Stored.tenant_id == tid).update({Stored.alert_id: None}, synchronize_session=False)
        db.query(Quiet).filter(Quiet.tenant_id == tid).update({Quiet.alert_id: None}, synchronize_session=False)
        db.query(GateAllow).filter(GateAllow.tenant_id == tid).update({GateAllow.alert_id: None}, synchronize_session=False)
        db.query(Analysis).filter(Analysis.tenant_id == tid).update({Analysis.alert_id: 0}, synchronize_session=False)
    if "quiet" in parts:
        rows = quiet.of_tenant(db, tid)
        for q in rows:
            quiet.revoke(db, q, user_id, utcnow())      # what was filed under it stays settled, as a person's word
        done["quiet"] = len(rows)
    if "known" in parts:
        done["known"] = known.forget(db, tid)
    log.warning("reset: organization %d, by user %d: %s", tid, user_id,
                ", ".join(f"{k} {v}" for k, v in done.items()) or "nothing")
    return done
