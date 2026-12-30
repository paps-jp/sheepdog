"""Vouchers (a payment code): the plan without a card, for whom the operator hands a code.

What a code is
  16 symbols shown as XXXX-XXXX-XXXX-XXXX, drawn at random (about 79 bits) from letters and
  digits that are not mistaken for one another. It says for how many PCs and for how many
  months the plan is, and whether readings of the AI come with it. One code is one row here,
  and no two rows can hold the same code.

Against misuse
  - Only the SHA-256 of a code is kept. The code is shown once, when it is made; after that
    neither the operator nor a copy of the database can give it out again.
  - A code is used once, by one organization: the row goes from unused to used in one
    statement, so two people typing the same code at the same moment cannot both have it.
  - A code can have a last day, and the operator can take an unused one back.
  - Typing is slowed down where it is typed (routes/pay.py), and a code that was refused is
    never written to a log.
  - What is said when a code is refused does not tell an unknown code from a used one.

Who makes the codes
  The operator, on the server (this file is also the command):
      python -m app.voucher issue --seats 5 --months 12 [--points 0] [--days 90] [--note ...] [--count 1]
      python -m app.voucher list
      python -m app.voucher revoke ID
  issue(), listing() and revoke() are what a page for the operator would call as well.

Several codes of one organization follow one another: the next begins when the one before it
ends, so no day that was given is lost by typing a code early.
"""
import calendar
import datetime as dt
import logging
import secrets
import unicodedata

from sqlalchemy import func, update
from sqlalchemy.orm import Session

from .models import Tenant, User, Voucher, utcnow
from .security import sha256_hex

log = logging.getLogger("sheepdog.voucher")

ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"     # no 0/O/1/I/L: it is read from paper and typed
LENGTH = 16
MAX_SEATS, MAX_MONTHS, MAX_POINTS, MAX_COUNT, MAX_DAYS = 2000, 36, 100_000, 100, 730
DAYS = 90                    # a code is good for this long unless the operator says otherwise


class Refused(Exception):
    """The code was not taken. `why`: shape (not written like a code) | no (unknown, used,
    taken back or past its day: not told apart) | card (the plan is being paid by card)"""
    def __init__(self, why: str):
        super().__init__(why)
        self.why = why


def new_code() -> str:
    return "".join(secrets.choice(ALPHABET) for _ in range(LENGTH))


def show(code: str) -> str:
    return "-".join(code[i:i + 4] for i in range(0, len(code), 4))


def normalize(value: str) -> str | None:
    """A typed code as it is kept (dashes, spaces and case do not matter; a code typed with
    the Japanese input on arrives as full-width letters), or None: not written like a code."""
    value = unicodedata.normalize("NFKC", value or "")
    c = "".join(ch for ch in value.upper() if ch not in "- \t\u2010\u2011\u2012\u2013\u2014\u2015\u30fc\u2212")
    return c if len(c) == LENGTH and all(ch in ALPHABET for ch in c) else None


def add_months(t: dt.datetime, months: int) -> dt.datetime:
    y, m = divmod(t.month - 1 + months, 12)
    y, m = t.year + y, m + 1
    return t.replace(year=y, month=m, day=min(t.day, calendar.monthrange(y, m)[1]))


# ------------------------------------------------------------------ the operator's side

def issue(db: Session, seats: int, months: int, points: int = 0, days: int | None = DAYS, note: str = "",
          now: dt.datetime | None = None) -> tuple[Voucher, str]:
    """Make one code. The code is returned here and nowhere else: it cannot be read back."""
    now = now or utcnow()
    if not (1 <= seats <= MAX_SEATS and 1 <= months <= MAX_MONTHS and 0 <= points <= MAX_POINTS):
        raise ValueError("seats, months or points out of range")
    if days is not None and not 1 <= days <= MAX_DAYS:
        raise ValueError("days out of range")
    code = new_code()
    v = Voucher(code_hash=sha256_hex(code), tail=code[-4:], seats=seats, months=months, points=points,
                note="".join(ch for ch in note if ch.isprintable()).strip()[:120], created_at=now,
                expires_at=now + dt.timedelta(days=days) if days is not None else None)
    db.add(v)
    db.commit()         # two codes alike: the unique index refuses the second (it does not happen at 79 bits)
    log.info("voucher: %s made (%s PCs, %s months, %s readings)", v.id, seats, months, points)
    return v, code


def revoke(db: Session, voucher_id: int, now: dt.datetime | None = None) -> bool:
    """Take an unused code back. A code that was used stays as it is: what it gave was given."""
    hit = db.execute(update(Voucher).where(Voucher.id == voucher_id, Voucher.tenant_id.is_(None), Voucher.revoked_at.is_(None))
                     .values(revoked_at=now or utcnow())).rowcount
    db.commit()
    if hit:
        log.info("voucher: %s taken back", voucher_id)
    return bool(hit)


def state(v: Voucher, now: dt.datetime) -> str:
    """used | revoked | expired | unused"""
    if v.tenant_id is not None:
        return "used"
    if v.revoked_at is not None:
        return "revoked"
    return "expired" if v.expires_at is not None and v.expires_at <= now else "unused"


def listing(db: Session, limit: int = 500) -> list[Voucher]:
    return db.query(Voucher).order_by(Voucher.id.desc()).limit(limit).all()


def offered(db: Session) -> bool:
    """The operator hands codes out here: one has been made. (Where none ever was, no page asks for one.)"""
    return db.query(Voucher.id).limit(1).first() is not None


# ------------------------------------------------------------------ what an organization has from its codes

def ahead(db: Session, tenant_id: int, now: dt.datetime) -> list[Voucher]:
    """The codes of the organization whose months are not over: the one in force and those after it."""
    return (db.query(Voucher).filter(Voucher.tenant_id == tenant_id, Voucher.ends_at > now)
            .order_by(Voucher.starts_at, Voucher.id).all())


def in_force(db: Session, tenant_id: int, now: dt.datetime) -> Voucher | None:
    """The code the plan runs on now (if two overlap, the one for more PCs)."""
    return (db.query(Voucher).filter(Voucher.tenant_id == tenant_id, Voucher.starts_at <= now, Voucher.ends_at > now)
            .order_by(Voucher.seats.desc(), Voucher.id).first())


def use(db: Session, tenant: Tenant, user: User | None, typed: str, now: dt.datetime,
        not_before: dt.datetime | None = None) -> Voucher:
    """The organization uses a code. Its months begin now, or when what the organization
    already has ends (`not_before`: the day a plan paid by card runs to; and the end of the
    codes it used before). Raises Refused."""
    code = normalize(typed)
    if code is None:
        raise Refused("shape")
    v = db.query(Voucher).filter(Voucher.code_hash == sha256_hex(code)).first()
    if v is None or state(v, now) != "unused":
        raise Refused("no")
    last = db.query(func.max(Voucher.ends_at)).filter(Voucher.tenant_id == tenant.id, Voucher.ends_at > now).scalar()
    start = max(t for t in (now, last, not_before) if t is not None)
    hit = db.execute(update(Voucher).where(Voucher.id == v.id, Voucher.tenant_id.is_(None), Voucher.revoked_at.is_(None))
                     .values(tenant_id=tenant.id, used_by=user.id if user is not None else None, used_at=now,
                             starts_at=start, ends_at=add_months(start, v.months))).rowcount
    if not hit:                 # someone else typed it in the same moment
        db.rollback()
        raise Refused("no")
    if v.points:
        db.execute(update(Tenant).where(Tenant.id == tenant.id).values(ai_points=Tenant.ai_points + v.points))
    db.commit()
    db.refresh(v)
    log.info("voucher: %s used by organization %s", v.id, tenant.id)
    return v


# ------------------------------------------------------------------ the command

_STATE_JA = {"used": "使用済み", "revoked": "取り消し", "expired": "期限切れ", "unused": "未使用"}


def _day(t: dt.datetime | None) -> str:
    return t.strftime("%Y-%m-%d") if t else "-"


def main(argv: list[str] | None = None) -> int:
    import argparse
    from .db import SessionLocal

    ap = argparse.ArgumentParser(prog="python -m app.voucher", description="利用券 (支払いコード) を作る・一覧する・取り消す")
    sub = ap.add_subparsers(dest="cmd", required=True)
    mk = sub.add_parser("issue", help="コードを作る (コードが表示されるのは、このときだけ)")
    mk.add_argument("--seats", type=int, required=True, help="パソコンの台数")
    mk.add_argument("--months", type=int, required=True, help="使える月数")
    mk.add_argument("--points", type=int, default=0, help="一緒に付ける AI の回数 (既定 0)")
    mk.add_argument("--days", type=int, default=DAYS, help=f"コードを使える期限 (発行からの日数、既定 {DAYS}。0 で期限なし)")
    mk.add_argument("--note", default="", help="運営の覚え書き (渡す相手など。団体には見えない)")
    mk.add_argument("--count", type=int, default=1, help="同じ内容で作る枚数 (既定 1)")
    sub.add_parser("list", help="作ったコードの一覧 (コードそのものは出ない)")
    rv = sub.add_parser("revoke", help="まだ使われていないコードを取り消す")
    rv.add_argument("id", type=int)
    a = ap.parse_args(argv)

    with SessionLocal() as db:
        if a.cmd == "issue":
            if not 1 <= a.count <= MAX_COUNT:
                ap.error(f"--count は 1 から {MAX_COUNT} まで")
            try:
                made = [issue(db, a.seats, a.months, a.points, a.days or None, a.note) for _ in range(a.count)]
            except ValueError:
                ap.error(f"--seats は 1〜{MAX_SEATS}、--months は 1〜{MAX_MONTHS}、--points は 0〜{MAX_POINTS}、--days は 0〜{MAX_DAYS}")
            v = made[0][0]
            print(f"利用券を {len(made)} 枚作りました: パソコン {v.seats} 台分 · {v.months} か月"
                  + (f" · AI の回数 {v.points} 回" if v.points else "")
                  + (f" · {_day(v.expires_at)} (UTC) まで使えます" if v.expires_at else " · 期限なし"))
            for v, code in made:
                print(f"  番号 {v.id}: {show(code)}")
            print("コードが表示されるのは、いまだけです。あとから読み出すことはできません。")
        elif a.cmd == "list":
            now = utcnow()
            print("番号  末尾   台数  月数  回数  状態      作った日    期限        使った団体 / 期間 / 覚え書き")
            for v in listing(db):
                what = _STATE_JA[state(v, now)]
                tail = f"団体 {v.tenant_id} · {_day(v.starts_at)}〜{_day(v.ends_at)}" if v.tenant_id is not None else ""
                print(f"{v.id:<5} …{v.tail}  {v.seats:<5} {v.months:<5} {v.points:<5} {what:<8}  {_day(v.created_at)}  {_day(v.expires_at):<10}  "
                      + " · ".join(x for x in (tail, v.note) if x))
        elif a.cmd == "revoke":
            if revoke(db, a.id):
                print(f"番号 {a.id} を取り消しました。")
            else:
                print(f"番号 {a.id} は取り消せません (無いか、使用済みか、すでに取り消してあります)。")
                return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
