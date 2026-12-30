#!/usr/bin/env python3
"""
sigma2sheepdog - turns Sigma rules (SigmaHQ) into sheepdog rules, offline.

    python tools/sigma2sheepdog.py <sigma dir> --tag r2026-07-01 [--write] [--report out.txt]

<sigma dir> is the unpacked release (it holds rules/windows/...). Without --write nothing is
changed: the numbers are printed. With --write the part of rules/sheepdog.rules between the two
marker lines is replaced by what was made, and the "# rules-version:" line is left alone (raise
it by hand).

What the PC can see decides what can be taken. The kernel sensor gives few fields, and a rule
about a field it never gives would never fire - silently. So:

  * only the kinds of event below, and only the fields named there;
  * registry rules are not taken (the kernel sensor puts the value NAME in Details, Sysmon the
    DATA: a Sigma rule means the second);
  * whatever cannot be said exactly is said NARROWER, never wider: a part of a rule that needs a
    field or a way of comparing we do not have is taken as "does not match". A rule that is left
    with nothing is not taken, and the report says why;
  * a path that starts with a drive ("C:\\Windows\\") is compared without it, anywhere in the
    path (the kernel sensor gives \\Device\\HarddiskVolumeN\\Windows\\...).

The licence (Detection Rule License 1.1) asks that the author, a link to the rule and the
licence stay with a rule that is passed on, and that what a match produces names the author.
Every rule made here carries author / source / license lines for that.
"""
import argparse
import glob
import hashlib
import os
import re
import sys
from collections import Counter

import yaml

# sheepdog's fixed limits (src/sheepdog.h)
MAX_CONDS = 8
MAX_VALS = 12
MAX_RULEVAL = 512
MAX_TITLE = 255
MAX_AUTHOR = 191           # bytes, src/sheepdog.h SdRule.author
VARIANT_CAP = 12           # sheepdog rules made from one Sigma rule
WORK_CAP = 400             # conjunctions while working one rule out

BEGIN = "# >>> sigma (made by tools/sigma2sheepdog.py: do not edit between these two lines)"
END = "# <<< sigma"

# Sigma logsource.category -> (sheepdog category, the fields the kernel sensor gives for it)
KINDS = {
    "process_creation": ("process_creation", {"Image", "CommandLine", "ParentImage"}),
    "file_event": ("file_event", {"TargetFilename", "Image"}),
    "image_load": ("image_load", {"ImageLoaded", "Image"}),
    "driver_load": ("driver_load", {"ImageLoaded"}),
    "process_access": ("process_access", {"SourceImage", "TargetImage", "GrantedAccess"}),
    "create_remote_thread": ("create_remote_thread", {"SourceImage", "TargetImage"}),
}
PATH_FIELDS = {"Image", "ParentImage", "TargetFilename", "ImageLoaded", "SourceImage", "TargetImage"}
OPS = ("contains", "startswith", "endswith")

# What happened, for a person who is not a specialist: by what the technique is for (the
# ATT&CK tactic among the rule's tags). The first one on this list that the rule names is used.
SAY = [
    ("impact", "データを壊したり使えなくしたりするときに使われる命令が実行されました",
     "心当たりがなければ、パソコンをネットワークから切り離して調べてください。"),
    ("credential-access", "パスワードなどを取り出そうとするときに使われる方法が使われました",
     "心当たりがなければ、パソコンをネットワークから切り離して調べてください。"),
    ("exfiltration", "情報を外へ持ち出すときに使われる方法が使われました",
     "心当たりがなければ、パソコンをネットワークから切り離して調べてください。"),
    ("lateral-movement", "ほかのパソコンへ広がるときに使われる方法が使われました",
     "心当たりがなければ、パソコンをネットワークから切り離して調べてください。"),
    ("command-and-control", "外から操作を受けるときに使われる方法が使われました",
     "心当たりがなければ、パソコンをネットワークから切り離して調べてください。"),
    ("persistence", "パソコンに居座るために使われる方法が使われました",
     "居座るために使われる手口です。心当たりがなければ、担当者に知らせてください。"),
    ("privilege-escalation", "強い権限を得ようとするときに使われる方法が使われました",
     "心当たりがなければ、担当者に知らせてください。"),
    ("defense-evasion", "見つからないようにするときに使われる方法が使われました",
     "心当たりがなければ、担当者に知らせてください。"),
    ("defense-impairment", "パソコンの守りを弱めるときに使われる方法が使われました",
     "心当たりがなければ、担当者に知らせてください。"),
    ("stealth", "見つからないようにするときに使われる方法が使われました",
     "心当たりがなければ、担当者に知らせてください。"),
    ("collection", "情報を集めるときに使われる方法が使われました",
     "心当たりがなければ、担当者に知らせてください。"),
    ("discovery", "パソコンやネットワークの中を調べるときに使われる命令が実行されました",
     "心当たりがなければ、担当者に知らせてください。"),
    ("execution", "攻撃でよく使われる方法で、アプリや命令が実行されました",
     "心当たりがなければ、担当者に知らせてください。"),
    ("initial-access", "外から入り込むときに使われる方法が使われました",
     "心当たりがなければ、担当者に知らせてください。"),
]
SAY_OTHER = ("攻撃で使われることがある動きが見つかりました", "心当たりがなければ、担当者に知らせてください。")


# Sigma rules that are not taken although they could be: they fire on everyday office work.
# Each one was seen to: the "must stay quiet" cases of tools/rules_test.py set it off. Our own
# rules cover the same ground with the exceptions an office PC needs. Add to this list (with the
# reason) when a rule turns out to be noisy on real PCs; the report lists what the list held back.
LEAVE_OUT = {
    "4aa6040b-3f28-44e3-a769-9208e5feb5ec": "rundll32 with a picture's name: the Windows photo viewer is started this way",
    "438025f9-5856-4663-83f7-52f878a70a50": "Office starting another program: opening a link from Word does it (ours: office_*)",
    "0ba863e6-def5-4e50-9cea-4dd8c7dc46a4": "a .cpl on a command line: opening a Control Panel page does it",
    "8e1cb247-6cf6-42fa-b440-3f27d57e9936": "a file in Office's add-in folders: Excel saving its own add-in does it (ours: office_startup_*)",
    "0e20c89d-2264-44ae-8238-aeeaba609ece": "a document in Office's startup folder: an installer package puts templates there (ours: office_startup_*)",
}


# Sigma rules that are taken NARROWER than they were written, because the wider form fired on
# everyday work on real PCs. Each entry: the reason, and what is added to every rule made from
# it - (field, op, values) that must NOT hold. Narrower only: nothing here can make a rule match
# more. tools/rules_test.py has, for each, the everyday case that must stay quiet and the case
# that must still be found.
NARROWER = {
    "4ae3e30b-b03f-43aa-87e3-b622f4048eed": (
        "Word, Excel or PowerPoint given a web address: opening a document kept in Microsoft 365 "
        "(SharePoint, OneDrive, a file in a Teams chat) does it every time. A program or script that "
        "arrives this way is ours: office_cache_executable",
        [("CommandLine", "contains", [".sharepoint.com/", "://d.docs.live.net/", "://onedrive.live.com/"])]),
    "5cddf373-ef00-4112-ad72-960ac29bac34": (
        "cmd /q /c chcp: a desktop program built on Node.js starts its shell as cmd /q /d /s /c \"chcp ...\" "
        "(seen: the Claude desktop app, each time it runs a command)",
        [("CommandLine", "contains", ["/d /s /c"])]),
    "62f7c9bf-9135-49b2-8aeb-1e54a6ecc13c": (
        "the Tor Browser: every tab is a process of its own (-contentproc), and each was a detection "
        "(84 within an hour on one PC). The start of the browser and of tor.exe is still found",
        [("CommandLine", "contains", ["-contentproc"])]),
}


class Skip(Exception):
    pass


# ---------------------------------------------------------------- values

def sigma_string(s):
    """A Sigma value -> (text, has_wildcard_inside, starts_with_star, ends_with_star).
    A backslash before * ? or \\ makes that character plain; any other backslash is itself."""
    out, wild = [], []
    i = 0
    while i < len(s):
        c = s[i]
        if c == "\\" and i + 1 < len(s) and s[i + 1] in "*?\\":
            out.append(s[i + 1]); wild.append(False); i += 2
            continue
        out.append(c); wild.append(c in "*?"); i += 1
    lead = bool(out) and wild[0] and out[0] == "*"
    trail = len(out) > (1 if lead else 0) and wild[-1] and out[-1] == "*"
    a, b = (1 if lead else 0), (len(out) - 1 if trail else len(out))
    inside = any(wild[a:b])
    return "".join(out[a:b]), inside, lead, trail


def no_drive(field, op, text):
    """A path the kernel sensor reports has no drive letter: compare what follows it."""
    if field not in PATH_FIELDS:
        return op, text
    m = re.match(r"^[A-Za-z]?:(?=\\)", text)
    if not m:
        return op, text
    text = text[m.end():]
    if op == "startswith":
        op = "contains"
    elif op == "equals":
        op = "endswith"
    return op, text


def windash(text):
    """-x is also written /x."""
    out = {text}
    if "-" in text:
        out.add(text.replace("-", "/"))
    return sorted(out)


class Cond:
    """One comparison: a field, a way to compare, values, any-of-them or all-of-them."""
    __slots__ = ("field", "op", "values", "all")

    def __init__(self, field, op, values, all_):
        self.field, self.op, self.values, self.all = field, op, tuple(values), bool(all_) and len(values) > 1

    def key(self):
        return (self.field, self.op, self.values, self.all)


FALSE, TRUE = [], [[]]     # a DNF: a list of conjunctions; a conjunction is a list of (Cond, negated)


def field_dnf(fields, spec, raw, why):
    """One "Field|modifier: value(s)" of a selection, as a DNF. What cannot be said is FALSE."""
    parts = spec.split("|")
    field, mods = parts[0], [m.lower() for m in parts[1:]]
    all_ = "all" in mods
    dash = "windash" in mods
    mods = [m for m in mods if m not in ("all", "windash")]
    if field not in fields:
        why[f"field {field}"] += 1
        return FALSE
    bad = [m for m in mods if m not in OPS]
    if bad or len(mods) > 1:
        why[f"modifier {'|'.join(bad or mods)}"] += 1
        return FALSE
    base = mods[0] if mods else "equals"
    raws = raw if isinstance(raw, list) else [raw]
    if not raws:
        return FALSE
    by_op = {}
    for v in raws:
        if v is None or v == "":
            # the sensor always gives the fields it has: "no value" never holds
            if all_:
                return FALSE
            continue
        text, inside, lead, trail = sigma_string(str(v))
        op = base
        if inside:
            why["wildcard inside a value"] += 1
            if all_:
                return FALSE
            continue
        if lead or trail:
            # *x* on top of the modifier: only makes it looser
            if base == "equals":
                op = "contains" if lead and trail else "endswith" if lead else "startswith"
            elif (base == "startswith" and lead) or (base == "endswith" and trail):
                op = "contains"
        op, text = no_drive(field, op, text)
        if op == "startswith" and field in PATH_FIELDS:
            # the kernel sensor's paths start with \Device\...: this would never hold
            why["start of a path"] += 1
            if all_:
                return FALSE
            continue
        if not text or len(text.encode("utf-8")) >= MAX_RULEVAL or "\n" in text or "\r" in text:
            why["value empty or too long"] += 1
            if all_:
                return FALSE
            continue
        for t in (windash(text) if dash else [text]):
            by_op.setdefault(op, [])
            if t not in by_op[op]:
                by_op[op].append(t)
        if dash and all_:
            why["windash with all"] += 1
            return FALSE
    if not by_op:
        return FALSE
    if all_:
        # every value must match: one conjunction
        return [[(Cond(field, op, [v], False), False) for op, vals in by_op.items() for v in vals]] \
            if len(by_op) > 1 else [[(Cond(field, op, vals, True), False) for op, vals in by_op.items()]]
    return [[(Cond(field, op, vals, False), False)] for op, vals in by_op.items()]


def dnf_and(a, b):
    out = []
    for x in a:
        for y in b:
            out.append(x + y)
            if len(out) > WORK_CAP:
                raise Skip("too many combinations")
    return out


def dnf_not(d):
    out = TRUE
    for conj in d:
        if not conj:
            return FALSE            # not TRUE
        out = dnf_and(out, [[(c, not neg)] for c, neg in conj])
    return out


def selection_dnf(fields, sel, why):
    if isinstance(sel, dict):
        d = TRUE
        for k, v in sel.items():
            d = dnf_and(d, field_dnf(fields, str(k), v, why))
        return d
    if isinstance(sel, list):
        out = []
        for item in sel:
            if isinstance(item, dict):
                out += selection_dnf(fields, item, why)
            else:
                why["keyword list"] += 1
        return out
    why["selection of an unknown shape"] += 1
    return FALSE


# ---------------------------------------------------------------- the condition line

TOKEN = re.compile(r"\s*(\(|\)|[^\s()]+)")


def parse_condition(text, names):
    toks = TOKEN.findall(text)
    pos = 0

    def peek():
        return toks[pos].lower() if pos < len(toks) else None

    def take():
        nonlocal pos
        pos += 1
        return toks[pos - 1]

    def pattern(p):
        if p.lower() == "them":
            return [n for n in names if not n.startswith("_")]
        rx = re.compile("^" + ".*".join(re.escape(x) for x in p.split("*")) + "$")
        got = [n for n in names if rx.match(n)]
        if not got:
            raise Skip("the condition names a selection that is not there")
        return got

    def atom():
        t = peek()
        if t is None:
            raise Skip("the condition ends early")
        if t == "(":
            take()
            e = expr()
            if peek() != ")":
                raise Skip("the condition has an unclosed bracket")
            take()
            return e
        if t == "not":
            take()
            return ("not", atom())
        if t in ("1", "all", "any") and pos + 1 < len(toks) and toks[pos + 1].lower() == "of":
            take(); take()
            got = pattern(take())
            return ("or" if t in ("1", "any") else "and", [("sel", n) for n in got])
        if re.fullmatch(r"\d+", t) and pos + 1 < len(toks) and toks[pos + 1].lower() == "of":
            raise Skip("the condition counts selections")
        name = take()
        if name not in names:
            raise Skip("the condition names a selection that is not there")
        return ("sel", name)

    def conj():
        items = [atom()]
        while peek() == "and":
            take()
            items.append(atom())
        return items[0] if len(items) == 1 else ("and", items)

    def expr():
        items = [conj()]
        while peek() == "or":
            take()
            items.append(conj())
        return items[0] if len(items) == 1 else ("or", items)

    if "|" in text:
        raise Skip("the condition counts events")
    e = expr()
    if pos != len(toks):
        raise Skip("the condition cannot be read")
    return e


def expr_dnf(e, sels):
    kind = e[0]
    if kind == "sel":
        return sels[e[1]]
    if kind == "not":
        return dnf_not(expr_dnf(e[1], sels))
    parts = [expr_dnf(x, sels) for x in e[1]]
    if kind == "or":
        out = []
        for p in parts:
            out += p
        if len(out) > WORK_CAP:
            raise Skip("too many combinations")
        return out
    out = TRUE
    for p in parts:
        out = dnf_and(out, p)
    return out


# ---------------------------------------------------------------- to sheepdog rules

def tidy(conj):
    """One conjunction -> a list of (Cond, negated) that fits the limits, or None when it can never hold."""
    seen, out = {}, []
    for c, neg in conj:
        k = c.key()
        if k in seen:
            if seen[k] != neg:
                return None                 # x and not x
            continue
        seen[k] = neg
        out.append((c, neg))
    return out


def split_values(conj):
    """Conditions with more values than fit become several. Returns a list of conjunctions."""
    variants = [[]]
    for c, neg in conj:
        if len(c.values) <= MAX_VALS:
            variants = [v + [(c, neg)] for v in variants]
            continue
        chunks = [c.values[i:i + MAX_VALS] for i in range(0, len(c.values), MAX_VALS)]
        if c.all != neg:
            # all-of (or none-of): every piece must hold
            variants = [v + [(Cond(c.field, c.op, ch, c.all), neg) for ch in chunks] for v in variants]
        else:
            # any-of: one rule for each piece
            variants = [v + [(Cond(c.field, c.op, ch, c.all), neg)] for v in variants for ch in chunks]
        if len(variants) > WORK_CAP:
            raise Skip("too many combinations")
    return variants


def quote(v):
    if v[0] in " \t" or v[-1] in " \t" or (len(v) >= 2 and v[0] == '"' and v[-1] == '"'):
        return '"' + v + '"'
    return v


def one_line(s):
    return re.sub(r"\s+", " ", str(s)).strip()


def cut_bytes(s, n):
    b = s.encode("utf-8")
    return s if len(b) <= n else b[:n].decode("utf-8", "ignore").rstrip()


def say(tags):
    names = {str(t).lower().split(".", 1)[1] for t in tags or [] if str(t).lower().startswith("attack.")}
    names = {n.replace("_", "-") for n in names}
    for tactic, ja, do in SAY:
        if tactic in names:
            return ja, do
    return SAY_OTHER


def convert(doc, rel, tag, stats, why_all):
    ls = doc.get("logsource") or {}
    if (ls.get("product") or "windows").lower() != "windows":
        raise Skip("not for Windows")
    cat = (ls.get("category") or "").lower()
    if cat not in KINDS:
        raise Skip(f"kind of event we do not get: {cat or 'service ' + str(ls.get('service'))}")
    sd_cat, fields = KINDS[cat]
    det = doc.get("detection")
    if not isinstance(det, dict) or "condition" not in det:
        raise Skip("no detection")
    cond = det["condition"]
    if isinstance(cond, list):
        raise Skip("several conditions")
    rid = str(doc.get("id") or "")
    if not re.fullmatch(r"[0-9a-fA-F-]{36}", rid):
        raise Skip("no id")
    if rid.lower() in LEAVE_OUT:
        raise Skip("left out on purpose: " + LEAVE_OUT[rid.lower()])
    author = one_line(doc.get("author") or "")
    if not author:
        raise Skip("no author")

    why = Counter()
    names = [k for k in det if k != "condition"]
    sels = {n: selection_dnf(fields, det[n], why) for n in names}
    dnf = expr_dnf(parse_condition(str(cond), names), sels)

    variants = []
    for conj in dnf:
        t = tidy(conj)
        if t is None or not any(not neg for _c, neg in t):
            continue
        for v in split_values(t):
            if len(v) > MAX_CONDS:
                raise Skip("too many conditions in one rule")
            variants.append(v)
    seen, uniq = set(), []
    for v in variants:
        k = tuple(sorted((c.key(), neg) for c, neg in v))
        if k not in seen:
            seen.add(k)
            uniq.append(v)
    if not uniq:
        top = why.most_common(1)
        raise Skip("nothing left: " + (top[0][0] if top else "it can never hold"))
    if len(uniq) > VARIANT_CAP:
        raise Skip("too many rules from one")
    for k, n in why.items():
        why_all[k] += n
    if why:
        stats["narrower"] += 1

    title = cut_bytes(one_line(doc.get("title") or rid), MAX_TITLE)
    ja, do = say(doc.get("tags"))
    out = []
    extra = NARROWER.get(rid.lower(), ("", []))[1]
    if extra:
        if sd_cat != "process_creation" or any(len(v) + len(extra) > MAX_CONDS for v in uniq):
            raise Skip("cannot be narrowed as NARROWER says")
        stats["narrowed by us"] += 1
    for i, v in enumerate(uniq):
        out.append("[rule]")
        out.append(f"title    = {title}")
        out.append(f"id       = sigma_{rid.lower()}" + (f"#{i + 1}" if len(uniq) > 1 else ""))
        out.append("level    = low")
        out.append(f"category = {sd_cat}")
        out.append(f"author   = {cut_bytes(author, MAX_AUTHOR)}")
        out.append(f"source   = https://github.com/SigmaHQ/sigma/blob/{tag}/{rel}")
        out.append("license  = DRL-1.1")
        out.append(f"ja       = {ja}")
        out.append(f"do       = {do}")
        # what must hold first, and of those the quick comparisons (the end of a path) before the
        # searches through a command line: most events are told "no" by the first line
        for c, neg in sorted(v, key=lambda x: (x[1], x[0].op == "contains", len(x[0].values))):
            key = "matchnot" if neg else "match   "
            suffix = "" if c.op == "equals" else "|" + c.op
            out.append(f"{key} = {c.field}{suffix} {quote(c.values[0])}")
            more = "and" if c.all else "or"
            for val in c.values[1:]:
                out.append(f"{more:<8} = {quote(val)}")
        for field, op, values in extra:         # ours: see NARROWER
            out.append(f"matchnot = {field}|{op} {quote(values[0])}")
            for val in values[1:]:
                out.append(f"{'or':<8} = {quote(val)}")
        out.append("")
    stats["made"] += len(uniq)
    stats[f"kind {sd_cat}"] += 1
    stats[f"sigma level {doc.get('level')}"] += 1
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("sigma", help="the unpacked Sigma release (holds rules/windows)")
    ap.add_argument("--tag", required=True, help="the release, e.g. r2026-07-01 (for the links)")
    ap.add_argument("--zip-sha256", default="", help="of the package the rules came from (written into the header)")
    ap.add_argument("--write", action="store_true", help="replace the sigma part of rules/sheepdog.rules")
    ap.add_argument("--rules", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "rules", "sheepdog.rules"))
    ap.add_argument("--report", help="write the list of what was not taken, and why, to this file")
    a = ap.parse_args()

    root = os.path.abspath(a.sigma)
    files = sorted(glob.glob(os.path.join(root, "rules", "windows", "**", "*.yml"), recursive=True))
    if not files:
        sys.exit(f"no rules under {os.path.join(root, 'rules', 'windows')}")
    stats, skips, why_all = Counter(), Counter(), Counter()
    body, report = [], []
    for fp in files:
        rel = os.path.relpath(fp, root).replace("\\", "/")
        try:
            with open(fp, encoding="utf-8") as fh:
                docs = [d for d in yaml.safe_load_all(fh) if isinstance(d, dict) and d.get("detection")]
        except Exception as e:  # noqa: BLE001
            skips["cannot be read"] += 1
            report.append(f"{rel}\tcannot be read: {type(e).__name__}")
            continue
        for doc in docs:
            stats["seen"] += 1
            try:
                body += convert(doc, rel, a.tag, stats, why_all)
                stats["taken"] += 1
            except Skip as s:
                reason = str(s)
                skips[re.sub(r": .*", "", reason) if reason.startswith(("kind of event", "nothing left", "left out on purpose")) else reason] += 1
                report.append(f"{rel}\t{reason}")

    head = [
        BEGIN,
        "#",
        f"# From the Sigma rules of SigmaHQ (https://github.com/SigmaHQ/sigma), release {a.tag}"
        + (f", package sha256 {a.zip_sha256}" if a.zip_sha256 else "") + ".",
        "# They are under the Detection Rule License 1.1 (\"license = DRL-1.1\" below):",
        "#   https://github.com/SigmaHQ/Detection-Rule-License/blob/main/LICENSE.Detection.Rules.md",
        "# Each rule names its author and links to the rule it was made from. They were changed: put",
        "# into sheepdog's form, cut down to what the kernel sensor reports (a part that needs anything",
        "# else is taken as \"does not match\"), and one Sigma rule may be several rules here (#1, #2 ...).",
        "# The ja / do lines are sheepdog's own.",
        f"# {stats['taken']} Sigma rules -> {stats['made']} rules.",
        "#",
        "",
    ]
    section = "\n".join(head + body + [END]) + "\n"

    print(f"seen {stats['seen']}  taken {stats['taken']}  rules made {stats['made']}  "
          f"(narrower than the original: {stats['narrower']})")
    for k in sorted(k for k in stats if k.startswith(("kind ", "sigma level "))):
        print(f"  {k}: {stats[k]}")
    print("not taken:")
    for k, n in skips.most_common():
        print(f"  {n:5d}  {k}")
    print("parts taken as \"does not match\":")
    for k, n in why_all.most_common(12):
        print(f"  {n:5d}  {k}")
    print(f"size of the part: {len(section.encode('utf-8'))} bytes, sha256 {hashlib.sha256(section.encode('utf-8')).hexdigest()[:16]}")

    if a.report:
        with open(a.report, "w", encoding="utf-8", newline="\n") as fh:
            fh.write("\n".join(report) + "\n")
    if a.write:
        path = os.path.abspath(a.rules)
        with open(path, encoding="utf-8", newline="") as fh:
            text = fh.read()
        nl = "\r\n" if "\r\n" in text else "\n"
        section = section.replace("\n", nl)
        if BEGIN in text and END in text:
            i, j = text.index(BEGIN), text.index(END) + len(END)
            j = j + len(nl) if text[j:j + len(nl)] == nl else j
            text = text[:i] + section + text[j:]
        else:
            text = text.rstrip("\r\n") + nl + nl + section
        with open(path, "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
        print(f"wrote the sigma part of {path}")


if __name__ == "__main__":
    main()
