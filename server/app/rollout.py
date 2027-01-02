"""What the PCs fetch by themselves, and which PCs: the answer to a heartbeat.

Two kinds of file live in SHEEPDOG_INSTALLER_DIR next to the installer the console hands out:

    sheepdog-setup-<version>.exe   the program (scripts/sign-release.ps1 -Setup)
    sheepdog-rules-<version>.dll   the rules  (scripts/sign-release.ps1 -Rules)
    sheepdog-rules-<version>-registered.dll
                                   the same rules and a few more, for registered PCs only

Putting a file there does not send it to anybody. `rollout.json` in the same folder says what
is being rolled out, and to whom:

    {"installer": {"version": "1.0.2", "to": "first"},
     "rules":     {"version": "2026.12.26.1", "to": "all"},
     "gate": "off"}

    "first"  only PCs an administrator marked "新しい版を先に受け取る" (a few, to try it)
    "all"    every PC of every organization that has not switched updates off
    anything else, or no entry: nobody

"gate": "off" takes our part out of PowerShell on every PC, at its next heartbeat (src/gatekeep.c);
without it, or with "on", the PCs put it back.

The installer holds the rules without those few, since anybody may have it. The set with them says
a version one higher in the last number than the one in its name (tools/rules_all.py), so that a PC
with the one takes the other. A registered PC gets it in place of <version> when that is rolled out;
and at once, whoever goes first and whether or not its organization has switched updates off, when
what it has is exactly <version>: that is the rest of the rules it was installed with, not newer
ones. A PC used without registering is only ever offered <version> itself. Without a -registered
file there is no difference.

server/tools/rollout.py writes the file. A version that has no file in the folder is offered
to nobody.

This server is not what a PC trusts: the agent takes a file only when it carries the
publisher's signature and is newer than what it has (src/update.c). What is decided here is
only who is told about which file, and when.
"""
import hashlib
import json
import logging
import os
import re
from dataclasses import dataclass, replace
from pathlib import Path

try:
    from .config import settings
except ImportError:
    # tools/rollout.py run on the server's own Python, outside the container: the app's
    # packages are not there, and all that is needed from the settings is the folder.
    class _FolderOnly:
        installer_dir = os.environ.get("SHEEPDOG_INSTALLER_DIR", "")

    settings = _FolderOnly()

log = logging.getLogger("sheepdog.rollout")

KINDS = {
    # kind: (file name, first bytes, largest size the agent takes)
    "installer": ("sheepdog-setup-{v}.exe", b"MZ", 64 * 1024 * 1024),
    "rules": ("sheepdog-rules-{v}.dll", b"MZ", 4 * 1024 * 1024),
}
REGISTERED = "sheepdog-rules-{v}-registered.dll"
TARGETS = ("first", "all")
_VERSION = re.compile(r"^\d{1,5}(?:\.\d{1,5}){0,3}$")
# what an agent may say about its last attempt (src/update.c, sd_upd_word)
NOTES = ("hash", "signature", "publisher", "version", "content", "download", "install", "unsigned")

_plan_cache: tuple | None = None            # (mtime_ns, size, plan, the word about the gate, whom it stops for)
_hash_cache: dict[tuple, str] = {}


@dataclass(frozen=True)
class UpdateFile:
    path: Path
    version: str
    size: int
    sha256: str


def version_key(text: str) -> tuple | None:
    """ "1.0.2" -> (1, 0, 2, 0); None when the text is not a version."""
    if not text or not _VERSION.match(text):
        return None
    parts = [int(n) for n in text.split(".")]
    if any(n > 65535 for n in parts):
        return None
    return tuple(parts + [0] * (4 - len(parts)))


def plan() -> dict[str, tuple[str, str]]:
    """kind -> (version, "first" | "all"), as rollout.json says. Entries that cannot be read
    exactly are left out: a typing mistake must not send anything to anybody."""
    global _plan_cache
    root = settings.installer_dir
    if not root:
        return {}
    path = Path(root) / "rollout.json"
    try:
        st = path.stat()
    except OSError:
        _plan_cache = None
        return {}
    if _plan_cache and _plan_cache[:2] == (st.st_mtime_ns, st.st_size):
        return _plan_cache[2]
    out: dict[str, tuple[str, str]] = {}
    gate, stops = "on", ""
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        if not isinstance(data, dict):
            raise ValueError("not an object")
        gate = "off" if data.get("gate") == "off" else "on"
        if data.get("gate") == "stop":          # (without a word we know about whom: nobody's scripts are stopped)
            stops = data.get("gate_to") if data.get("gate_to") in TARGETS else ""
        for kind in KINDS:
            entry = data.get(kind)
            if entry is None:
                continue
            version, to = (entry.get("version"), entry.get("to")) if isinstance(entry, dict) else (None, None)
            if not isinstance(version, str) or version_key(version) is None or to not in TARGETS:
                if to not in (None, "", "none", "stop"):
                    log.warning("rollout.json: the entry for %s is not usable, nobody is offered it", kind)
                continue
            out[kind] = (version, to)
    except (OSError, ValueError) as e:
        log.warning("rollout.json cannot be read (%s): nothing is offered", e)
        out = {}
        gate, stops = "", ""                # nothing is known: the PCs leave it as it is
    _plan_cache = (st.st_mtime_ns, st.st_size, out, gate, stops)
    return out


def gate(agent=None, knows: bool = False) -> dict[str, str]:
    """The word about our part in PowerShell, for the answer to a heartbeat; {} = none. "off" = it is not
    used, "on" = it counts the scripts that are not to run, "stop" = it stops them. `knows`: the PC said
    that it can. A PC used without registering (no agent) is never told "stop": there is nobody who could
    let one of its scripts run again (gateallow.py)."""
    plan()
    word, stops = _plan_cache[3:5] if _plan_cache else ("", "")
    if word == "on" and agent is not None and knows and (stops == "all" or (stops == "first" and agent.update_first)):
        word = "stop"
    return {"gate": word} if word else {}


def gate_word() -> str:
    """What rollout.json says of it, for the person who set it (tools/rollout.py show)."""
    word, stops = gate().get("gate", ""), _plan_cache[4] if _plan_cache else ""
    return f"stop -> {stops}   (the other PCs count)" if stops else word or "no word: the PCs leave it as it is"


def file_for(kind: str, version: str, name: str = "") -> UpdateFile | None:
    """The file of this kind and version in the folder, or None."""
    if kind not in KINDS or version_key(version) is None or not settings.installer_dir:
        return None
    usual, magic, largest = KINDS[kind]
    name = name or usual
    p = Path(settings.installer_dir) / name.format(v=version)
    try:
        if p.is_symlink() or not p.is_file():
            return None
        st = p.stat()
        if not 0 < st.st_size <= largest:
            log.warning("%s skipped: %d bytes", p.name, st.st_size)
            return None
        key = (str(p), st.st_size, st.st_mtime_ns)
        digest = _hash_cache.get(key)
        if not digest:
            h = hashlib.sha256()
            with p.open("rb") as f:
                head = f.read(2)
                if head != magic:
                    log.warning("%s skipped: not the kind of file its name says", p.name)
                    return None
                h.update(head)
                for block in iter(lambda: f.read(1024 * 1024), b""):
                    h.update(block)
            digest = h.hexdigest()
            for old in [k for k in _hash_cache if k[0] == str(p)]:
                del _hash_cache[old]
            _hash_cache[key] = digest
        return UpdateFile(p, version, st.st_size, digest)
    except OSError as e:
        log.warning("%s skipped: %s", p.name, e)
        return None


def registered_rules(version: str) -> UpdateFile | None:
    """The set for registered PCs that is made from these rules, under the version it says itself:
    written the same way, with the zeros of its date (2027.01.01.2 -> 2027.01.01.3). A PC compares it
    with what the rules file says letter by letter, and refuses 2027.1.1.3."""
    key = version_key(version)
    f = file_for("rules", version, REGISTERED) if key else None
    parts = (version.split(".") + ["0"] * 3)[:3] if key else []
    return replace(f, version=".".join(parts + [str(key[3] + 1)])) if f else None


def _registered(tenant) -> bool:
    return getattr(tenant, "registered", True)      # not so for a PC used without registering (routes/api.py)


def _for_this_pc(kind: str, agent, tenant) -> UpdateFile | None:
    entry = plan().get(kind)
    if not entry or not tenant:
        return None
    version, to = entry
    f = None
    if tenant.auto_update and (to == "all" or agent.update_first):
        f = (registered_rules(version) if kind == "rules" and _registered(tenant) else None) or file_for(kind, version)
    if kind == "rules" and _registered(tenant):
        have = version_key(agent.rules_version or "")
        if have and not (f and version_key(f.version) > have):
            f = registered_rules(agent.rules_version) or f          # the rest of the rules it has
    return f


def offer(agent, tenant) -> dict[str, str]:
    """The fields added to this PC's heartbeat answer. Every value is a string: the agent's
    reader takes nothing else. Nothing is offered that is not newer than what the PC reported."""
    out: dict[str, str] = {}
    f = _for_this_pc("installer", agent, tenant)
    have = version_key(agent.version or "")
    if f and have is not None and version_key(f.version) > have:
        out.update(upd_version=f.version, upd_sha256=f.sha256, upd_size=str(f.size))
    f = _for_this_pc("rules", agent, tenant)
    have = version_key(agent.rules_version or "")
    if f and (have is None or version_key(f.version) > have):
        out.update(rules_version=f.version, rules_sha256=f.sha256, rules_size=str(f.size))
    return out


def rules_current(agent, tenant) -> dict[str, str]:
    """Whether the rules this PC reported are the newest there are for it: "1" or "0", for its page
    ("Up to date"). Nothing at all when no rules are being rolled out: then nobody can say."""
    entry = plan().get("rules")
    have = version_key(agent.rules_version or "")
    if not entry or have is None:
        return {}
    version, to = entry
    if _registered(tenant):
        if registered_rules(agent.rules_version):
            return {"rules_current": "0"}
        more = registered_rules(version)
        version = more.version if more else version
    waits = to == "first" and not agent.update_first        # still being tried elsewhere
    return {"rules_current": "1" if waits or have >= version_key(version) else "0"}


def file_to_send(kind: str, version: str, agent, tenant) -> UpdateFile | None:
    """The file a PC asked for, when it is the one being rolled out to that PC."""
    f = _for_this_pc(kind, agent, tenant)
    return f if f and f.version == version else None
