"""Program files put away on a PC (the agent's src/vault.c): what the console may ask for, and
what the PC's answers mean.

The PC decides what it takes: only a file that can run, never a part of Windows or of sheepdog,
never through a link. Here only the form of a place is checked, so that a typo is told at once.
The PC's phrases ("vault: ...") are written in src/vault.c: keep the two in step.
"""
import ntpath
import re

from .i18n import N, Words, tr
from .plain import one_line

PATH_MAX = 240          # the command's text is "put " + the place, in a column of 255
_PLACE = re.compile(r"^(?:[A-Za-z]:\\|\\Device\\[^\\]+\\|\\\?\?\\[A-Za-z]:\\).+")
_PUT = re.compile(r"^vault: put ([0-9a-f]{8,32}) ([0-9a-f]{64}) (\d{1,12}) stopped=(\d{1,4})$")
_RUNS = (".exe", ".dll", ".sys", ".scr", ".com", ".pif", ".cpl", ".ocx", ".xll", ".msi", ".msp", ".ps1", ".psm1", ".bat",
         ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".lnk", ".jar")
# fields of a notice or of a line of a PC's record that name a file
PLACE_FIELDS = ("Image", "TargetFilename", "ImageLoaded", "SourceImage")

STATE_WORDS = Words({
    "putting": N("Asked to quarantine it"),
    "stored": N("Quarantined"),
    "backing": N("Asked to put it back"),
    "back": N("Put back ##done"),
    "dropping": N("Asked to delete it"),
    "dropped": N("Deleted"),
    "failed": N("Could not be quarantined"),
    "gone": N("No longer on the PC"),
})


def clean_path(text: str) -> tuple[str, str]:
    """(place, "") or ("", why not) for the place of a file to put away."""
    place = one_line(text, 600)
    if not _PLACE.match(place):
        return "", tr("Enter where the file is in a form that starts with C:\\.")
    if len(place) > PATH_MAX:
        return "", tr("The file's place is too long (up to {pathmax} characters).", pathmax=PATH_MAX)
    return place, ""


def name(path: str) -> str:
    return ntpath.basename(path.rstrip("\\/")) or path


def offer(path: str) -> bool:
    """Whether a page should offer to put this file away: it looks like a program somebody
    brought, not like Windows itself (the PC checks for real; this only spares a useless button)."""
    low = path.lower()
    if not _PLACE.match(path) or len(path) > PATH_MAX:
        return False
    return "\\windows\\" not in low and "\\program files\\sheepdog\\" not in low and (low.endswith(_RUNS) or "." not in name(low))


def places(fields) -> list[str]:
    """The files named in an event that a page may offer to put away, each once."""
    out = []
    fields = dict(fields)
    # "a program read the browser's saved passwords" (the agent's src/credwatch.c): the file it
    # names is the browser's own. Putting that away would take the person's saved passwords.
    keys = ("Image",) if "Reach" in fields and "Browsers" in fields else PLACE_FIELDS
    for key in keys:
        value = fields.get(key, "")
        if isinstance(value, str) and offer(value) and value not in out:
            out.append(value)
    return out


def put_result(result: str):
    """(vault id, sha256, size, programs stopped) from the PC's answer to a "put", or None."""
    m = _PUT.match(result or "")
    return (m.group(1), m.group(2), int(m.group(3)), int(m.group(4))) if m else None


def note(result: str) -> str:
    """Why it did not work, in words for the organization."""
    r = result or ""
    table = (
        ("unknown kind", tr("sheepdog on this PC is an old version and cannot do this. It works once the new version is installed.")),
        ("vault: no such file", tr("The file is no longer in that place.")),
        ("vault: a folder", tr("A folder cannot be quarantined. Choose a file.")),
        ("vault: a link", tr("That place is a link (a shortcut to another place). For safety, files are not moved by following links.")),
        ("vault: part of Windows", tr("It is part of Windows and cannot be quarantined (Windows might stop working).")),
        ("vault: part of sheepdog", tr("sheepdog's own files cannot be quarantined.")),
        ("vault: not a file that runs", tr("It is not an app or script, so it cannot be quarantined (documents and images are excluded).")),
        ("vault: not a place", tr("It is not a place on this PC's disk (places on the network cannot be quarantined).")),
        ("vault: too large", tr("The file is too large (up to 512 MB).")),
        ("vault: no room", tr("The quarantine storage is full. Delete quarantined files or free up disk space.")),
        ("vault: in use", tr("The apps running from this file could not be stopped, so it was not quarantined.")),
        ("vault: something is at its place", tr("There is another file in the original place. Move that file and try again.")),
        ("vault: its folder is gone", tr("The original folder is gone. Make a folder in the same place and try again.")),
        ("vault: its folder is a link", tr("The original folder has been replaced with a link (a shortcut to another place). For safety, it is not put back.")),
        ("vault: what was kept is damaged", tr("The quarantined file is damaged. It cannot be put back.")),
        ("vault: not in the vault", tr("It is no longer on this PC (quarantined files are deleted when sheepdog is installed again).")),
        ("vault: no place to keep", tr("The part that quarantines files is not running on this PC.")),
    )
    for start, words in table:
        if r.startswith(start):
            return words
    return tr("Answer from the PC: {r}", r=r) if r else ""


def apply_result(row, cmd_args: str, cmd_state: str, result: str, now) -> None:
    """The PC said how a "vault" command ended: bring the row of that file up to date."""
    row.changed_at = now
    ok = cmd_state == "done"
    gone = (result or "").startswith("vault: not in the vault")
    if cmd_args.startswith("put "):
        got = put_result(result) if ok else None
        if got:
            row.vault_id, row.sha256, row.size, row.stopped = got
            row.state, row.note = "stored", ""
        else:
            row.state, row.note = "failed", (result or "")[:255]
    elif cmd_args.startswith("back "):
        row.state, row.note = ("back", "") if ok else ("gone" if gone else "stored", (result or "")[:255])
    elif cmd_args.startswith("drop "):
        row.state, row.note = ("dropped", "") if ok or gone else ("stored", (result or "")[:255])
