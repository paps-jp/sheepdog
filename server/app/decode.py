"""A command whose contents were packed up, put back into words that can be read.

「中身を隠した命令が実行されました」 says that something was hidden, not what. Most of what is hidden
this way is not secret at all: it is written in Base64, compressed, or cut into pieces and glued
together again when it runs. All of that can be undone without knowing any key, and undoing it is
ordinary work for a program - no AI is needed for it, and none is used here. What comes out is
shown to the contact with the notice, and handed to the AI when it is asked (app/ai.py), so that
it reads the command itself and not a row of letters.

Nothing in here runs anything. Bytes are decoded and text is rewritten by fixed rules, and every
step has a limit (how long the text may be, how much a compressed part may grow into, how many
times one thing may be unpacked), because what is read was written by whoever wanted to hide it.

What cannot be undone here, and is said so (Decoded.unreadable): a part that was really
encrypted with a key that is not in the command, and a part the command builds while it runs
(from a file, from the network, from the time of day).

What a PC records of one command has a limit of its own (the agent's SD_MAX_VALUE), so a long
command arrives cut short: what is there is still unpacked, and Layer.cut says the end is missing.
"""
from .i18n import N, tr
import base64
import binascii
import re
import zlib
from dataclasses import dataclass, field

MAX_IN = 65536        # characters of one command that are looked at
MAX_OUT = 20000       # characters of one unpacked part that are kept
MAX_BYTES = 262144    # bytes a compressed part may grow into
MAX_DEPTH = 5         # packed inside packed inside packed...
MAX_LAYERS = 8        # parts shown for one command
MIN_B64 = 24          # a shorter run of letters is a word, not a packed part
UNREADABLE_B64 = 64   # a run this long that stays unread is worth saying so
RECORD_MAX = 2048     # what a PC keeps of one field (the agent's SD_MAX_VALUE): one this long was cut
SENSOR_MAX = 511      # ...and what the kernel sensor hands over of a command (its SD_STR_MAX - 1): the same
# An agent from 1.0.2.27 on reads the rest of such a command from the process itself, for a
# detection (src/who.c, up to 32 KB), and says with CUT_FIELD whether that was all of it
# ("false") or not ("true"). No such field: an older agent, or the process had ended - then the
# length says it.
CUT_FIELD = "CommandLineCut"

# which of a detection's fields can hold a command (the agent's names)
FIELDS = ("CommandLine", "ParentCommandLine", "ScriptBlockText", "Details")

HOW_ENC = N("The command passed with “-EncodedCommand” (Base64), turned back into text")
HOW_B64 = N("A part written in Base64, turned back into text")
HOW_ZIP = N("A compressed part, turned back into text")
HOW_XOR = N("A part made unreadable by combining it with a number (XOR), turned back into text")
HOW_HEX = N("A part written in hexadecimal, turned back into text")
HOW_TIDY = N("Parts written in pieces, joined back together")
HOW_EXE = N("An app's file itself was embedded in the command")
HOW_UNSEEN = N("A part written in characters that cannot be seen, turned back into text")
HOW_SEEN = N("The command with the characters that cannot be seen taken out")


@dataclass
class Layer:
    how: str            # what was undone, in the contact's words
    text: str
    cut: bool = False   # the packed part ends in the middle: the rest was not recorded
    depth: int = 1      # 1 = packed in the command itself, 2 = packed inside that, ...
    packed: str = ""    # the letters it was unpacked from, as they stand in the command


@dataclass
class Decoded:
    layers: list = field(default_factory=list)
    unreadable: bool = False    # a packed part is left that could not be put back
    cut: bool = False           # some part was cut short

    @property
    def found(self) -> bool:
        return bool(self.layers) or self.unreadable


# ---------------------------------------------------------------- characters that draw nothing

# The same ones as the agent's src/hidden.c. A row of them can stand for any bytes (a variation
# selector for each byte, a tag for each letter, two fillers for 0 and 1), and one in the middle of
# a word hides the word from whoever searches for it. Alone, after an emoji or between the letters
# of some scripts, they are ordinary.
HIDDEN = "\u00ad\u115f\u1160\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\u3164\ufe00-\ufe0f\ufeff\uffa0" \
         "\U000e0000-\U000e007f\U000e0100-\U000e01ef"
_HIDDEN = re.compile(f"[{HIDDEN}]+")
_ORDINARY = re.compile("[\ufe0e\ufe0f\u200c-\u200f]")     # with emoji, and in Persian, Hindi, Arabic, Hebrew
HIDDEN_RUN = 32       # so many in a row stand in no ordinary text (SD_HID_RUN)
_READ_RUN = 8         # a shorter row is not tried to be read: the flag of England is six


def bare(text: str) -> str:
    """`text` without the characters that cannot be seen."""
    return _HIDDEN.sub("", text)


def _unseen(run: str) -> str:
    """What a row of characters that cannot be seen says, or ""."""
    codes = [ord(c) for c in run]
    tags = [c - 0xE0000 for c in codes if 0xE0020 <= c <= 0xE007E]
    if len(tags) * 2 > len(codes):
        return "".join(map(chr, tags))
    raw = [bytes(c - 0xFE00 if c <= 0xFE0F else c - 0xE0100 + 16 for c in codes if 0xFE00 <= c <= 0xFE0F or 0xE0100 <= c <= 0xE01EF)]
    kinds = sorted(set(codes))
    if len(kinds) == 2 and len(codes) >= 32:        # two of them: 0 and 1, whichever is which
        for one in kinds:
            bits = "".join("1" if c == one else "0" for c in codes)
            raw.append(bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits) - 7, 8)))
    for b in raw:
        for coding in ("utf-8", "utf-16-le"):
            try:
                s = b.decode(coding)
            except UnicodeDecodeError:
                continue
            if len(s) >= 4 and _ratio(s) > 0.95 and sum(c.isascii() for c in s) * 2 > len(s):
                return s
    return ""


def hides(fields: dict) -> bool:
    """A detection about text that cannot be seen: the PC says so, or one of its commands holds a
    long row. It is always put before a person."""
    if not isinstance(fields, dict):
        return False
    return bool(fields.get("Hidden")) or any(len(r) >= HIDDEN_RUN for k in FIELDS for r in _HIDDEN.findall(str(fields.get(k, ""))))


# ---------------------------------------------------------------- pieces glued together again

_LIT = r"""(?:'([^'\r\n]*)'|"([^"$`\r\n]*)")"""     # a string with nothing in it that is worked out
_NUM = r"(?:0x[0-9a-f]{1,6}|\d{1,7})"
_NUMS = r"(%s(?:\s*,\s*%s){0,4999})" % (_NUM, _NUM)
_LITS = r"((?:%s)(?:\s*,\s*(?:%s)){0,199})" % (_LIT, _LIT)
_ONE_LIT = re.compile(_LIT)
_CONCAT = re.compile(_LIT + r"\s*\+\s*" + _LIT)
_FORMAT = re.compile(r"""(['"])((?:\{\d{1,3}\}|[^'"{}$`\r\n])*)\1\s*-f\s*""" + _LITS, re.I)
_CHAR = re.compile(r"\[char\]\s*(?:\(\s*(%s)\s*\)|(%s))" % (_NUM, _NUM), re.I)
_CHARS = re.compile(r"""\[char\[\]\]\s*(?:\(\s*%s\s*\)|%s)\s*-join\s*(?:''|"")""" % (_NUMS, _NUMS), re.I)
_JOIN_CHARS = re.compile(r"-join\s*\(\s*\[char\[\]\]\s*\(\s*%s\s*\)\s*\)|-join\s*\[char\[\]\]\s*\(\s*%s\s*\)" % (_NUMS, _NUMS), re.I)
_JOIN_LITS = re.compile(r"-join\s*\(\s*%s\s*\)|\(\s*%s\s*\)\s*-join\s*(?:''|\"\")" % (_LITS, _LITS), re.I)
_REPLACE = re.compile(_LIT + r"\s*\.\s*replace\s*\(\s*" + _LIT + r"\s*,\s*" + _LIT + r"\s*\)", re.I)
_OP_REPLACE = re.compile(_LIT + r"\s*-(c|i)?replace\s*" + _LIT + r"(?:\s*,\s*" + _LIT + r")?", re.I)
_REVERSE = re.compile(r"""'([^'\r\n]*)'\s*\[\s*-\s*1\s*\.\.\s*-\s*(\d{1,6})\s*\]\s*-join\s*(?:''|"")""")
# ('iex') where it is a value and not what a command is called with: the brackets say nothing
_BARE = re.compile(r"(?<![\w\]\)])\(\s*('[^'\r\n]*')\s*\)")
_CARET = re.compile(r"(?<=[A-Za-z])\^(?=[A-Za-z])")
# a backtick inside a word does nothing in PowerShell but break the word up for whoever searches
# for it. `n `r `t are left alone: inside a string those are a new line and a tab.
_TICK = re.compile(r"(?<=[A-Za-z])`(?=[A-Za-mo-qsu-zA-MO-QSU-Z])")
_PLAIN = re.compile(r"[\w \-]+")          # a pattern that means the same as text and as a regular expression


def _lit(m, i: int) -> str:
    """The text of the i-th string of a match (each _LIT is two groups: '...' or "...")."""
    a, b = m.group(i), m.group(i + 1)
    return a if a is not None else (b or "")


def _quote(s: str):
    """`s` as a string again, or None when it cannot be written as one without guessing."""
    if "\n" in s or "\r" in s:
        return None
    if "'" not in s:
        return f"'{s}'"
    return None if any(c in s for c in '"$`') else f'"{s}"'


def _concat(m):
    return _quote(_lit(m, 1) + _lit(m, 3)) or m.group(0)


def _lits(listed: str) -> list:
    return [b if b else a for a, b in _ONE_LIT.findall(listed)]


def _format(m):
    args = _lits(m.group(3))
    try:
        out = re.sub(r"\{(\d{1,3})\}", lambda n: args[int(n.group(1))], m.group(2))
    except IndexError:
        return m.group(0)
    return _quote(out) or m.group(0)


def _code(word: str):
    n = int(word, 16) if word.lower().startswith("0x") else int(word)
    if not (32 <= n < 0x110000) or 0xD800 <= n < 0xE000:
        return None                     # a line end, a tab: cannot be written back as one string
    c = chr(n)
    return c if c.isprintable() else None


def _char(m):
    c = _code(m.group(1) or m.group(2))
    return (_quote(c) if c else None) or m.group(0)


def _chars(m):
    out = [_code(w.strip()) for w in (m.group(1) or m.group(2)).split(",")]
    return (_quote("".join(out)) if all(out) else None) or m.group(0)


def _join_lits(m):
    return _quote("".join(_lits(m.group(1) or m.group(len(m.groups()) // 2 + 1)))) or m.group(0)


def _replace(m):
    old = _lit(m, 3)
    return (_quote(_lit(m, 1).replace(old, _lit(m, 5))) if old else None) or m.group(0)


def _op_replace(m):
    """'...' -replace 'x','y': the pattern is a regular expression, so only one that is plain text."""
    old, new = _lit(m, 4), (_lit(m, 6) if m.group(6) is not None or m.group(7) is not None else "")
    if not old or not _PLAIN.fullmatch(old) or "$" in new:
        return m.group(0)
    flags = 0 if (m.group(3) or "").lower() == "c" else re.I
    return _quote(re.sub(re.escape(old), lambda _: new, _lit(m, 1), flags=flags)) or m.group(0)


def _reverse(m):
    s = m.group(1)
    return f"'{s[::-1]}'" if int(m.group(2)) >= len(s) > 0 else m.group(0)


def tidy(text: str) -> str:
    """`text` with what was cut into pieces glued together: 'ie'+'x', "{1}{0}" -f 'x','ie',
    [char]105+[char]101, 'xei'[-1..-3] -join '', i`ex, p^owershell. Only pieces that are written
    out in the command itself; whatever a variable holds stays as it is."""
    text = _TICK.sub("", _CARET.sub("", text[:MAX_IN]))
    for _ in range(24):
        was = text
        text = _JOIN_CHARS.sub(_chars, text)
        text = _CHARS.sub(_chars, text)
        text = _CHAR.sub(_char, text)
        text = _JOIN_LITS.sub(_join_lits, text)
        text = _FORMAT.sub(_format, text)
        text = _REPLACE.sub(_replace, text)
        text = _OP_REPLACE.sub(_op_replace, text)
        text = _REVERSE.sub(_reverse, text)
        text = _CONCAT.sub(_concat, text)
        text = _BARE.sub(r"\1", text)
        if text == was:
            break
    return text


# ---------------------------------------------------------------- bytes back into text

def _ratio(s: str) -> float:
    return sum(1 for c in s if c.isprintable() or c in "\r\n\t") / len(s) if s else 0.0


def _as_text(raw: bytes, cut: bool = False):
    """`raw` as the text it is, or None when it is not text (a picture, a key, noise)."""
    if len(raw) < 4:
        return None
    # UTF-16 as Windows writes it: every second byte of ordinary letters is 0
    if raw[1::2].count(0) * 10 >= (len(raw) // 2) * 6:
        s = raw[:len(raw) // 2 * 2].decode("utf-16-le", "replace")
        ascii_ = sum(1 for c in s if c < "\x80")
        if _ratio(s) >= 0.9 and ascii_ * 10 >= len(s) * 6:
            return s
        return None
    for drop in range(4 if cut else 1):           # a cut record can end inside one character
        try:
            s = raw[:len(raw) - drop].decode("utf-8")
        except UnicodeDecodeError:
            continue
        if "\x00" not in s and _ratio(s) >= 0.9 and any(c.isalpha() for c in s):
            return s
        return None
    return None


def _inflate(raw: bytes, wbits: int):
    """(the bytes a compressed part holds, whether it stopped before its end) or None."""
    d = zlib.decompressobj(wbits)
    out, cut = b"", False
    try:
        for i in range(0, len(raw), 4096):
            out += d.decompress(raw[i:i + 4096], MAX_BYTES - len(out))
            if len(out) >= MAX_BYTES:
                return out, True
            if d.eof:
                break
        cut = not d.eof
    except zlib.error:
        cut = True                                # what came out before the damage still counts
    return (out, cut) if out else None


def _open(raw: bytes, cut: bool, near: str, depth: int = 0):
    """What `raw` holds, the first way that gives text: (how, text, cut) or None. `how` is ""
    when the bytes were the text as they are. `near` is the command around it, for the number a
    part was mixed with (-bxor)."""
    if raw[:2] == b"MZ" and len(raw) >= 64:
        return (HOW_EXE, tr("(A Windows executable file. Its size is {len:,} bytes or more; the record is cut off)", len=len(raw)) if cut
                else tr("(A Windows executable file. Its size is {len:,} bytes)", len=len(raw)), cut)
    s = _as_text(raw, cut)
    if s is not None:
        return ("", s, cut)
    if depth < 3:
        # gzip and zlib say what they are in their first bytes. Compressed bytes with nothing
        # before them (DeflateStream) do not, and almost any bytes "decompress" into something:
        # that way is tried only where the command says it decompresses, and has to reach the end.
        if raw[:2] == b"\x1f\x8b":
            wbits = 31
        elif raw[0] == 0x78 and (raw[0] * 256 + raw[1]) % 31 == 0:
            wbits = 15
        else:
            wbits = -15 if _SAYS_ZIP.search(near) else None
        got = _inflate(raw, wbits) if wbits else None
        if got and (wbits != -15 or cut or not got[1]):
            inner = _open(got[0], cut or got[1], near, depth + 1)
            if inner:
                return (inner[0] or HOW_ZIP, inner[1], inner[2])
    for key in _xor_keys(near):
        s = _as_text(bytes(b ^ key for b in raw), cut)
        if s is not None:
            return (HOW_XOR, s, cut)
    return None


_SAYS_ZIP = re.compile(r"deflate|compression|inflate|gzip|zlib", re.I)
_XOR = re.compile(r"-bxor\s*\(?\s*(0x[0-9a-f]{1,2}|\d{1,3})\b", re.I)


def _xor_keys(near: str) -> list:
    keys = []
    for w in _XOR.findall(near)[:4]:
        n = int(w, 16) if w.lower().startswith("0x") else int(w)
        if 0 < n < 256 and n not in keys:
            keys.append(n)
    return keys


# -e, -en, -enc ... -encodedcommand, and -ec: every way PowerShell lets the word be shortened
_ENC = re.compile(r"""(?:^|[\s"'])[-/\u2013\u2014\u2015](?:e(?:n(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)?)?|ec)\s+["']?([A-Za-z0-9+/]{8,}={0,2})""", re.I)
_B64 = re.compile(r"[A-Za-z0-9+/]{%d,}={0,2}" % MIN_B64)
_HEX = re.compile(r"(?<![0-9A-Za-z+/])(?:0x)?((?:[0-9a-fA-F]{2}){20,})(?![0-9A-Za-z+/=])")
_ASKS_B64 = re.compile(r"frombase64string|certutil(?:\.exe)?\W+-?decode|atob\(", re.I)
_POWERSHELL = re.compile(r"powershell|pwsh", re.I)


def _b64(run: str):
    """(bytes, whether the run stops in the middle) or None."""
    body = run.rstrip("=")
    rem = len(body) % 4
    cut = rem == 1 or (rem != 0 and len(body) == len(run))     # no such length / its padding is missing
    if rem == 1:
        body = body[:-1]
    try:
        return base64.b64decode(body + "=" * (-len(body) % 4), validate=True), cut
    except (binascii.Error, ValueError):
        return None


def _packed(text: str, record_cut: bool = False):
    """The packed parts written out in `text`: [(how, text, cut, the letters it was packed
    in)], and whether one stayed unread.
    `record_cut`: the text is as long as a PC records, so its end is missing."""
    out, unread, seen = [], False, set()
    at_end = len(text.rstrip("\"' \t\r\n)"))

    def take(run: str, end: int, how: str, must: bool):
        nonlocal unread
        if run in seen:
            return
        seen.add(run)
        got = _b64(run)
        if not got:
            return
        raw, cut = got
        cut = (cut or record_cut) and end >= at_end     # only the very end of a record can be cut off
        opened = _open(raw, cut, text)
        if opened:
            out.append((opened[0] or how, opened[1], opened[2], run))
        elif must or len(run) >= UNREADABLE_B64 and bool(_ASKS_B64.search(text)):
            unread = True

    shell = bool(_POWERSHELL.search(text))
    for m in _ENC.finditer(text):
        # "-e <word>" is also how other programs are given a file or a line of code
        take(m.group(1), m.end(1), HOW_ENC, shell and len(m.group(1)) >= 16)
    for m in _HEX.finditer(text):
        run = m.group(1)
        if run in seen:
            continue
        seen.add(run)
        opened = _open(bytes.fromhex(run), False, text)
        if opened:
            out.append((opened[0] or HOW_HEX, opened[1], opened[2], run))
    for m in _B64.finditer(text):
        run = m.group(0)
        if run in seen or re.fullmatch(r"[0-9a-fA-F]+", run):
            continue                              # a hash is not a packed part
        # a long run of letters is also a path, a word, an address: it is "unread" only where
        # the command itself says that it unpacks Base64
        take(run, m.end(), HOW_B64, False)
    return out, unread


def record_cut(text: str) -> bool:
    """Is this as long as a PC records a command at most (so that its end is missing)?"""
    n = len(text)
    return RECORD_MAX - 8 <= n <= RECORD_MAX or SENSOR_MAX - 6 <= n <= SENSOR_MAX


def unpack(text: str, ends: bool | None = None) -> Decoded:
    """Everything packed up in one command, unpacked as far as it goes. `ends`: the PC said
    whether its record ends before the command does (None = it did not say: by the length)."""
    done = Decoded()
    if not isinstance(text, str) or not text.strip():
        return done
    seen = set()

    def walk(src: str, depth: int):
        src = src[:MAX_IN]
        for run in _HIDDEN.findall(src):
            if len(run) < _READ_RUN or run in seen:
                continue
            seen.add(run)
            said = _unseen(run)
            if not said:
                done.unreadable = done.unreadable or len(run) >= HIDDEN_RUN
            elif len(done.layers) < MAX_LAYERS:
                done.layers.append(Layer(HOW_UNSEEN, said[:MAX_OUT], depth=depth, packed=run))
                if depth < MAX_DEPTH:
                    walk(said, depth + 1)
        plain = bare(src)
        if plain != _ORDINARY.sub("", src) and plain.strip() and plain not in seen and len(done.layers) < MAX_LAYERS:
            seen.add(plain)
            done.layers.append(Layer(HOW_SEEN, plain[:MAX_OUT], depth=depth))
        glued = tidy(plain)
        if glued != plain and glued not in seen and len(done.layers) < MAX_LAYERS:
            seen.add(glued)
            done.layers.append(Layer(HOW_TIDY, glued[:MAX_OUT], depth=depth))
        parts, unread = _packed(glued, depth == 1 and (record_cut(src) if ends is None else ends))
        done.unreadable = done.unreadable or unread
        for how, inner, cut, run in parts:
            if inner in seen or len(done.layers) >= MAX_LAYERS:
                continue
            seen.add(inner)
            done.layers.append(Layer(how, inner[:MAX_OUT], cut=cut, depth=depth, packed=run))
            done.cut = done.cut or cut
            if depth < MAX_DEPTH and how != HOW_EXE:
                walk(inner, depth + 1)

    walk(text[:MAX_IN], 1)
    return done


def of_fields(fields: dict) -> list:
    """[(the field's name, Decoded)] for the fields of a detection that hold something packed."""
    out = []
    for name in FIELDS:
        value = fields.get(name) if isinstance(fields, dict) else None
        if isinstance(value, str) and value:
            said = str(fields.get(CUT_FIELD, "")).lower() if name == "CommandLine" else ""
            d = unpack(value, {"true": True, "false": False}.get(said))
            if d.found:
                out.append((name, d))
    return out


# ---------------------------------------------------------------- what a command is seen to do

# By kind. The words are looked for in the command and in what was unpacked from it. This is not
# a verdict: a command with none of these words can still do harm (words can be built while it
# runs), and one with some is mostly ordinary work. It says how much there is to weigh (app/ai.py),
# and which commands are never settled by who started them alone (calm(), app/known.py).
DOES = {
    "fetch": r"downloadstring|downloadfile|downloaddata|invoke-webrequest|\biwr\b|invoke-restmethod|\birm\b|net\.webclient"
             r"|start-bitstransfer|bitsadmin|certutil\b.{0,60}urlcache|\bcurl(?:\.exe)?\s|\bwget\s",
    "run": r"\biex\b|invoke-expression|\[scriptblock\]::create|reflection\.assembly|::load\(|frombase64string|add-type"
           r"|\bmshta\b|\bregsvr32\b|\brundll32\b|\bwscript\b|\bcscript\b",
    "stay": r"\bschtasks\b|scheduledtask|currentversion\\+run|new-service|\bsc(?:\.exe)?\s+create|\\startup\\|eventconsumer",
    "secrets": r"lsass|mimikatz|sekurlsa|comsvcs|procdump|ntds\.dit|\breg(?:\.exe)?\s+save|vaultcmd|dpapi",
    "blind": r"set-mppreference|add-mppreference|\bamsi|disablerealtimemonitoring|netsh\s+advfirewall|wevtutil\s+cl|clear-eventlog",
    "destroy": r"vssadmin\b.{0,40}delete|wbadmin\b.{0,40}delete|\bbcdedit\b|cipher\s+/w|shadowcopy|format-volume",
    "reach": r"invoke-command|enter-pssession|new-pssession|\bpsexec|wmic\b.{0,60}/node|\\(?:admin|c)\$",
}
DOES = {k: re.compile(v, re.I | re.S) for k, v in DOES.items()}
_UNPACKS = re.compile(r"frombase64string", re.I)       # (see calm())


def does(fields: dict) -> list:
    """The kinds of thing (DOES) the commands of a detection are seen to do, unpacked parts included."""
    if not isinstance(fields, dict):
        return []
    text = "\n".join([bare(str(fields.get(k, ""))) for k in FIELDS] + [l.text for _, d in of_fields(fields) for l in d.layers])
    return [k for k, rx in DOES.items() if rx.search(text)]


def calm(fields: dict) -> bool:
    """Nothing in the commands of a detection, as far as they can be read, is of a kind that
    matters: no part is left unreadable, no program is packed inside, and none of DOES is seen.
    A command the PC recorded only the beginning of (Layer.cut) is judged by that beginning:
    an agent before 1.0.2.27 keeps the first 511 letters of a long command, a later one all of
    it up to 32 KB where the process was still there to ask (CUT_FIELD)."""
    if not isinstance(fields, dict) or hides(fields):
        return False
    unpacked = of_fields(fields)
    for _, d in unpacked:
        if d.unreadable or any(l.how == HOW_EXE for l in d.layers):
            return False
    # Turning Base64 back into text is not running it, and what stood in Base64 is in `unpacked`
    # and looked at like the rest (a part that could not be unpacked, or holds a program, has
    # ended this above). A tool that packs its commands does it in every one of them - the whole
    # command of such a tool, which a PC sends from 1.0.2.27 on, would never be calm otherwise.
    # Running what was turned back takes one of the other words of "run".
    text = "\n".join([bare(str(fields.get(k, ""))) for k in FIELDS] + [l.text for _, d in unpacked for l in d.layers])
    text = _UNPACKS.sub(" ", text)
    return not any(rx.search(text) for rx in DOES.values())
