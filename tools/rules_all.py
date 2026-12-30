"""The two sets of definitions, made from rules/sheepdog.rules and, where it is there, extra/extra.rules.

    python tools/rules_all.py            # both together: writes build/all/sheepdog.rules, prints its path
    python tools/rules_all.py --plain    # only rules/sheepdog.rules: writes build/plain/sheepdog.rules

Some definitions are kept apart from this repository. They are never in the installer, which anybody
may have: a PC gets them in a rules pack of its own once it is registered (server/app/rollout.py).
A checkout without the extra folder has the plain set only, and both commands write the same.

A PC takes a pack only when its version is higher than what it has. So the set with both is one
higher in the last number than the plain one it is made from, and the plain one is always even:
"# rules-version: 2026.12.30.4" is 2026.12.30.4 plain and 2026.12.30.5 with both.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
RULES = ROOT / "rules" / "sheepdog.rules"
EXTRA = ROOT / "extra" / "extra.rules"
OUT = ROOT / "build" / "all" / "sheepdog.rules"
PLAIN = ROOT / "build" / "plain" / "sheepdog.rules"
_VERSION = re.compile(r"(?m)^(# rules-version:[ \t]*\d+\.\d+\.\d+\.)(\d+)[ \t]*$")


def text(extra: bool = True) -> str:
    """What the file holds (line ends as they are in the parts: \\n)."""
    out = RULES.read_bytes().decode("utf-8").replace("\r\n", "\n")
    if extra and EXTRA.exists():
        m = _VERSION.search(out)
        if not m or int(m[2]) % 2:
            raise SystemExit("rules/sheepdog.rules: the last number of '# rules-version: a.b.c.d' must be even "
                             "(the odd one after it is the set with extra/extra.rules)")
        out = out[:m.start()] + m[1] + str(int(m[2]) + 1) + out[m.end():]
        out = out.rstrip("\n") + "\n\n" + EXTRA.read_bytes().decode("utf-8").replace("\r\n", "\n")
    return out


def write(out: pathlib.Path | None = None, extra: bool = True) -> pathlib.Path:
    out = out or (OUT if extra else PLAIN)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(text(extra).encode("utf-8"))
    return out


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if a != "--plain"]
    print(write(pathlib.Path(args[0]) if args else None, extra="--plain" not in sys.argv[1:]))
