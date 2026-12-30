"""The rules file the PCs get: rules/sheepdog.rules, with extra/extra.rules after it when that is there.

    python tools/rules_all.py            # writes build/all/sheepdog.rules and prints its path

Some definitions are kept apart from this repository and delivered with a rules pack only. A
checkout without the extra folder makes the same file as rules/sheepdog.rules. Everything that
packs, installs or tests the rules asks here, so that none of it works on half of them.
"""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
RULES = ROOT / "rules" / "sheepdog.rules"
EXTRA = ROOT / "extra" / "extra.rules"
OUT = ROOT / "build" / "all" / "sheepdog.rules"


def text(extra: bool = True) -> str:
    """What the file holds (line ends as they are in the parts: \\n)."""
    out = RULES.read_bytes().decode("utf-8").replace("\r\n", "\n")
    if extra and EXTRA.exists():
        out = out.rstrip("\n") + "\n\n" + EXTRA.read_bytes().decode("utf-8").replace("\r\n", "\n")
    return out


def write(out: pathlib.Path = OUT) -> pathlib.Path:
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(text().encode("utf-8"))
    return out


if __name__ == "__main__":
    print(write(pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else OUT))
