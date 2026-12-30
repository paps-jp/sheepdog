"""Rules files for the stand-in rules packs of update_test (tests\\run-agent-tests.bat).
    make_rules_fixtures.py <rules file> <out dir>
rules-2099.txt   the real rules, relabelled as issue 2099.1.1.1
rules-empty.txt  issue 2099.1.1.2 with no rule the agent can use
"""
import re
import sys
from pathlib import Path

src, out = Path(sys.argv[1]), Path(sys.argv[2])
text = src.read_bytes().decode("utf-8")
new, n = re.subn(r"(?m)^# rules-version:[ \t]*\S+", "# rules-version: 2099.1.1.1", text, count=1)
if n != 1:
    sys.exit("the rules file has no '# rules-version:' line")
out.mkdir(parents=True, exist_ok=True)
(out / "rules-2099.txt").write_bytes(new.encode("utf-8"))
(out / "rules-empty.txt").write_bytes(b"# rules-version: 2099.1.1.2\n[rule]\ntitle = no id and no match\n")
