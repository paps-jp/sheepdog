"""Export the plain-language text of each rule for the organisation's console.

    python tools/rules_export.py          # writes server/app/rule_texts.json

and, where the definitions that are kept apart are there (extra/, tools/rules_all.py), theirs with
their English and Korean and what the console says beside them: server/app/extra.json.

The agent ignores the `ja` / `do` lines of rules/sheepdog.rules; the console
shows them next to an alert ("what happened" / "what to do") so that the
person in charge does not have to read a rule title or a command line.
Run it after every change to the rules and commit the result.
"""
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from rules_test import lint  # noqa: E402

OUT = ROOT / "server" / "app" / "rule_texts.json"
WORDS = ROOT / "extra" / "words.json"
OUT_EXTRA = ROOT / "server" / "app" / "extra.json"


def main():
    rules, problems = lint()
    if problems:
        for p in problems:
            print("PROBLEM", p)
        return 1
    texts = {r["id"]: {"title": r["title"], "level": r["level"], "category": r["category"],
                       "ja": r["ja"], "do": r["do"]} for r in rules}
    for r in rules:
        # what it finds is for the console only: the console must not tell the PC of it either (app/plain.py)
        if r.get("private"):
            texts[r["id"]]["private"] = True
        # a rule made from someone else's (Sigma): the console names the author with every match
        # and lists where each one came from (the licence asks for both)
        if r.get("author"):
            texts[r["id"]].update(author=r["author"], source=r.get("source", ""), license=r.get("license", ""))
    # raised by the agent itself, not by a rule in the file
    texts["self_tamper_callback"] = {
        "title": "Kernel sensor callback removed", "level": "high", "category": "edr_selfprotect",
        "ja": "このパソコンの見守りの仕組みが、外から止められたようです",
        "do": "見守りを無効にしようとする攻撃のおそれがあります。パソコンをネットワークから切り離して調べてください。",
    }
    texts["self_gate_off"] = {
        "title": "The part that stops scripts was switched off", "level": "medium", "category": "edr_selfprotect",
        "ja": "危険なスクリプトを止める部品を、使うのをやめました",
        "do": "この部品が動いているときにアプリが落ちた、という記録が Windows にあったためです。スクリプトは止まらなくなりますが、見守りと記録は続いています。sheepdog サポートに知らせてください。",
    }
    if WORDS.exists():
        words = json.loads(WORDS.read_text(encoding="utf-8"))
        words["rules"] = {r["id"]: texts.pop(r["id"]) for r in rules if r.get("extra")}
        OUT_EXTRA.write_text(json.dumps(words, ensure_ascii=False, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
        print(f"wrote {OUT_EXTRA.relative_to(ROOT)} ({len(words['rules'])} rules)")
    OUT.write_text(json.dumps(texts, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {OUT.relative_to(ROOT)} ({len(texts)} rules)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
