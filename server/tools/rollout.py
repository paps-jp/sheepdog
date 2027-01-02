"""Say which release the PCs fetch by themselves, and which PCs.

    python tools/rollout.py show                          (from server/)
    python tools/rollout.py installer 1.0.2 first         only PCs marked "新しい版を先に受け取る"
    python tools/rollout.py installer 1.0.2 all           every PC (of organizations that update by themselves)
    python tools/rollout.py installer stop                nobody
    python tools/rollout.py rules 2026.12.26.1 first|all
    python tools/rollout.py rules stop
    python tools/rollout.py gate off|on                   our part in PowerShell, on every PC (src/gatekeep.c):
                                                          not used / it only counts the scripts that are not to run
    python tools/rollout.py gate stop first|all           ...it stops them, on these PCs; the others count

Writes rollout.json in SHEEPDOG_INSTALLER_DIR (or --dir). The app reads it at the next heartbeat;
nothing is restarted. A version is accepted only when its file is in the folder:

    sheepdog-setup-<version>.exe     (scripts/sign-release.ps1 -Setup)
    sheepdog-rules-<version>.dll     (scripts/sign-release.ps1 -Rules)
    sheepdog-rules-<version>-registered.dll     (the same command, where it makes one: put both there)

Roll out to "first", look at those PCs for a day, then to "all". "stop" does not undo an update
a PC has already taken: PCs never go back to an older version by themselves.
"""
import argparse
import json
import os
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from app import rollout  # noqa: E402

settings = rollout.settings     # the app's own when its packages are here, else only the folder (--dir)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dir", default="", help="the installer folder (default: SHEEPDOG_INSTALLER_DIR)")
    ap.add_argument("what", choices=("show", "installer", "rules", "gate"))
    ap.add_argument("version", nargs="?", default="")
    ap.add_argument("to", nargs="?", default="")
    a = ap.parse_args(argv)
    if a.dir:
        settings.installer_dir = a.dir
    if not settings.installer_dir or not pathlib.Path(settings.installer_dir).is_dir():
        print("the installer folder is not set (SHEEPDOG_INSTALLER_DIR or --dir)", file=sys.stderr)
        return 2
    path = pathlib.Path(settings.installer_dir) / "rollout.json"

    if a.what == "show":
        plan = rollout.plan()
        for kind in rollout.KINDS:
            if kind in plan:
                version, to = plan[kind]
                f = rollout.file_for(kind, version)
                where = f"{f.path.name}, {f.size} bytes, sha256 {f.sha256}" if f else "ITS FILE IS NOT IN THE FOLDER: offered to nobody"
                print(f"{kind:9} {version} -> {to}   ({where})")
                if kind == "rules":
                    f = rollout.registered_rules(version)
                    print(f"{'':9} registered PCs get {f.version}   ({f.path.name}, {f.size} bytes, sha256 {f.sha256})" if f
                          else f"{'':9} registered PCs get the same: there is no {rollout.REGISTERED.format(v=version)}")
            else:
                print(f"{kind:9} nobody")
        print(f"{'gate':9} {rollout.gate_word()}")
        return 0

    try:
        data = json.loads(path.read_text(encoding="utf-8-sig")) if path.exists() else {}
        if not isinstance(data, dict):
            data = {}
    except ValueError:
        print(f"{path} could not be read; writing it anew", file=sys.stderr)
        data = {}
    if a.what == "gate":
        if a.version not in ("on", "off", "stop") or (a.version == "stop") != (a.to in rollout.TARGETS) or (a.to and a.version != "stop"):
            print('say "gate off", "gate on", "gate stop first" or "gate stop all"', file=sys.stderr)
            return 2
        data["gate"] = a.version
        data.pop("gate_to", None)
        if a.to:
            data["gate_to"] = a.to
    elif a.version == "stop" and not a.to:
        data.pop(a.what, None)
    else:
        if a.to not in rollout.TARGETS:
            print('say who gets it: "first" or "all" (or: <kind> stop)', file=sys.stderr)
            return 2
        if rollout.version_key(a.version) is None:
            print(f"'{a.version}' is not a version", file=sys.stderr)
            return 2
        if not rollout.file_for(a.what, a.version):
            print(f"no {rollout.KINDS[a.what][0].format(v=a.version)} in {settings.installer_dir} "
                  "(or it is not a file of that kind): nothing was changed", file=sys.stderr)
            return 1
        data[a.what] = {"version": a.version, "to": a.to}
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
    os.replace(tmp, path)
    return main(["--dir", settings.installer_dir, "show"])


if __name__ == "__main__":
    sys.exit(main())
