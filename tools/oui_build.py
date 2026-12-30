#!/usr/bin/env python3
"""Makes rules/oui.bin: who makes which network device, for src/netdev.c.

The first three bytes of a device's hardware address are given out to makers by a public
registry (IEEE). Its list is a CSV file:

    Registry,Assignment,Organization Name,Organization Address
    MA-L,00A0DE,YAMAHA CORPORATION,"10-1 Nakazawa-cho ..."

This reads that file and writes the table the agent carries inside its exe (see netdev.c for
the layout). Only the 24-bit blocks (MA-L) are taken: the smaller blocks share their first three
bytes among many makers. The build puts the table in when rules/oui.bin is there; without it
the list of devices simply shows no maker.

    python tools/oui_build.py path/to/oui.csv            -> rules/oui.bin
    python tools/oui_build.py path/to/oui.csv out.bin

It reads one file and writes one file; nothing is fetched.
"""
import csv
import struct
import sys
import unicodedata
from pathlib import Path

NAME_MAX = 60       # bytes of UTF-8; netdev.c shows 63 at most


def clean(name):
    name = unicodedata.normalize("NFC", name)
    name = "".join(c if c.isprintable() else " " for c in name)
    name = " ".join(name.split()).strip(" .")
    raw = name.encode("utf-8")[:NAME_MAX]
    return raw.decode("utf-8", "ignore").strip()


def build(rows):
    """rows: (first three bytes as 6 hex digits, name). The table as bytes."""
    by = {}
    for prefix, name in rows:
        prefix = prefix.strip().upper()
        name = clean(name)
        if len(prefix) != 6 or any(c not in "0123456789ABCDEF" for c in prefix) or not name:
            continue
        by.setdefault(bytes.fromhex(prefix), name)
    pool = bytearray()
    at = {}
    table = bytearray()
    for prefix in sorted(by):
        name = by[prefix]
        if name not in at:
            at[name] = len(pool)
            pool += name.encode("utf-8") + b"\0"
        if at[name] >= 1 << 24:
            raise SystemExit("too many names for three bytes of offset")
        table += prefix + struct.pack("<I", at[name])[:3]
    return b"SDOUI1\0\0" + struct.pack("<II", len(by), len(pool)) + bytes(table) + bytes(pool), len(by), len(at)


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    src = Path(argv[1])
    dst = Path(argv[2]) if len(argv) > 2 else Path(__file__).resolve().parent.parent / "rules" / "oui.bin"
    rows = []
    with src.open(encoding="utf-8-sig", newline="") as f:
        for r in csv.reader(f):
            if len(r) >= 3 and r[0].strip() == "MA-L":
                rows.append((r[1], r[2]))
    data, n, names = build(rows)
    if n < 1000:
        raise SystemExit("only %d makers in %s: this is not the registry's list" % (n, src))
    dst.write_bytes(data)
    print("%s: %d address blocks, %d makers, %d bytes" % (dst, n, names, len(data)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
