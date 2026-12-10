#!/usr/bin/env python3
"""Emit the red-receipt table from the receipts themselves.

    python3 table.py            # from crates/castellan-tools, after the red round

The `Fails at` column is read from each log's panic line, so the table cannot drift from the
logs the way the hand-written one did (review 1, Q8). `red.py` owns each case's guard
description, so the two files cannot disagree about what was reverted.
"""
import re
from pathlib import Path

import red

HERE = Path(__file__).resolve().parent
CASE = re.compile(r"^case=(.+)$", re.M)
CHECK = re.compile(r"^check=(.+)$", re.M)
AT = re.compile(r"panicked at ((?:src|tests)/[\w./]+\.rs):(\d+)")


def main():
    print("| Case | Guard reverted | Check that fails | Fails at |")
    print("|---|---|---|---|")
    for log in sorted((HERE / "receipts").glob("red-*.log")):
        text = log.read_text(errors="replace") if log.exists() else ""
        case = (CASE.search(text) or [None, log.stem[len("red-"):]])[1]
        check = (CHECK.search(text) or [None, "?"])[1]
        at = AT.search(text)
        where = "`%s:%s`" % at.groups() if at else "the check failed"
        guard = red.GUARDS.get(case, "?").replace("|", "\\|")
        print("| `%s` | %s | `%s` | %s |" % (case, guard, check, where))


if __name__ == "__main__":
    main()
