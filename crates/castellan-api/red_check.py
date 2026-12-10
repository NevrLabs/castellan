#!/usr/bin/env python3
"""Local pre-flight for red.py: every case must match the tree exactly once.

Run from crates/castellan-api *before* recording receipts:

    python3 red_check.py            # every case
    python3 red_check.py <case>     # one case

It only counts occurrences (the same test `red.py` makes on the MacBook), so a case that
would refuse to apply is caught here instead of after an rsync.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from red import CASES  # noqa: E402

HERE = Path(__file__).parent


def main() -> int:
    only = sys.argv[1] if len(sys.argv) > 1 else None
    cases = [only] if only else sorted(CASES)
    bad = 0
    for case in cases:
        for rel, old, _new in CASES[case]:
            text = (HERE / rel).read_text()
            count = text.count(old)
            if count != 1:
                bad += 1
                print(f"FAIL {case} {rel}: {count} matches")
    print(f"{len(cases)} case(s) checked, {bad} bad")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
