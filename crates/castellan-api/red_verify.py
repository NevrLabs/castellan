#!/usr/bin/env python3
"""Verify every red-*.log hashes this tree plus exactly its own case's replacement.

    python3 red_verify.py <red-log-dir>

For each log: the shasum block must equal sha256 of the committed inputs, with the case's
replacement applied to the file it names and nothing else. It also reports the failure line of
each log (the first `panicked at` line and the assertion message after it), which is what a
reviewer reads instead of trusting the file name.
"""
import hashlib
import importlib.util
import pathlib
import re
import sys

crate = pathlib.Path(__file__).parent
spec = importlib.util.spec_from_file_location("red", crate / "red.py")
red = importlib.util.module_from_spec(spec)
spec.loader.exec_module(red)

INPUTS = ["Cargo.toml", "Cargo.lock", "src/adapter.rs", "src/auth.rs", "src/catalog.rs",
          "src/cli.rs", "src/http.rs", "src/lib.rs", "src/main.rs", "tests/api.rs",
          "migrations/0001_catalog.sql", "migrations/0002_approvals_lease.sql"]
INPUTS[-1] = "migrations/0002_approvals_leases.sql"


def expected(case: str) -> dict[str, str]:
    replacements: dict[str, str] = {}
    for rel, old, new in red.CASES[case]:
        # Chain: a case may revert more than one site in the same file, and each replacement
        # applies to the text the previous one left (red.py applies them in this order).
        text = replacements.get(rel) or (crate / rel).read_text()
        assert text.count(old) == 1, f"{case}: {rel}: {text.count(old)} matches"
        replacements[rel] = text.replace(old, new)
    out = {}
    for rel in INPUTS:
        data = replacements.get(rel, (crate / rel).read_text())
        out[rel] = hashlib.sha256(data.encode()).hexdigest()
    return out


def main() -> int:
    where = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else crate / "receipts")
    logs = sorted(where.glob("red-*.log"))
    bad = []
    rows = []
    for log in logs:
        case = log.name[len("red-"):-len(".log")]
        text = log.read_text(errors="replace")
        seen = {name: digest for digest, name in re.findall(r"^([0-9a-f]{64})  (\S+)$", text, re.M)}
        want = expected(case)
        mismatch = [rel for rel, digest in want.items() if seen.get(rel) != digest]
        if mismatch:
            bad.append(f"{case}: hash mismatch on {mismatch}")
        if "test result: FAILED" not in text:
            bad.append(f"{case}: no failing test result")
        at = re.search(r"pa(?:nicked|nic) at (\S+?):(\d+):\d+:\n(.*)", text)
        if at:
            rows.append(f"| `{case}` | `{pathlib.Path(at.group(1)).name}:{at.group(2)}` | {at.group(3)[:90]} |")
        else:
            rows.append(f"| `{case}` | (timeout) | the check's own wait |")
    print("\n".join(rows))
    print(f"\n{len(logs)} logs, {len(bad)} bad")
    for line in bad:
        print("BAD", line)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
