"""Lab helper.

results  check the register and write docs/results.md
done     list what is still open
lint     look for account IDs, emails, IPs and access keys in the repo
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from lab import register
from lab.redact import scan_tree

ROOT = Path(__file__).resolve().parent.parent
REGISTER = ROOT / "registers" / "challenges.yml"


def cmd_results() -> int:
    entries = register.load(REGISTER)
    found = register.problems(entries, ROOT)
    for line in found:
        print(line)
    if found:
        return 1
    (ROOT / "docs" / "results.md").write_text(register.table(entries), encoding="utf-8", newline="\n")
    print("docs/results.md written")
    return 0


def cmd_done() -> int:
    entries = register.load(REGISTER)
    found = register.problems(entries, ROOT)
    still_open = [e["id"] for e in entries if e["status"] != "done"]
    for line in found:
        print(line)
    print("open: " + (", ".join(still_open) or "none"))
    return 1 if found or still_open else 0


def cmd_lint() -> int:
    found = scan_tree(ROOT)
    for path, kind, value in found:
        print(f"{path}: {kind} {value[:4]}…")
    print("lint: clean" if not found else f"lint: {len(found)} identifier(s) found")
    return 1 if found else 0


COMMANDS = {"results": cmd_results, "done": cmd_done, "lint": cmd_lint}

if __name__ == "__main__":
    p = argparse.ArgumentParser(prog="python -m lab", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("command", choices=COMMANDS)
    sys.exit(COMMANDS[p.parse_args().command]())
