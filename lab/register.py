"""Load, check and print registers/challenges.yml."""

from __future__ import annotations

import re
from pathlib import Path

import yaml

TRACKS = {"flaws", "flaws2-attacker", "flaws2-defender", "cloudgoat"}
STATUSES = {"pending", "done"}
TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")
# What a finished entry must say. CloudGoat runs in my own account, so it also needs a
# tested detection, a destroy check and a cost.
NEEDED = ("weakness", "root_cause", "fix", "writeup")
NEEDED_CLOUDGOAT = ("detection", "detection_tested", "destroyed", "cost_usd")


def load(path: Path) -> list[dict]:
    return yaml.safe_load(path.read_text(encoding="utf-8"))["challenges"]


def problems(entries: list[dict], root: Path) -> list[str]:
    out, seen = [], set()
    for e in entries:
        cid = e.get("id", "?")
        if cid in seen:
            out.append(f"{cid}: duplicate id")
        seen.add(cid)
        if e.get("track") not in TRACKS:
            out.append(f"{cid}: unknown track {e.get('track')!r}")
        if e.get("status") not in STATUSES:
            out.append(f"{cid}: unknown status {e.get('status')!r}")
        for technique in e.get("attack") or []:
            if not TECHNIQUE.match(technique):
                out.append(f"{cid}: bad ATT&CK id {technique!r}")
        if e.get("status") != "done":
            continue
        needed = NEEDED + (NEEDED_CLOUDGOAT if e.get("track") == "cloudgoat" else ())
        for field in needed:
            # False is a real answer that means "not finished"; 0 is a valid cost.
            if e.get(field) in (None, "") or e.get(field) is False:
                out.append(f"{cid}: done but {field} is missing")
        if e.get("track") != "flaws2-defender" and not e.get("attack"):
            out.append(f"{cid}: done but attack is missing")
        if e.get("writeup") and not (root / e["writeup"]).is_file():
            out.append(f"{cid}: write-up {e['writeup']} does not exist")
    return out


def table(entries: list[dict]) -> str:
    lines = [
        "# Results",
        "",
        "Generated from `registers/challenges.yml` by `python -m lab results`. Do not edit by hand.",
        "",
        "| # | Challenge | Status | Weakness | ATT&CK | Fix | Detection |",
        "|---|---|---|---|---|---|---|",
    ]
    for e in entries:
        title = f"[{e['title']}](../{e['writeup']})" if e.get("writeup") else e["title"]
        cells = [e["id"], title, e["status"], e.get("weakness"), ", ".join(e.get("attack") or []), e.get("fix"), e.get("detection")]
        lines.append("| " + " | ".join(str(c).replace("|", "\\|") if c else "—" for c in cells) + " |")
    done = sum(e["status"] == "done" for e in entries)
    lines += ["", f"**{done} of {len(entries)} done.**", ""]
    return "\n".join(lines)
