from pathlib import Path

import pytest

from lab import register

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def done(tmp_path: Path) -> dict:
    (tmp_path / "w.md").write_text("x", encoding="utf-8")
    return {
        "id": "C1", "track": "cloudgoat", "title": "t", "status": "done", "attack": ["T1098.001"],
        "weakness": "w", "root_cause": "r", "fix": "f", "writeup": "w.md",
        "detection": "p9:rule", "detection_tested": True, "destroyed": True, "cost_usd": 0,
    }


def test_complete_entry_passes_and_zero_cost_is_valid(done, tmp_path):
    assert register.problems([done], tmp_path) == []


@pytest.mark.parametrize("field", register.NEEDED + register.NEEDED_CLOUDGOAT + ("attack",))
def test_done_needs_every_field(done, tmp_path, field):
    done[field] = None
    assert register.problems([done], tmp_path) == [f"C1: done but {field} is missing"]


def test_not_destroyed_is_not_done(done, tmp_path):
    done["destroyed"] = False
    assert register.problems([done], tmp_path) == ["C1: done but destroyed is missing"]


def test_flaws_does_not_need_cloudgoat_fields(done, tmp_path):
    done["track"] = "flaws"
    for field in register.NEEDED_CLOUDGOAT:
        del done[field]
    assert register.problems([done], tmp_path) == []


def test_bad_values_are_reported(done, tmp_path):
    bad = dict(done, track="x", status="maybe", attack=["1098"])
    assert len(register.problems([done, bad], tmp_path)) == 4  # plus the duplicate id


def test_missing_writeup_file(done, tmp_path):
    done["writeup"] = "nope.md"
    assert register.problems([done], tmp_path) == ["C1: write-up nope.md does not exist"]


def test_table_counts_and_escapes(done):
    text = register.table([dict(done, weakness="a|b"), {"id": "C2", "title": "u", "status": "pending"}])
    assert "a\\|b" in text and "**1 of 2 done.**" in text


def test_real_register_is_valid():
    assert register.problems(register.load(ROOT / "registers" / "challenges.yml"), ROOT) == []


def test_results_page_is_current():
    entries = register.load(ROOT / "registers" / "challenges.yml")
    assert (ROOT / "docs" / "results.md").read_text(encoding="utf-8") == register.table(entries)
