"""Quality gates for the Sigma rules: metadata, conversion and true/false-positive tests."""
import re
import sys
import uuid
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

from convert import convert  # noqa: E402
from sigma_eval import load_rule, matches  # noqa: E402

RULES = sorted((ROOT / "sigma").rglob("*.yml"))
REQUIRED = ["title", "id", "status", "description", "author", "date", "tags", "logsource",
            "detection", "falsepositives", "level"]


@pytest.mark.parametrize("path", RULES, ids=lambda p: p.stem)
def test_metadata(path):
    rule = load_rule(path)
    for key in REQUIRED:
        assert key in rule, f"{path.name}: missing '{key}'"
    uuid.UUID(rule["id"])
    assert rule["level"] in {"informational", "low", "medium", "high", "critical"}
    techniques = [t for t in rule["tags"] if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t)]
    assert techniques, f"{path.name}: needs at least one ATT&CK technique tag"


def test_ids_are_unique():
    ids = [load_rule(p)["id"] for p in RULES]
    assert len(ids) == len(set(ids))


@pytest.mark.parametrize("path", RULES, ids=lambda p: p.stem)
def test_converts_to_siem_queries(path):
    queries = convert(path)
    assert queries["splunk"].strip()
    if "kql" in queries:
        assert queries["kql"].startswith("DeviceProcessEvents")


@pytest.mark.parametrize("path", RULES, ids=lambda p: p.stem)
def test_true_and_false_positives(path):
    cases_file = ROOT / "tests" / "events" / f"{path.stem}.yml"
    assert cases_file.exists(), f"add test events in {cases_file.relative_to(ROOT)}"
    cases = yaml.safe_load(cases_file.read_text(encoding="utf-8"))
    rule = load_rule(path)
    assert cases.get("match"), "at least one event that must match"
    assert cases.get("nomatch"), "at least one event that must not match"
    for event in cases["match"]:
        assert matches(rule, event), f"should match: {event}"
    for event in cases["nomatch"]:
        assert not matches(rule, event), f"should not match: {event}"
