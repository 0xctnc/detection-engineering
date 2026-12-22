"""Validate Sigma rules, fixture matches, and backend conversions."""

from __future__ import annotations

import json
import sys
import uuid
from pathlib import Path

import pytest
from sigma.backends.kusto import KustoBackend
from sigma.backends.splunk import SplunkBackend
from sigma.collection import SigmaCollection
from sigma.rule import SigmaRule

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
RULES_DIR = ROOT / "rules"
FIXTURES_DIR = ROOT / "tests" / "fixtures"
KQL_DIR = ROOT / "conversions" / "kql"
SPL_DIR = ROOT / "conversions" / "spl"

sys.path.insert(0, str(SCRIPTS))
from convert_rules import convert_kql, convert_spl  # noqa: E402
from sigma_eval import load_rule, rule_matches  # noqa: E402

REQUIRED_FIELDS = (
    "title",
    "id",
    "status",
    "description",
    "author",
    "date",
    "references",
    "tags",
    "logsource",
    "detection",
    "falsepositives",
    "level",
)


def rule_paths() -> list[Path]:
    return sorted(RULES_DIR.rglob("*.yml"))


def fixture_dir_for(rule_path: Path) -> Path:
    return FIXTURES_DIR / rule_path.stem


@pytest.mark.parametrize("rule_path", rule_paths(), ids=lambda path: path.stem)
def test_rule_parses_and_has_required_metadata(rule_path: Path) -> None:
    raw = rule_path.read_text(encoding="utf-8")
    parsed = SigmaRule.from_yaml(raw)
    data = load_rule(str(rule_path))

    for field in REQUIRED_FIELDS:
        assert field in data, f"{rule_path.name} missing {field}"
        assert data[field] not in (None, "", [], {}), f"{rule_path.name} empty {field}"

    uuid.UUID(str(parsed.id), version=4)
    assert parsed.author == "0xctnc"
    assert data["author"] == "0xctnc"

    tags = [str(tag) for tag in data["tags"]]
    assert any(tag.startswith("attack.t") for tag in tags), f"{rule_path.name} missing ATT&CK technique tag"
    assert any(
        tag.startswith("attack.") and not tag.startswith("attack.t") for tag in tags
    ), f"{rule_path.name} missing ATT&CK tactic tag"

    references = data["references"]
    assert isinstance(references, list) and references
    for reference in references:
        assert str(reference).startswith("https://"), f"{rule_path.name} reference must be https"

    falsepositives = data["falsepositives"]
    assert isinstance(falsepositives, list) and falsepositives


@pytest.mark.parametrize("rule_path", rule_paths(), ids=lambda path: path.stem)
def test_true_positive_fixture_matches(rule_path: Path) -> None:
    fixture = fixture_dir_for(rule_path) / "true_positive.json"
    assert fixture.exists(), f"missing {fixture}"
    event = json.loads(fixture.read_text(encoding="utf-8"))
    assert rule_matches(load_rule(str(rule_path)), event) is True


@pytest.mark.parametrize("rule_path", rule_paths(), ids=lambda path: path.stem)
def test_benign_near_miss_does_not_match(rule_path: Path) -> None:
    fixture = fixture_dir_for(rule_path) / "benign_near_miss.json"
    assert fixture.exists(), f"missing {fixture}"
    event = json.loads(fixture.read_text(encoding="utf-8"))
    assert rule_matches(load_rule(str(rule_path)), event) is False


@pytest.mark.parametrize("rule_path", rule_paths(), ids=lambda path: path.stem)
def test_kql_and_spl_conversions_exist_and_are_non_empty(rule_path: Path) -> None:
    rule = SigmaRule.from_yaml(rule_path.read_text(encoding="utf-8"))
    kql = convert_kql(rule)
    spl = convert_spl(rule)
    assert kql.strip()
    assert spl.strip()

    kql_path = KQL_DIR / f"{rule_path.stem}.kql"
    spl_path = SPL_DIR / f"{rule_path.stem}.spl"
    assert kql_path.exists(), f"missing {kql_path}"
    assert spl_path.exists(), f"missing {spl_path}"
    assert kql_path.read_text(encoding="utf-8").strip()
    assert spl_path.read_text(encoding="utf-8").strip()

    # Backends must also convert a collection, matching the public pySigma API.
    collection = SigmaCollection([rule])
    assert KustoBackend().convert(collection)
    assert SplunkBackend().convert(collection)
