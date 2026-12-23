#!/usr/bin/env python3
"""Check committed generated KQL against a snapshot and offline fixtures.

The snapshot is independent of scripts/convert_rules.py. Regenerating
conversions does not update the snapshot. Refresh the snapshot only with:

    python scripts/check_kql.py --update-snapshot
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
RULES_DIR = ROOT / "rules"
KQL_DIR = ROOT / "conversions" / "kql"
FIXTURES_DIR = ROOT / "tests" / "fixtures"
SNAPSHOT_PATH = ROOT / "snapshots" / "kql-manifest.json"

sys.path.insert(0, str(SCRIPTS))
from convert_rules import convert_kql, load_rule  # noqa: E402
from kql_eval import UnsupportedKQL, parse_kql, kql_matches  # noqa: E402


def iter_rule_paths(rules_dir: Path = RULES_DIR) -> list[Path]:
    return sorted(rules_dir.rglob("*.yml"))


def load_snapshot(path: Path = SNAPSHOT_PATH) -> dict[str, str]:
    if not path.exists():
        raise FileNotFoundError(f"missing KQL snapshot: {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    rules = data.get("rules")
    if not isinstance(rules, dict) or not rules:
        raise ValueError(f"{path} is missing a non-empty rules mapping")
    snapshot: dict[str, str] = {}
    for name, kql in rules.items():
        if not isinstance(name, str) or not isinstance(kql, str) or not kql.strip():
            raise ValueError(f"{path} has an invalid snapshot entry for {name!r}")
        snapshot[name] = kql
    return snapshot


def render_snapshot(kql_by_rule: dict[str, str]) -> str:
    payload = {
        "version": 1,
        "rules": {name: kql_by_rule[name] for name in sorted(kql_by_rule)},
    }
    return json.dumps(payload, indent=2) + "\n"


def committed_kql(kql_dir: Path = KQL_DIR) -> dict[str, str]:
    outputs: dict[str, str] = {}
    if not kql_dir.exists():
        return outputs
    for path in sorted(kql_dir.glob("*.kql")):
        outputs[path.stem] = path.read_text(encoding="utf-8")
    return outputs


def regenerated_kql(rules_dir: Path = RULES_DIR) -> dict[str, str]:
    outputs: dict[str, str] = {}
    for path in iter_rule_paths(rules_dir):
        outputs[path.stem] = convert_kql(load_rule(path))
    return outputs


def load_fixture(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path} is not a JSON object")
    return data


def evaluate_rule_fixtures(
    rule_name: str,
    kql: str,
    fixtures_dir: Path = FIXTURES_DIR,
) -> list[str]:
    errors: list[str] = []
    try:
        parse_kql(kql)
    except UnsupportedKQL as exc:
        return [f"{rule_name}: unsupported KQL: {exc}"]

    fixture_dir = fixtures_dir / rule_name
    positive = fixture_dir / "true_positive.json"
    negative = fixture_dir / "benign_near_miss.json"
    if not positive.exists() or not negative.exists():
        return [f"{rule_name}: missing synthetic positive or negative fixture"]

    try:
        if kql_matches(kql, load_fixture(positive)) is not True:
            errors.append(f"{rule_name}: KQL did not match true_positive fixture")
        if kql_matches(kql, load_fixture(negative)) is not False:
            errors.append(f"{rule_name}: KQL matched benign_near_miss fixture")
    except UnsupportedKQL as exc:
        errors.append(f"{rule_name}: unsupported KQL: {exc}")
    return errors


def check_kql(
    *,
    rules_dir: Path = RULES_DIR,
    kql_dir: Path = KQL_DIR,
    fixtures_dir: Path = FIXTURES_DIR,
    snapshot_path: Path = SNAPSHOT_PATH,
) -> list[str]:
    errors: list[str] = []
    try:
        snapshot = load_snapshot(snapshot_path)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return [str(exc)]

    regenerated = regenerated_kql(rules_dir)
    committed = committed_kql(kql_dir)

    expected_names = set(regenerated)
    for name in sorted(expected_names | set(snapshot) | set(committed)):
        if name not in regenerated:
            errors.append(f"unexpected KQL artifact for {name}")
            continue
        if name not in snapshot:
            errors.append(f"missing snapshot entry for {name}")
            continue
        if name not in committed:
            errors.append(f"missing committed KQL for {name}")
            continue
        if regenerated[name] != snapshot[name]:
            errors.append(
                f"regenerated KQL differs from snapshot for {name}; "
                "review the rewrite and run python scripts/check_kql.py --update-snapshot"
            )
        if committed[name] != snapshot[name]:
            errors.append(
                f"committed KQL differs from snapshot for {name}; "
                "run python scripts/convert_rules.py and "
                "python scripts/check_kql.py --update-snapshot"
            )
        errors.extend(evaluate_rule_fixtures(name, committed[name], fixtures_dir))
        if regenerated[name] != committed[name]:
            errors.extend(evaluate_rule_fixtures(name, regenerated[name], fixtures_dir))
    return errors


def update_snapshot(
    *,
    rules_dir: Path = RULES_DIR,
    kql_dir: Path = KQL_DIR,
    fixtures_dir: Path = FIXTURES_DIR,
    snapshot_path: Path = SNAPSHOT_PATH,
) -> list[str]:
    regenerated = regenerated_kql(rules_dir)
    committed = committed_kql(kql_dir)
    errors: list[str] = []
    if set(regenerated) != set(committed):
        missing = sorted(set(regenerated) - set(committed))
        extra = sorted(set(committed) - set(regenerated))
        if missing:
            errors.append("missing committed KQL: " + ", ".join(missing))
        if extra:
            errors.append("unexpected committed KQL: " + ", ".join(extra))
    for name, kql in regenerated.items():
        current = committed.get(name)
        if current is None:
            continue
        if current != kql:
            errors.append(
                f"committed KQL is stale for {name}; run python scripts/convert_rules.py first"
            )
        errors.extend(evaluate_rule_fixtures(name, kql, fixtures_dir))
    if errors:
        return errors
    snapshot_path.parent.mkdir(parents=True, exist_ok=True)
    snapshot_path.write_text(render_snapshot(committed), encoding="utf-8")
    return []


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--check",
        action="store_true",
        help="Fail if regenerated or committed KQL differs from the snapshot, or fixtures fail",
    )
    group.add_argument(
        "--update-snapshot",
        action="store_true",
        help="Rewrite snapshots/kql-manifest.json from committed generated KQL",
    )
    args = parser.parse_args()

    if args.update_snapshot:
        errors = update_snapshot()
        if errors:
            print("KQL snapshot update failed:", file=sys.stderr)
            for error in errors:
                print(f"  - {error}", file=sys.stderr)
            return 1
        print(f"Wrote KQL snapshot for {len(committed_kql())} rules.")
        return 0

    errors = check_kql()
    if errors:
        print("KQL check failed:", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        return 1
    print(f"Verified KQL snapshot and fixtures for {len(regenerated_kql())} rules.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
