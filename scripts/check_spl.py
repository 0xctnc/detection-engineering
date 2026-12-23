#!/usr/bin/env python3
"""Check committed generated SPL against a snapshot and offline fixtures.

The snapshot is independent of scripts/convert_rules.py. Regenerating
conversions does not update the snapshot. Refresh the snapshot only with:

    python scripts/check_spl.py --update-snapshot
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
SPL_DIR = ROOT / "conversions" / "spl"
FIXTURES_DIR = ROOT / "tests" / "fixtures"
SNAPSHOT_PATH = ROOT / "snapshots" / "spl-manifest.json"

sys.path.insert(0, str(SCRIPTS))
from convert_rules import convert_spl, load_rule  # noqa: E402
from spl_eval import UnsupportedSPL, parse_spl, spl_matches  # noqa: E402


def iter_rule_paths(rules_dir: Path = RULES_DIR) -> list[Path]:
    return sorted(rules_dir.rglob("*.yml"))


def load_snapshot(path: Path = SNAPSHOT_PATH) -> dict[str, str]:
    if not path.exists():
        raise FileNotFoundError(f"missing SPL snapshot: {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    rules = data.get("rules")
    if not isinstance(rules, dict) or not rules:
        raise ValueError(f"{path} is missing a non-empty rules mapping")
    snapshot: dict[str, str] = {}
    for name, spl in rules.items():
        if not isinstance(name, str) or not isinstance(spl, str) or not spl.strip():
            raise ValueError(f"{path} has an invalid snapshot entry for {name!r}")
        snapshot[name] = spl
    return snapshot


def render_snapshot(spl_by_rule: dict[str, str]) -> str:
    payload = {
        "version": 1,
        "rules": {name: spl_by_rule[name] for name in sorted(spl_by_rule)},
    }
    return json.dumps(payload, indent=2) + "\n"


def committed_spl(spl_dir: Path = SPL_DIR) -> dict[str, str]:
    outputs: dict[str, str] = {}
    if not spl_dir.exists():
        return outputs
    for path in sorted(spl_dir.glob("*.spl")):
        outputs[path.stem] = path.read_text(encoding="utf-8")
    return outputs


def regenerated_spl(rules_dir: Path = RULES_DIR) -> dict[str, str]:
    outputs: dict[str, str] = {}
    for path in iter_rule_paths(rules_dir):
        outputs[path.stem] = convert_spl(load_rule(path))
    return outputs


def load_fixture(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path} is not a JSON object")
    return data


def evaluate_rule_fixtures(
    rule_name: str,
    spl: str,
    fixtures_dir: Path = FIXTURES_DIR,
) -> list[str]:
    errors: list[str] = []
    try:
        parse_spl(spl)
    except UnsupportedSPL as exc:
        return [f"{rule_name}: unsupported SPL: {exc}"]

    fixture_dir = fixtures_dir / rule_name
    positive = fixture_dir / "true_positive.json"
    negative = fixture_dir / "benign_near_miss.json"
    if not positive.exists() or not negative.exists():
        return [f"{rule_name}: missing synthetic positive or negative fixture"]

    try:
        if spl_matches(spl, load_fixture(positive)) is not True:
            errors.append(f"{rule_name}: SPL did not match true_positive fixture")
        if spl_matches(spl, load_fixture(negative)) is not False:
            errors.append(f"{rule_name}: SPL matched benign_near_miss fixture")
    except UnsupportedSPL as exc:
        errors.append(f"{rule_name}: unsupported SPL: {exc}")
    return errors


def check_spl(
    *,
    rules_dir: Path = RULES_DIR,
    spl_dir: Path = SPL_DIR,
    fixtures_dir: Path = FIXTURES_DIR,
    snapshot_path: Path = SNAPSHOT_PATH,
) -> list[str]:
    errors: list[str] = []
    try:
        snapshot = load_snapshot(snapshot_path)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return [str(exc)]

    regenerated = regenerated_spl(rules_dir)
    committed = committed_spl(spl_dir)

    expected_names = set(regenerated)
    for name in sorted(expected_names | set(snapshot) | set(committed)):
        if name not in regenerated:
            errors.append(f"unexpected SPL artifact for {name}")
            continue
        if name not in snapshot:
            errors.append(f"missing snapshot entry for {name}")
            continue
        if name not in committed:
            errors.append(f"missing committed SPL for {name}")
            continue
        if regenerated[name] != snapshot[name]:
            errors.append(
                f"regenerated SPL differs from snapshot for {name}; "
                "review the rewrite and run python scripts/check_spl.py --update-snapshot"
            )
        if committed[name] != snapshot[name]:
            errors.append(
                f"committed SPL differs from snapshot for {name}; "
                "run python scripts/convert_rules.py and "
                "python scripts/check_spl.py --update-snapshot"
            )
        errors.extend(evaluate_rule_fixtures(name, committed[name], fixtures_dir))
        if regenerated[name] != committed[name]:
            errors.extend(evaluate_rule_fixtures(name, regenerated[name], fixtures_dir))
    return errors


def update_snapshot(
    *,
    rules_dir: Path = RULES_DIR,
    spl_dir: Path = SPL_DIR,
    fixtures_dir: Path = FIXTURES_DIR,
    snapshot_path: Path = SNAPSHOT_PATH,
) -> list[str]:
    regenerated = regenerated_spl(rules_dir)
    committed = committed_spl(spl_dir)
    errors: list[str] = []
    if set(regenerated) != set(committed):
        missing = sorted(set(regenerated) - set(committed))
        extra = sorted(set(committed) - set(regenerated))
        if missing:
            errors.append("missing committed SPL: " + ", ".join(missing))
        if extra:
            errors.append("unexpected committed SPL: " + ", ".join(extra))
    for name, spl in regenerated.items():
        current = committed.get(name)
        if current is None:
            continue
        if current != spl:
            errors.append(
                f"committed SPL is stale for {name}; run python scripts/convert_rules.py first"
            )
        errors.extend(evaluate_rule_fixtures(name, spl, fixtures_dir))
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
        help="Fail if regenerated or committed SPL differs from the snapshot, or fixtures fail",
    )
    group.add_argument(
        "--update-snapshot",
        action="store_true",
        help="Rewrite snapshots/spl-manifest.json from committed generated SPL",
    )
    args = parser.parse_args()

    if args.update_snapshot:
        errors = update_snapshot()
        if errors:
            print("SPL snapshot update failed:", file=sys.stderr)
            for error in errors:
                print(f"  - {error}", file=sys.stderr)
            return 1
        print(f"Wrote SPL snapshot for {len(committed_spl())} rules.")
        return 0

    errors = check_spl()
    if errors:
        print("SPL check failed:", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        return 1
    print(f"Verified SPL snapshot and fixtures for {len(regenerated_spl())} rules.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
