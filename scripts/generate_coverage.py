#!/usr/bin/env python3
"""Generate public ATT&CK coverage from Sigma rule tags."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
RULES_DIR = ROOT / "rules"
COVERAGE_JSON = ROOT / "coverage" / "attack-coverage.json"
README = ROOT / "README.md"
START = "<!-- ATT&CK-COVERAGE:START -->"
END = "<!-- ATT&CK-COVERAGE:END -->"

TACTIC_TAGS = {
    "reconnaissance",
    "resource_development",
    "resource-development",
    "initial_access",
    "initial-access",
    "execution",
    "persistence",
    "privilege_escalation",
    "privilege-escalation",
    "defense_evasion",
    "defense-evasion",
    "credential_access",
    "credential-access",
    "discovery",
    "lateral_movement",
    "lateral-movement",
    "collection",
    "command_and_control",
    "command-and-control",
    "exfiltration",
    "impact",
}


def load_rules() -> list[tuple[Path, dict[str, Any]]]:
    rules = []
    for path in sorted(RULES_DIR.rglob("*.yml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError(f"{path} is not a YAML mapping")
        rules.append((path, data))
    return rules


def normalize_tactic(tag: str) -> str:
    return tag.replace("-", "_")


def build_coverage() -> dict[str, Any]:
    tactics: Counter[str] = Counter()
    techniques: Counter[str] = Counter()
    rule_rows = []

    for path, rule in load_rules():
        tags = [str(tag) for tag in rule.get("tags") or []]
        rule_tactics = []
        rule_techniques = []
        for tag in tags:
            if not tag.startswith("attack."):
                continue
            name = tag.split(".", 1)[1]
            if name in TACTIC_TAGS:
                tactic = normalize_tactic(name)
                tactics[tactic] += 1
                rule_tactics.append(tactic)
            elif name.startswith("t") and name[1:2].isdigit():
                techniques[name] += 1
                rule_techniques.append(name)
        rule_rows.append(
            {
                "id": str(rule.get("id")),
                "title": rule.get("title"),
                "path": str(path.relative_to(ROOT)),
                "tactics": sorted(set(rule_tactics)),
                "techniques": sorted(set(rule_techniques)),
            }
        )

    return {
        "rule_count": len(rule_rows),
        "tactics": dict(sorted(tactics.items())),
        "techniques": dict(sorted(techniques.items())),
        "rules": rule_rows,
    }


def render_table(coverage: dict[str, Any]) -> str:
    lines = [
        "| Rule | Tactics | Techniques |",
        "| --- | --- | --- |",
    ]
    for rule in coverage["rules"]:
        tactics = ", ".join(rule["tactics"]) or "—"
        techniques = ", ".join(rule["techniques"]) or "—"
        lines.append(f"| `{rule['path']}` | {tactics} | {techniques} |")
    lines.append("")
    lines.append(
        f"{coverage['rule_count']} public rules; "
        f"{len(coverage['techniques'])} techniques; "
        f"{len(coverage['tactics'])} tactics."
    )
    return "\n".join(lines) + "\n"


def render_readme(coverage: dict[str, Any]) -> str:
    current = README.read_text(encoding="utf-8") if README.exists() else ""
    table = render_table(coverage)
    block = f"{START}\n{table}{END}"
    if START in current and END in current:
        before = current.split(START, 1)[0]
        after = current.split(END, 1)[1]
        return before + block + after
    suffix = "" if current.endswith("\n") or not current else "\n"
    return current + suffix + "\n## ATT&CK coverage\n\n" + block + "\n"


def write_coverage(coverage: dict[str, Any]) -> None:
    COVERAGE_JSON.parent.mkdir(parents=True, exist_ok=True)
    COVERAGE_JSON.write_text(json.dumps(coverage, indent=2) + "\n", encoding="utf-8")
    README.write_text(render_readme(coverage), encoding="utf-8")


def check_coverage(coverage: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    expected_json = json.dumps(coverage, indent=2) + "\n"
    if not COVERAGE_JSON.exists():
        errors.append("missing coverage/attack-coverage.json")
    elif COVERAGE_JSON.read_text(encoding="utf-8") != expected_json:
        errors.append("stale coverage/attack-coverage.json")

    expected_readme = render_readme(coverage)
    if not README.exists():
        errors.append("missing README.md")
    elif README.read_text(encoding="utf-8") != expected_readme:
        errors.append("stale README ATT&CK coverage table")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify coverage JSON and README table are up to date",
    )
    args = parser.parse_args()
    coverage = build_coverage()
    if args.check:
        errors = check_coverage(coverage)
        if errors:
            print("Coverage check failed:", file=sys.stderr)
            for error in errors:
                print(f"  - {error}", file=sys.stderr)
            print("Run python scripts/generate_coverage.py to regenerate.", file=sys.stderr)
            return 1
        print("ATT&CK coverage artifacts are up to date.")
        return 0
    write_coverage(coverage)
    print(f"Wrote coverage for {coverage['rule_count']} rules.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
