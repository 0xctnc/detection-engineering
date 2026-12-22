#!/usr/bin/env python3
"""Convert Sigma rules to Microsoft Sentinel KQL and Splunk SPL."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from sigma.backends.kusto import KustoBackend
from sigma.backends.splunk import SplunkBackend
from sigma.collection import SigmaCollection
from sigma.rule import SigmaRule

ROOT = Path(__file__).resolve().parents[1]
RULES_DIR = ROOT / "rules"
KQL_DIR = ROOT / "conversions" / "kql"
SPL_DIR = ROOT / "conversions" / "spl"

SENTINEL_TABLES = {
    ("azure", "auditlogs"): "AuditLogs",
    ("azure", "signinlogs"): "SigninLogs",
    ("aws", "cloudtrail"): "AWSCloudTrail",
}


def iter_rule_paths() -> list[Path]:
    return sorted(RULES_DIR.rglob("*.yml"))


def load_rule(path: Path) -> SigmaRule:
    return SigmaRule.from_yaml(path.read_text(encoding="utf-8"))


def convert_kql(rule: SigmaRule) -> str:
    queries = KustoBackend().convert(SigmaCollection([rule]))
    if not queries or not str(queries[0]).strip():
        raise RuntimeError(f"Empty KQL conversion for {rule.title}")
    table = SENTINEL_TABLES.get((rule.logsource.product, rule.logsource.service))
    query = str(queries[0]).strip()
    if table:
        return f"{table}\n| where {query}\n"
    return f"{query}\n"


def convert_spl(rule: SigmaRule) -> str:
    queries = SplunkBackend().convert(SigmaCollection([rule]))
    if not queries or not str(queries[0]).strip():
        raise RuntimeError(f"Empty SPL conversion for {rule.title}")
    return str(queries[0]).strip() + "\n"


def expected_outputs() -> dict[Path, str]:
    outputs: dict[Path, str] = {}
    for path in iter_rule_paths():
        rule = load_rule(path)
        outputs[KQL_DIR / f"{path.stem}.kql"] = convert_kql(rule)
        outputs[SPL_DIR / f"{path.stem}.spl"] = convert_spl(rule)
    return outputs


def write_outputs(outputs: dict[Path, str]) -> None:
    KQL_DIR.mkdir(parents=True, exist_ok=True)
    SPL_DIR.mkdir(parents=True, exist_ok=True)
    for path, content in outputs.items():
        path.write_text(content, encoding="utf-8")


def check_outputs(outputs: dict[Path, str]) -> list[str]:
    errors: list[str] = []
    for path, content in outputs.items():
        if not path.exists():
            errors.append(f"missing conversion: {path.relative_to(ROOT)}")
            continue
        current = path.read_text(encoding="utf-8")
        if current != content:
            errors.append(f"stale conversion: {path.relative_to(ROOT)}")
    extras = []
    for directory, suffix in ((KQL_DIR, ".kql"), (SPL_DIR, ".spl")):
        if directory.exists():
            extras.extend(sorted(directory.glob(f"*{suffix}")))
    expected_paths = set(outputs)
    for path in extras:
        if path not in expected_paths:
            errors.append(f"unexpected conversion: {path.relative_to(ROOT)}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify committed conversions match pySigma backend output",
    )
    args = parser.parse_args()

    outputs = expected_outputs()
    if args.check:
        errors = check_outputs(outputs)
        if errors:
            print("Conversion check failed:", file=sys.stderr)
            for error in errors:
                print(f"  - {error}", file=sys.stderr)
            print("Run python scripts/convert_rules.py to regenerate.", file=sys.stderr)
            return 1
        print(f"Verified {len(outputs)} conversion files.")
        return 0

    write_outputs(outputs)
    print(f"Wrote {len(outputs)} conversion files.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
