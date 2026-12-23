"""Tests for the offline generated-KQL snapshot and fixture check."""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))

from check_kql import check_kql, update_snapshot  # noqa: E402
from kql_eval import UnsupportedKQL, kql_matches  # noqa: E402

RULES_DIR = ROOT / "rules"
KQL_DIR = ROOT / "conversions" / "kql"
FIXTURES_DIR = ROOT / "tests" / "fixtures"
SNAPSHOT_PATH = ROOT / "snapshots" / "kql-manifest.json"


def test_offline_kql_check_passes_on_committed_snapshot() -> None:
    assert check_kql() == []


def test_offline_kql_check_fails_when_kql_is_rewritten(tmp_path: Path) -> None:
    kql_dir = tmp_path / "kql"
    snapshot_path = tmp_path / "kql-manifest.json"
    shutil.copytree(KQL_DIR, kql_dir)
    shutil.copy(SNAPSHOT_PATH, snapshot_path)

    target = kql_dir / "lsass_dump_lolbin.kql"
    original = target.read_text(encoding="utf-8")
    target.write_text(original.replace("MiniDump", "NotTheDumpMarker"), encoding="utf-8")

    snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))
    snapshot["rules"]["lsass_dump_lolbin"] = target.read_text(encoding="utf-8")
    snapshot_path.write_text(json.dumps(snapshot, indent=2) + "\n", encoding="utf-8")

    errors = check_kql(
        rules_dir=RULES_DIR,
        kql_dir=kql_dir,
        fixtures_dir=FIXTURES_DIR,
        snapshot_path=snapshot_path,
    )
    assert errors, "rewritten KQL must fail the offline check"
    assert any("regenerated KQL differs from snapshot" in error for error in errors)
    assert any("true_positive fixture" in error for error in errors)


def test_unsupported_kql_construct_fails_closed() -> None:
    with pytest.raises(UnsupportedKQL):
        kql_matches("SecurityEvent | summarize count()", {"Image": "cmd.exe"})


def test_update_snapshot_refuses_stale_committed_kql(tmp_path: Path) -> None:
    kql_dir = tmp_path / "kql"
    snapshot_path = tmp_path / "kql-manifest.json"
    shutil.copytree(KQL_DIR, kql_dir)
    (kql_dir / "lsass_dump_lolbin.kql").write_text("Image =~ \"rewritten\"\n", encoding="utf-8")

    errors = update_snapshot(
        rules_dir=RULES_DIR,
        kql_dir=kql_dir,
        fixtures_dir=FIXTURES_DIR,
        snapshot_path=snapshot_path,
    )
    assert any("stale" in error for error in errors)
    assert not snapshot_path.exists()
