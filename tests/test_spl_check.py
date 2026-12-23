"""Tests for the offline generated-SPL snapshot and fixture check."""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))

from check_spl import check_spl, update_snapshot  # noqa: E402
from spl_eval import UnsupportedSPL, spl_matches  # noqa: E402

RULES_DIR = ROOT / "rules"
SPL_DIR = ROOT / "conversions" / "spl"
FIXTURES_DIR = ROOT / "tests" / "fixtures"
SNAPSHOT_PATH = ROOT / "snapshots" / "spl-manifest.json"


def test_offline_spl_check_passes_on_committed_snapshot() -> None:
    assert check_spl() == []


def test_offline_spl_check_fails_when_spl_is_rewritten(tmp_path: Path) -> None:
    spl_dir = tmp_path / "spl"
    snapshot_path = tmp_path / "spl-manifest.json"
    shutil.copytree(SPL_DIR, spl_dir)
    shutil.copy(SNAPSHOT_PATH, snapshot_path)

    target = spl_dir / "lsass_dump_lolbin.spl"
    original = target.read_text(encoding="utf-8")
    target.write_text(original.replace("MiniDump", "NotTheDumpMarker"), encoding="utf-8")

    snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))
    snapshot["rules"]["lsass_dump_lolbin"] = target.read_text(encoding="utf-8")
    snapshot_path.write_text(json.dumps(snapshot, indent=2) + "\n", encoding="utf-8")

    errors = check_spl(
        rules_dir=RULES_DIR,
        spl_dir=spl_dir,
        fixtures_dir=FIXTURES_DIR,
        snapshot_path=snapshot_path,
    )
    assert errors, "rewritten SPL must fail the offline check"
    assert any("regenerated SPL differs from snapshot" in error for error in errors)
    assert any("true_positive fixture" in error for error in errors)


def test_unsupported_spl_construct_fails_closed() -> None:
    with pytest.raises(UnsupportedSPL):
        spl_matches("index=main | stats count", {"Image": "cmd.exe"})


def test_update_snapshot_refuses_stale_committed_spl(tmp_path: Path) -> None:
    spl_dir = tmp_path / "spl"
    snapshot_path = tmp_path / "spl-manifest.json"
    shutil.copytree(SPL_DIR, spl_dir)
    (spl_dir / "lsass_dump_lolbin.spl").write_text("Image=rewritten\n", encoding="utf-8")

    errors = update_snapshot(
        rules_dir=RULES_DIR,
        spl_dir=spl_dir,
        fixtures_dir=FIXTURES_DIR,
        snapshot_path=snapshot_path,
    )
    assert any("stale" in error for error in errors)
    assert not snapshot_path.exists()
