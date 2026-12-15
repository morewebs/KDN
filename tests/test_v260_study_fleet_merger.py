"""
Tests for Project KDN v2.60.0 — Cross-Platform Study Collector Fleet Manifest
& Multi-Host Bundle Merger.
"""

from __future__ import annotations

import base64
import io
import json
import zipfile
from pathlib import Path

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

import kdn
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import KDNMCPServer, TOOLS_SCHEMA
from kdn.probe.study_bundle_importer import import_study_zip_bytes
from kdn.probe.study_fleet_merger import (
    FLEET_SCHEMA_VERSION,
    build_fleet_merger_os_plan,
    build_sample_fleet_demo_zips,
    merge_study_fleet_zips,
)


def _parse_semver(v: str) -> tuple[int, int, int]:
    parts = v.split(".")
    return (int(parts[0]), int(parts[1]), int(parts[2]))


def test_version_is_at_least_2_60_0() -> None:
    assert _parse_semver(kdn.__version__) >= (2, 60, 0)


def test_fleet_merge_corroborates_isp_wide_and_flags_local_anomaly(tmp_path: Path) -> None:
    demo_zips = build_sample_fleet_demo_zips()
    out_zip = tmp_path / "merged_fleet.zip"
    res = merge_study_fleet_zips(
        demo_zips,
        require_live_evidence=False,
        window_minutes=60,
        anomaly_spread_pct=35.0,
        out_zip_path=out_zip,
    )
    assert res["ok"] is True
    assert res["schema_version"] == FLEET_SCHEMA_VERSION
    assert res["fleet_provenance"] == "loopback_demo"
    assert res["sources_ingested"] == 3
    assert res["verified_unique_reports"] == 4
    assert res["self_verified"] is True
    assert res["os_breakdown"] == {"android-root": 1, "linux": 2, "windows": 1}

    verdicts = res["correlation"]["verdict_counts"]
    assert verdicts["ISP_WIDE_CONFIRMED"] == 1
    assert verdicts["LOCAL_HOST_ANOMALY_SUSPECTED"] == 1

    # Merged ZIP must contain FLEET_MANIFEST.json and pass import_study_zip_bytes()
    assert out_zip.exists()
    raw = out_zip.read_bytes()
    with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
        assert "FLEET_MANIFEST.json" in zf.namelist()
        fm = json.loads(zf.read("FLEET_MANIFEST.json").decode("utf-8"))
        assert fm["fleet_provenance"] == "loopback_demo"
        assert fm["verdict_counts"]["ISP_WIDE_CONFIRMED"] == 1

    reimport = import_study_zip_bytes(raw, require_live_evidence=False)
    assert reimport["ok"] is True
    assert reimport["manifest_verified"] is True


def test_fleet_merge_enforces_live_evidence_gating() -> None:
    demo_zips = build_sample_fleet_demo_zips()
    res = merge_study_fleet_zips(demo_zips, require_live_evidence=True)
    assert res["ok"] is False
    assert res["verified_unique_reports"] == 0
    assert res["rejected_count"] >= 4


def test_fleet_merge_deduplicates_identical_bundles() -> None:
    demo_zips = build_sample_fleet_demo_zips()
    doubled = demo_zips + demo_zips
    res = merge_study_fleet_zips(doubled, require_live_evidence=False)
    assert res["ok"] is True
    assert res["sources_ingested"] == 6
    assert res["verified_unique_reports"] == 4


def test_fleet_os_plans_cover_all_three_platforms() -> None:
    for os_name in ("linux", "windows", "android-root"):
        plan = build_fleet_merger_os_plan(target_os=os_name)
        assert plan["target_os"] == os_name
        assert len(plan["commands"]) >= 2


@pytest.mark.asyncio
async def test_mcp_tool_80_dispatch_and_schema() -> None:
    names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_study_fleet_merger" in names
    assert len(TOOLS_SCHEMA) >= 80

    srv = KDNMCPServer()
    res = await srv.dispatch_tool(
        "kdn_study_fleet_merger",
        {"mode": "sample_demo", "include_zip_base64": True},
    )
    assert res["ok"] is True
    assert res["verified_unique_reports"] == 4
    assert len(base64.b64decode(res["merged_zip_base64"])) > 200


def test_cli_84_study_fleet_merge(tmp_path: Path) -> None:
    out_zip = tmp_path / "cli_fleet.zip"
    runner = CliRunner()
    result = runner.invoke(
        cli,
        ["study-fleet-merge", "--sample-demo", "--out-zip", str(out_zip)],
    )
    assert result.exit_code == 0, result.output
    data = json.loads(result.output)
    assert data["ok"] is True
    assert data["correlation"]["verdict_counts"]["ISP_WIDE_CONFIRMED"] == 1
    assert out_zip.exists()


def test_fastapi_route_and_supervised_workbench_section_9() -> None:
    client = TestClient(app)
    resp = client.post(
        "/api/v2/eval/merge-study-fleet",
        json={"mode": "sample_demo", "include_zip_base64": True},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True
    assert "merged_zip_base64" in data
    assert data["correlation"]["verdict_counts"]["LOCAL_HOST_ANOMALY_SUSPECTED"] == 1

    bad = client.post("/api/v2/eval/merge-study-fleet", json={"mode": "merge", "bundles": []})
    assert bad.status_code == 400

    wb = client.get("/supervised")
    assert wb.status_code == 200
    assert "/api/v2/eval/merge-study-fleet" in wb.text
    assert "Study Fleet Merger" in wb.text
