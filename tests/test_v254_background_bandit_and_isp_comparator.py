"""
Project KDN v2.54.0 — End-to-End Tests for Background Bandit Auto-Scheduling
in `SupervisedRuntimeLauncher` & Offline Multi-ISP Field Report Comparator
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import KDNMCPServer, TOOLS_SCHEMA
from kdn.probe.isp_report_comparator import (
    build_sample_multi_isp_bundle,
    compare_isp_reports,
    compare_isp_reports_dir,
    sign_isp_report,
)
from kdn.router.supervised_launcher import (
    SupervisedRuntimeProfile,
    run_supervised_bandit_background_selftest,
)


@pytest.mark.asyncio
async def test_supervised_launcher_background_bandit_auto_reorders_on_drift() -> None:
    res = await run_supervised_bandit_background_selftest(
        payload_bytes=4096,
        target_os="linux",
        bandit_algorithm="discounted_ucb",
        bandit_interval_sec=0.05,
    )
    assert res["ok"] is True
    assert res["passed"] is True
    assert res["socks5_sha256_ok"] is True
    assert res["final_priority_order"][0] == "ep-singbox-backup"
    assert res["bandit_status"]["enabled"] is True
    assert res["bandit_status"]["ticks"] >= 1
    assert res["bandit_status"]["total_drift_shocks"] >= 1
    assert res["bandit_status"]["total_reorders"] >= 1


def test_multi_isp_report_comparator_integrity_and_provenance(tmp_path: Path) -> None:
    bundle = build_sample_multi_isp_bundle()

    # Strict mode rejects loopback_demo reports (honest provenance enforcement)
    strict_res = compare_isp_reports(bundle, require_live_evidence=True)
    assert strict_res["verified_count"] == 0
    assert strict_res["rejected_count"] == 3
    assert all("non_live_evidence" in r["reason"] for r in strict_res["rejected"])

    # Demo mode accepts signed loopback_demo reports and computes empirical policy replay
    demo_res = compare_isp_reports(bundle, require_live_evidence=False)
    assert demo_res["verified_count"] == 3
    assert demo_res["rejected_count"] == 0
    assert demo_res["policy_evaluation"]["available"] is True
    assert "\\begin{table*}[t]" in demo_res["latex_table"]
    assert "MCI-AS197207" in demo_res["markdown_table"]

    # Directory loading with one valid live report and one tampered SHA-256 report
    live_rep = dict(bundle[0])
    live_rep["meta"] = dict(live_rep["meta"], evidence_type="live_isp_measurement")
    live_signed = sign_isp_report(live_rep)

    tampered = dict(live_signed)
    tampered["summary"] = dict(tampered["summary"], tls_rst_hits=999)  # breaks report_sha256

    (tmp_path / "kdn_isp_report_mci.json").write_text(json.dumps(live_signed), encoding="utf-8")
    (tmp_path / "kdn_isp_report_tampered.json").write_text(json.dumps(tampered), encoding="utf-8")

    dir_res = compare_isp_reports_dir(tmp_path, require_live_evidence=True)
    assert dir_res["verified_count"] == 1
    assert dir_res["rejected_count"] == 1
    assert dir_res["rejected"][0]["reason"] == "sha256_mismatch"


@pytest.mark.asyncio
async def test_v254_mcp_and_cli_integration() -> None:
    names = {t["name"] for t in TOOLS_SCHEMA}
    assert "kdn_compare_isp_reports" in names
    assert len(TOOLS_SCHEMA) >= 74

    server = KDNMCPServer()
    res = await server.dispatch_tool(
        "kdn_compare_isp_reports",
        {"mode": "sample_demo", "target_os": "android-root"},
    )
    assert res["ok"] is True
    assert res["verified_count"] == 3
    assert res["os_plan"]["selected_os"] == "android-root"

    runner = CliRunner()
    cli_res = runner.invoke(cli, ["compare-isp-reports", "--mode", "sample_demo", "--target-os", "windows"])
    assert cli_res.exit_code == 0, cli_res.output
    parsed = json.loads(cli_res.output)
    assert parsed["ok"] is True
    assert parsed["verified_count"] == 3

    # Also verify kdn up-supervised --mode plan --enable-bandit
    up_res = runner.invoke(
        cli,
        ["up-supervised", "--mode", "plan", "--enable-bandit", "--bandit-interval", "5.0", "--target-os", "linux"],
    )
    assert up_res.exit_code == 0, up_res.output
    up_parsed = json.loads(up_res.output)
    assert up_parsed["profile"]["enable_bandit"] is True
    assert up_parsed["profile"]["bandit_interval_sec"] == 5.0


def test_v254_fastapi_comparator_bg_bandit_and_workbench() -> None:
    client = TestClient(app)

    r_demo = client.post(
        "/api/v2/eval/compare-isp-reports",
        json={"mode": "sample_demo", "target_os": "linux"},
    )
    assert r_demo.status_code == 200
    ddata = r_demo.json()
    assert ddata["ok"] is True
    assert ddata["verified_count"] == 3
    assert "\\begin{table*}[t]" in ddata["latex_table"]

    r_bg = client.post(
        "/api/v2/runtime/supervised-bandit-selftest",
        json={"payload_bytes": 2048, "algorithm": "discounted_ucb", "bandit_interval_sec": 0.05},
    )
    assert r_bg.status_code == 200
    bdata = r_bg.json()
    assert bdata["ok"] is True
    assert bdata["passed"] is True

    r_page = client.get("/supervised")
    assert r_page.status_code == 200
    assert "compare-isp-reports" in r_page.text
    assert f"v{__version__}" in r_page.text
