"""
Tests for Project KDN v2.55.0:
  - Unified Multi-ISP Field-Study Runner Orchestrator (`kdn.probe.field_study_orchestrator`)
  - Strict PII leak auditor (private IPv4 vs. allowed public sinkholes, MAC, home path, tokens)
  - Honest loopback self-test (`evidence_type == "loopback_demo"`, SHA-256 verified)
  - Deterministic Sanitized ZIP Study Bundle Exporter (`MANIFEST.json`, `.tex`, `.md`, JSON reports)
  - MCP tool #75 (`kdn_field_study_runner`), CLI subcommand #79 (`kdn field-study`),
    FastAPI routes (`/api/v2/eval/field-study-run`, `/api/v2/eval/export-study-bundle`),
    and `/supervised` Workbench UI controls.
"""

from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import KDNMCPServer, TOOLS_SCHEMA
from kdn.probe.field_study_orchestrator import (
    audit_report_pii,
    build_field_study_os_plan,
    export_sanitized_study_zip,
    run_field_study_selftest,
)
from kdn.probe.isp_report_comparator import (
    build_isp_comparator_os_plan,
    build_sample_multi_isp_bundle,
    sign_isp_report,
)


def test_pii_auditor_allows_public_sinkholes_and_flags_leaks() -> None:
    clean_report = {
        "meta": {"isp_label": "MCI-AS197207", "evidence_type": "live_isp_measurement"},
        "dns_probes": [{"answers": ["10.10.34.34", "10.10.34.35", "93.184.216.34"]}],
    }
    res_clean = audit_report_pii(clean_report)
    assert res_clean["clean"] is True
    assert res_clean["finding_count"] == 0

    leaky_report = {
        "meta": {"isp_label": "MCI-AS197207", "note": "ran from /home/alice/kdn on 192.168.1.42"},
        "extra": {"mac": "aa:bb:cc:dd:ee:ff", "auth": "Bearer supersecrettoken12345"},
    }
    res_leak = audit_report_pii(leaky_report)
    assert res_leak["clean"] is False
    cats = {f["category"] for f in res_leak["findings"]}
    assert {"private_ipv4", "mac_address", "home_path", "credential_or_token"}.issubset(cats)


@pytest.mark.asyncio
async def test_field_study_selftest_and_zip_bundle_determinism(tmp_path: Path) -> None:
    res = await run_field_study_selftest(
        isp_label="loopback-lab",
        run_tag="ci-v255",
        out_dir=tmp_path,
        target_os="android-root",
    )
    assert res["ok"] is True
    assert res["passed"] is True
    assert res["evidence_type"] == "loopback_demo"
    assert res["sha256_verified"] is True
    assert res["pii_audit"]["clean"] is True
    assert res["comparison"]["verified_count"] == 1
    assert res["os_plan"]["selected_os"] == "android-root"
    assert "run_isp_study.py" in res["os_plan"]["plan"]["run_live_cmd"]
    assert res["written_path"] and Path(res["written_path"]).exists()

    # Verify comparator OS plan also references the exact run_isp_study.py filename
    comp_plan = build_isp_comparator_os_plan("windows")
    assert "run_isp_study.py" in comp_plan["plan"]["collect_cmd"]

    # Build 2 live-tagged clean reports + 1 leaky report + 1 loopback report
    sample = build_sample_multi_isp_bundle()
    live_reports = []
    for rep in sample[:2]:
        clone = {k: v for k, v in rep.items() if k != "report_sha256"}
        clone["meta"] = dict(clone["meta"], evidence_type="live_isp_measurement")
        live_reports.append(sign_isp_report(clone))

    leaky = {k: v for k, v in sample[2].items() if k != "report_sha256"}
    leaky["meta"] = dict(leaky["meta"], evidence_type="live_isp_measurement", debug="192.168.0.15")
    leaky_signed = sign_isp_report(leaky)

    all_inputs = live_reports + [leaky_signed, sample[0]]
    out_zip = tmp_path / "study_bundle.zip"
    z1, s1 = export_sanitized_study_zip(all_inputs, out_zip_path=out_zip, require_live_evidence=True)
    z2, s2 = export_sanitized_study_zip(all_inputs, require_live_evidence=True)

    assert s1["ok"] is True
    assert s1["verified_count"] == 2
    assert s1["rejected_count"] == 2
    reasons = [r["reason"] for r in s1["rejected"]]
    assert any("pii_leak_detected" in r for r in reasons)
    assert any("non_live_evidence" in r for r in reasons)
    assert s1["bundle_sha256"] == s2["bundle_sha256"]
    assert z1 == z2
    assert out_zip.exists()

    with zipfile.ZipFile(io.BytesIO(z1), "r") as zf:
        names = set(zf.namelist())
        assert "MANIFEST.json" in names
        assert "isp_summary_table.tex" in names
        assert "aggregated_study.md" in names
        manifest = json.loads(zf.read("MANIFEST.json").decode("utf-8"))
        assert manifest["pii_audited"] is True
        assert manifest["verified_count"] == 2


@pytest.mark.asyncio
async def test_v255_mcp_and_cli_integration(tmp_path: Path) -> None:
    names = {t["name"] for t in TOOLS_SCHEMA}
    assert "kdn_field_study_runner" in names
    assert len(TOOLS_SCHEMA) >= 75

    server = KDNMCPServer()
    res_plan = await server.dispatch_tool(
        "kdn_field_study_runner",
        {"mode": "plan", "isp_label": "MCI-AS197207", "target_os": "windows"},
    )
    assert res_plan["ok"] is True
    assert res_plan["os_plan"]["selected_os"] == "windows"

    res_bundle = await server.dispatch_tool(
        "kdn_field_study_runner",
        {"mode": "export_bundle", "out_zip_path": str(tmp_path / "mcp_bundle.zip")},
    )
    assert res_bundle["ok"] is True
    assert res_bundle["verified_count"] == 3
    assert (tmp_path / "mcp_bundle.zip").exists()


def test_v255_cli_integration(tmp_path: Path) -> None:
    runner = CliRunner()
    cli_self = runner.invoke(cli, ["field-study", "--mode", "selftest", "--target-os", "linux"])
    assert cli_self.exit_code == 0, cli_self.output
    parsed_self = json.loads(cli_self.output)
    assert parsed_self["passed"] is True
    assert parsed_self["evidence_type"] == "loopback_demo"

    cli_zip = runner.invoke(
        cli,
        ["field-study", "--mode", "export_bundle", "--out-zip", str(tmp_path / "cli_bundle.zip")],
    )
    assert cli_zip.exit_code == 0, cli_zip.output
    parsed_zip = json.loads(cli_zip.output)
    assert parsed_zip["verified_count"] == 3
    assert (tmp_path / "cli_bundle.zip").exists()


def test_v255_fastapi_routes_and_workbench() -> None:
    client = TestClient(app)

    r_self = client.post(
        "/api/v2/eval/field-study-run",
        json={"mode": "selftest", "isp_label": "workbench-loopback", "target_os": "linux"},
    )
    assert r_self.status_code == 200
    sdata = r_self.json()
    assert sdata["passed"] is True
    assert sdata["pii_audit"]["clean"] is True

    r_zip = client.post(
        "/api/v2/eval/export-study-bundle",
        json={"mode": "sample_demo", "format": "zip"},
    )
    assert r_zip.status_code == 200
    assert r_zip.headers["content-type"] == "application/zip"
    assert len(r_zip.headers["x-kdn-bundle-sha256"]) == 64
    with zipfile.ZipFile(io.BytesIO(r_zip.content), "r") as zf:
        assert "MANIFEST.json" in zf.namelist()
        assert "isp_summary_table.tex" in zf.namelist()

    r_page = client.get("/supervised")
    assert r_page.status_code == 200
    assert "field-study-run" in r_page.text
    assert "export-study-bundle" in r_page.text
    assert f"v{__version__}" in r_page.text
