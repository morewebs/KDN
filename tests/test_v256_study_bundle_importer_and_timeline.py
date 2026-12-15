"""
Tests for Project KDN v2.56.0:
  - Multi-ISP Study ZIP Bundle Importer & Cryptographic MANIFEST.json SHA-256 Verifier
  - Tampered ZIP entry rejection + deduplication across merged bundles
  - Longitudinal Censorship Drift Timeline + Regime Transition Detection
  - TikZ/PGFPlots LaTeX figure & dark-ops SVG synthesis
  - MCP tool #76 (`kdn_study_bundle_importer`), CLI subcommand #80 (`kdn study-import`),
    FastAPI route (`POST /api/v2/eval/import-study-zip`), and `/supervised` Section 5 UI.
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

from kdn import __version__
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import KDNMCPServer, TOOLS_SCHEMA
from kdn.probe.field_study_orchestrator import export_sanitized_study_zip
from kdn.probe.isp_report_comparator import build_sample_multi_isp_bundle, sign_isp_report
from kdn.probe.study_bundle_importer import (
    build_sample_longitudinal_zip_bytes,
    import_study_zip_bytes,
    import_study_zip_paths,
    merge_study_zip_bundles,
)


def _tamper_zip_report(zip_bytes: bytes) -> bytes:
    """Mutate a report file inside an exported ZIP without updating MANIFEST.json."""
    out = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zin, zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zout:
        for info in zin.infolist():
            data = zin.read(info.filename)
            if info.filename.startswith("reports/") and info.filename.endswith(".json"):
                data = data + b"\n "
            zout.writestr(info, data)
    return out.getvalue()


def test_study_zip_importer_manifest_verification_tamper_and_dedup(tmp_path: Path) -> None:
    zdemo, _ = build_sample_longitudinal_zip_bytes()

    # Strict mode rejects loopback_demo reports even when MANIFEST.json is valid
    strict = import_study_zip_bytes(zdemo, require_live_evidence=True)
    assert strict["manifest_verified"] is True
    assert len(strict["accepted_reports"]) == 0
    assert len(strict["rejected"]) == 6
    assert all("non_live_evidence" in r["reason"] for r in strict["rejected"])

    # Tampered ZIP entry fails MANIFEST.json SHA-256 verification
    tampered = _tamper_zip_report(zdemo)
    t_res = import_study_zip_bytes(tampered, require_live_evidence=False)
    assert t_res["manifest_verified"] is False
    assert any("manifest_sha256_mismatch" in e for e in t_res["manifest_errors"])
    assert len(t_res["accepted_reports"]) == 0

    # Merging the same bundle twice deduplicates by report_sha256 & detects regime transitions
    merged = merge_study_zip_bundles([("day1.zip", zdemo), ("day1_copy.zip", zdemo)], require_live_evidence=False)
    assert merged["ok"] is True
    assert merged["verified_unique_reports"] == 6
    assert merged["duplicates_skipped"] == 6
    assert merged["timeline"]["total_snapshots"] == 6
    assert len(merged["timeline"]["unique_isps"]) == 3
    assert len(merged["timeline"]["regime_transitions"]) == 3
    assert "\\begin{tikzpicture}" in merged["tikz_pgfplots"]
    assert "<svg " in merged["timeline_svg"]

    # Verify live_isp_measurement ZIP path import
    sample = build_sample_multi_isp_bundle()
    live_reps = []
    for rep in sample[:2]:
        clone = {k: v for k, v in rep.items() if k != "report_sha256"}
        clone["meta"] = dict(clone["meta"], evidence_type="live_isp_measurement")
        live_reps.append(sign_isp_report(clone))
    live_zip = tmp_path / "live_bundle.zip"
    export_sanitized_study_zip(live_reps, out_zip_path=live_zip, require_live_evidence=True)
    p_res = import_study_zip_paths([live_zip], require_live_evidence=True)
    assert p_res["ok"] is True
    assert p_res["verified_unique_reports"] == 2


@pytest.mark.asyncio
async def test_v256_mcp_integration() -> None:
    names = {t["name"] for t in TOOLS_SCHEMA}
    assert "kdn_study_bundle_importer" in names
    assert len(TOOLS_SCHEMA) >= 76

    server = KDNMCPServer()
    res = await server.dispatch_tool(
        "kdn_study_bundle_importer",
        {"mode": "sample_demo", "target_os": "android-root"},
    )
    assert res["ok"] is True
    assert res["verified_unique_reports"] == 6
    assert res["os_plan"]["selected_os"] == "android-root"
    assert "\\begin{axis}" in res["tikz_pgfplots"]


def test_v256_cli_and_fastapi_integration(tmp_path: Path) -> None:
    runner = CliRunner()
    tikz_out = tmp_path / "drift_fig.tex"
    cli_res = runner.invoke(
        cli,
        ["study-import", "--mode", "sample_demo", "--out-tikz", str(tikz_out), "--target-os", "windows"],
    )
    assert cli_res.exit_code == 0, cli_res.output
    parsed = json.loads(cli_res.output)
    assert parsed["ok"] is True
    assert parsed["verified_unique_reports"] == 6
    assert tikz_out.exists()
    assert "\\begin{tikzpicture}" in tikz_out.read_text(encoding="utf-8")

    client = TestClient(app)
    r_demo = client.post("/api/v2/eval/import-study-zip", json={"mode": "sample_demo", "target_os": "linux"})
    assert r_demo.status_code == 200
    ddata = r_demo.json()
    assert ddata["ok"] is True
    assert ddata["verified_unique_reports"] == 6

    zbytes, _ = build_sample_longitudinal_zip_bytes()
    b64 = base64.b64encode(zbytes).decode("ascii")
    r_b64 = client.post(
        "/api/v2/eval/import-study-zip",
        json={"zip_base64": b64, "filename": "demo.zip", "require_live_evidence": False},
    )
    assert r_b64.status_code == 200
    assert r_b64.json()["verified_unique_reports"] == 6

    r_page = client.get("/supervised")
    assert r_page.status_code == 200
    assert "import-study-zip" in r_page.text
    assert f"v{__version__}" in r_page.text
