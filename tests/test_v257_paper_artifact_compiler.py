"""
Project KDN v2.57.0 — Automated Paper Artifact Compiler & Provenance Verifier Tests
"""

from __future__ import annotations

import base64
import io
import json
import zipfile
from pathlib import Path

from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import KDNMCPServer, TOOLS_SCHEMA
from kdn.probe.field_study_orchestrator import export_sanitized_study_zip
from kdn.probe.isp_report_comparator import build_sample_multi_isp_bundle, sign_isp_report
from kdn.probe.paper_artifact_compiler import (
    compile_paper_artifacts,
    verify_paper_artifact_zip_bytes,
)


def _make_live_isp_study_zip() -> bytes:
    """Build a valid MANIFEST-signed study ZIP containing live_isp_measurement reports."""
    import copy

    reports = copy.deepcopy(build_sample_multi_isp_bundle())
    signed = []
    for idx, rep in enumerate(reports):
        rep["meta"]["evidence_type"] = "live_isp_measurement"
        rep["meta"]["run_tag"] = f"2026-12-1{idx + 1}T10:00Z"
        signed.append(sign_isp_report(rep))
    zbytes, _ = export_sanitized_study_zip(signed, require_live_evidence=True)
    return zbytes


def test_v257_compile_demo_and_verify_provenance_zip(tmp_path: Path) -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (2, 57, 0)
    out_dir = tmp_path / "paper_out"
    out_zip = tmp_path / "kdn_paper_artifacts.zip"

    res = compile_paper_artifacts(
        mode="sample_demo",
        paper_venue="pets",
        steps_per_phase=20,
        seed=2026,
        out_dir=out_dir,
        out_zip=out_zip,
    )
    assert res["ok"] is True
    assert res["field_evidence_status"] == "demo_or_unverified_only"
    assert res["controlled_drift_evidence_type"] == "controlled_drift_benchmark"
    assert res["paper_venue"] == "pets"
    assert "[PRELIMINARY DEMO ARTIFACT --- NOT LIVE ISP DATA]" in res["artifacts"]["evaluation_section.tex"]
    assert "PRELIMINARY DEMO ARTIFACT (NOT LIVE ISP DATA)" in res["artifacts"]["evaluation_summary.md"]
    assert r"\section{Empirical Evaluation}" in res["artifacts"]["evaluation_section.tex"]
    assert r"\begin{tikzpicture}" in res["artifacts"]["longitudinal_timeline.tex"]
    assert (out_dir / "PROVENANCE.json").exists()
    assert out_zip.exists()

    # Verify untampered paper artifact ZIP passes cryptographic provenance check
    zip_bytes = out_zip.read_bytes()
    v_ok = verify_paper_artifact_zip_bytes(zip_bytes)
    assert v_ok["ok"] is True
    assert v_ok["verified"] is True
    assert v_ok["field_evidence_status"] == "demo_or_unverified_only"
    assert "evaluation_section.tex" in v_ok["verified_files"]

    # Tamper with evaluation_section.tex inside ZIP and ensure verifier rejects it
    tampered_buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zin, zipfile.ZipFile(
        tampered_buf, "w", compression=zipfile.ZIP_DEFLATED
    ) as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename == "evaluation_section.tex":
                data += b"\n% TAMPERED LINE\n"
            zout.writestr(item, data)

    v_bad = verify_paper_artifact_zip_bytes(tampered_buf.getvalue())
    assert v_bad["ok"] is False
    assert v_bad["verified"] is False
    assert any("sha256 mismatch" in e for e in v_bad["errors"])


def test_v257_compile_verified_live_isp_bundle_and_reject_tamper() -> None:
    live_zip = _make_live_isp_study_zip()
    res = compile_paper_artifacts(
        mode="compile",
        zip_blobs=[("live_iran_isps_day1.zip", live_zip)],
        require_live_evidence=True,
        paper_venue="usenix",
        steps_per_phase=20,
    )
    assert res["ok"] is True
    assert res["field_evidence_status"] == "verified_live_isp"
    assert "[PRELIMINARY DEMO ARTIFACT" not in res["artifacts"]["evaluation_section.tex"]
    assert "live\\_iran\\_isps\\_day1.zip" in res["artifacts"]["evaluation_section.tex"]

    # Tamper with a report inside the study ZIP -> strict live compiler must reject
    tampered_buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(live_zip), "r") as zin, zipfile.ZipFile(
        tampered_buf, "w", compression=zipfile.ZIP_DEFLATED
    ) as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename.endswith(".json") and item.filename != "MANIFEST.json":
                data = data.replace(b"live_isp_measurement", b"tampered_measurement")
            zout.writestr(item, data)

    bad_res = compile_paper_artifacts(
        mode="compile",
        zip_blobs=[("tampered_study.zip", tampered_buf.getvalue())],
        require_live_evidence=True,
        steps_per_phase=20,
    )
    assert bad_res["ok"] is False
    assert bad_res["field_evidence_status"] == "demo_or_unverified_only"


def test_v257_mcp_cli_and_fastapi_routes(tmp_path: Path) -> None:
    import asyncio

    # 1. MCP Tool #77
    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_paper_artifact_compiler" in tool_names
    assert len(tool_names) >= 77

    mcp = KDNMCPServer()
    mcp_res = asyncio.run(
        mcp.dispatch_tool(
            "kdn_paper_artifact_compiler",
            {"mode": "sample_demo", "paper_venue": "foci", "steps_per_phase": 15, "target_os": "android-root"},
        )
    )
    assert mcp_res["ok"] is True
    assert mcp_res["os_plan"]["target_os"] == "android-root"
    assert "evaluation_section.tex" in mcp_res["artifacts"]

    # 2. CLI Subcommand #81 (`kdn paper-build`)
    runner = CliRunner()
    out_zip = tmp_path / "cli_paper.zip"
    cli_res = runner.invoke(
        cli,
        [
            "paper-build",
            "--mode",
            "sample_demo",
            "--venue",
            "foci",
            "--steps-per-phase",
            "15",
            "--out-zip",
            str(out_zip),
            "--target-os",
            "windows",
        ],
    )
    assert cli_res.exit_code == 0, cli_res.output
    parsed = json.loads(cli_res.output)
    assert parsed["ok"] is True
    assert parsed["os_plan"]["target_os"] == "windows"
    assert out_zip.exists()

    # 3. FastAPI route + /supervised Section 6 UI
    client = TestClient(app)
    r_api = client.post(
        "/api/v2/eval/compile-paper",
        json={"mode": "sample_demo", "paper_venue": "pets", "steps_per_phase": 15, "include_zip_base64": True},
    )
    assert r_api.status_code == 200
    body = r_api.json()
    assert body["ok"] is True
    assert body["paper_zip_base64"]
    decoded_zip = base64.b64decode(body["paper_zip_base64"])
    assert verify_paper_artifact_zip_bytes(decoded_zip)["verified"] is True

    r_ui = client.get("/supervised")
    assert r_ui.status_code == 200
    assert "6. Automated Paper Artifact Compiler" in r_ui.text
    assert "/api/v2/eval/compile-paper" in r_ui.text
