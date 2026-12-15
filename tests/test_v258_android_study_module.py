"""
Project KDN v2.58.0 — Rooted Android Magisk/KernelSU Unattended Field-Study
Collector Module Tests
"""

from __future__ import annotations

import asyncio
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
from kdn.platforms.android_study_module import (
    AndroidStudyModuleConfig,
    REQUIRED_STUDY_MODULE_ENTRIES,
    audit_study_module_scripts_pii,
    build_android_study_module_zip,
    verify_android_study_module_zip_bytes,
)


def test_v258_build_verify_and_tamper_rejection(tmp_path: Path) -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (2, 58, 0)
    out_zip = tmp_path / "kdn-field-study-magisk.zip"
    res = build_android_study_module_zip(
        AndroidStudyModuleConfig(
            isp_label="auto",
            interval_sec=1800,
            min_battery_pct=30,
            only_on_cellular=True,
        ),
        out_zip_path=out_zip,
    )
    assert res["ok"] is True
    assert res["script_pii_audit"]["clean"] is True
    assert res["verification"]["verified"] is True
    assert out_zip.exists()

    raw = out_zip.read_bytes()
    with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
        names = set(zf.namelist())
        for req in REQUIRED_STUDY_MODULE_ENTRIES:
            assert req in names
        collector = zf.read("collect_snapshot.sh").decode("utf-8")
        assert "43211) ISP_TAG=\"ir-mci\"" in collector
        assert "43235) ISP_TAG=\"ir-irancell\"" in collector
        assert "\r\n" not in collector

    # Tamper with service.sh -> verifier must reject SHA-256 mismatch
    tampered_buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(raw), "r") as zin, zipfile.ZipFile(
        tampered_buf, "w", compression=zipfile.ZIP_DEFLATED
    ) as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename == "service.sh":
                data += b"\n# TAMPERED\n"
            zout.writestr(item, data)

    v_bad = verify_android_study_module_zip_bytes(tampered_buf.getvalue())
    assert v_bad["ok"] is False
    assert any("sha256 mismatch" in e for e in v_bad["errors"])

    # PII audit must flag forbidden hardware/subscriber ID reads
    pii_bad = audit_study_module_scripts_pii({"evil.sh": "getprop ro.serialno && getprop gsm.sim.imsi"})
    assert pii_bad["clean"] is False
    cats = {f["category"] for f in pii_bad["findings"]}
    assert "serialno" in cats and "imsi" in cats


def test_v258_mcp_cli_and_fastapi_workbench(tmp_path: Path) -> None:
    # 1. MCP Tool #78
    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_android_study_module" in tool_names
    assert len(tool_names) >= 78

    mcp = KDNMCPServer()
    mcp_res = asyncio.run(
        mcp.dispatch_tool(
            "kdn_android_study_module",
            {"isp_label": "ir-mci", "interval_sec": 3600, "target_os": "windows"},
        )
    )
    assert mcp_res["ok"] is True
    assert mcp_res["os_plan"]["target_os"] == "windows"
    assert mcp_res["verification"]["verified"] is True

    # 2. CLI Subcommand #82
    runner = CliRunner()
    cli_zip = tmp_path / "cli_study_magisk.zip"
    cli_res = runner.invoke(
        cli,
        [
            "android-study-module",
            "--isp-label",
            "auto",
            "--interval-sec",
            "1800",
            "--only-on-cellular",
            "--out-zip",
            str(cli_zip),
            "--target-os",
            "android-root",
        ],
    )
    assert cli_res.exit_code == 0, cli_res.output
    parsed = json.loads(cli_res.output)
    assert parsed["ok"] is True
    assert cli_zip.exists()

    # 3. FastAPI endpoint + /supervised Section 7 UI
    client = TestClient(app)
    r_api = client.post(
        "/api/v2/platforms/android-study-module",
        json={"isp_label": "auto", "interval_sec": 3600, "include_zip_base64": True},
    )
    assert r_api.status_code == 200
    body = r_api.json()
    assert body["ok"] is True
    assert body["module_zip_base64"]
    decoded = base64.b64decode(body["module_zip_base64"])
    assert verify_android_study_module_zip_bytes(decoded)["verified"] is True

    r_ui = client.get("/supervised")
    assert r_ui.status_code == 200
    assert "7. Rooted Android Magisk/KernelSU Field-Study Collector" in r_ui.text
    assert "/api/v2/platforms/android-study-module" in r_ui.text
