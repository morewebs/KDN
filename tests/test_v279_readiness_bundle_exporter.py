"""
Project KDN v2.79.0 — Tests for Offline Pre-Blackout Deployment Bundle & Signed
Readiness Attestation Exporter (`tests/test_v279_readiness_bundle_exporter.py`)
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
from kdn.probe.readiness_bundle_exporter import (
    BUNDLE_SCHEMA_VERSION,
    SUPPORTED_TARGET_OS,
    export_readiness_bundle,
    export_readiness_bundle_async,
    verify_readiness_bundle,
)


def test_v279_version_and_constants() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (2, 79, 0)
    assert BUNDLE_SCHEMA_VERSION == "2.79.0"
    assert SUPPORTED_TARGET_OS == ("windows", "linux", "android-root")


def test_v279_export_all_three_os_bundles_and_determinism() -> None:
    r_lin_1 = asyncio.run(
        export_readiness_bundle_async(
            target_os="linux",
            signing_key="test-key-alpha",
            include_zip_base64=True,
        )
    )
    r_lin_2 = asyncio.run(
        export_readiness_bundle_async(
            target_os="linux",
            signing_key="test-key-alpha",
            include_zip_base64=True,
        )
    )
    assert r_lin_1["ok"] is True
    assert r_lin_1["readiness_verdict"] == "GO_BLACKOUT_READY"
    assert r_lin_1["self_verification"]["valid"] is True
    assert len(r_lin_1["rollup_sha256"]) == 64
    assert len(r_lin_1["attestation_hmac_sha256"]) == 64
    assert r_lin_1["master_readiness_score"] == r_lin_2["master_readiness_score"] == 100.0
    assert r_lin_1["bundled_files"] == r_lin_2["bundled_files"]
    assert len(r_lin_1["bundle_zip_sha256"]) == 64
    assert "os/linux/deploy_linux_nftables.sh" in r_lin_1["bundled_files"]

    r_win = export_readiness_bundle(target_os="windows", signing_key="test-key-alpha")
    assert r_win["ok"] is True
    assert r_win["self_verification"]["valid"] is True
    assert "os/windows/apply_windivert.ps1" in r_win["bundled_files"]

    r_and = export_readiness_bundle(target_os="android-root", signing_key="test-key-alpha")
    assert r_and["ok"] is True
    assert r_and["self_verification"]["valid"] is True
    assert "os/android-root/kdn-magisk-module.zip" in r_and["bundled_files"]


def test_v279_verifier_detects_tampering_wrong_key_and_non_go_gate() -> None:
    exp = export_readiness_bundle(
        target_os="linux",
        signing_key="secret-kdn-key",
        include_zip_base64=True,
    )
    raw_zip = base64.b64decode(exp["bundle_zip_base64"])

    # 1. Valid verification
    ok_v = verify_readiness_bundle(raw_zip, signing_key="secret-kdn-key", require_go_verdict=True)
    assert ok_v["valid"] is True
    assert ok_v["signature_valid"] is True
    assert ok_v["verdict_gate_passed"] is True

    # 2. Wrong signing key rejected
    bad_key_v = verify_readiness_bundle(raw_zip, signing_key="wrong-key", require_go_verdict=True)
    assert bad_key_v["valid"] is False
    assert bad_key_v["signature_valid"] is False

    # 3. Tampered member inside ZIP rejected
    buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(raw_zip), "r") as zin, zipfile.ZipFile(buf, "w") as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename == "READINESS_CHECKLIST.md":
                data += b"\nTAMPERED_LINE\n"
            zout.writestr(item, data)
    tampered_v = verify_readiness_bundle(buf.getvalue(), signing_key="secret-kdn-key", require_go_verdict=True)
    assert tampered_v["valid"] is False
    assert "READINESS_CHECKLIST.md" in tampered_v["tampered_files"]

    # 4. require_go_verdict=True blocks non-GO export
    blocked = export_readiness_bundle(
        target_os="freebsd-unsupported",
        require_go_verdict=True,
    )
    assert blocked["ok"] is False
    assert "blocked_reason" in blocked


def test_v279_disk_write_and_roundtrip_verification(tmp_path: Path) -> None:
    out_zip = tmp_path / "bundle_win.zip"
    res = export_readiness_bundle(
        target_os="windows",
        signing_key="disk-key",
        output_zip_path=str(out_zip),
    )
    assert res["ok"] is True
    assert out_zip.exists()
    verif = verify_readiness_bundle(out_zip.read_bytes(), signing_key="disk-key", require_go_verdict=True)
    assert verif["valid"] is True
    assert verif["target_os"] == "windows"


def test_v279_mcp_tool_99_registered_and_dispatchable() -> None:
    names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_export_readiness_bundle" in names
    assert len(TOOLS_SCHEMA) >= 99

    srv = KDNMCPServer()
    exp = asyncio.run(
        srv.dispatch_tool(
            "kdn_export_readiness_bundle",
            {"mode": "export", "target_os": "linux", "include_zip_base64": True},
        )
    )
    assert exp["ok"] is True
    assert exp["self_verification"]["valid"] is True

    verif = asyncio.run(
        srv.dispatch_tool(
            "kdn_export_readiness_bundle",
            {"mode": "verify", "bundle_zip_base64": exp["bundle_zip_base64"]},
        )
    )
    assert verif["valid"] is True


def test_v279_cli_subcommand_103_export_and_verify(tmp_path: Path) -> None:
    runner = CliRunner()
    out_zip = tmp_path / "cli_bundle.zip"

    r_exp = runner.invoke(
        cli,
        [
            "export-readiness-bundle",
            "--target-os",
            "android-root",
            "--out-zip",
            str(out_zip),
            "--signing-key",
            "cli-secret",
        ],
    )
    assert r_exp.exit_code == 0, r_exp.output
    data = json.loads(r_exp.output)
    assert data["ok"] is True
    assert out_zip.exists()

    r_ver = runner.invoke(
        cli,
        [
            "export-readiness-bundle",
            "--verify-zip",
            str(out_zip),
            "--signing-key",
            "cli-secret",
            "--require-go",
        ],
    )
    assert r_ver.exit_code == 0, r_ver.output
    vdata = json.loads(r_ver.output)
    assert vdata["valid"] is True


def test_v279_fastapi_routes_and_workbench_section_28() -> None:
    client = TestClient(app)
    r_exp = client.post(
        "/api/v2/eval/export-readiness-bundle",
        json={"target_os": "linux", "signing_key": "api-secret", "include_zip_base64": True},
    )
    assert r_exp.status_code == 200
    body = r_exp.json()
    assert body["ok"] is True
    assert body["self_verification"]["valid"] is True

    r_ver = client.post(
        "/api/v2/eval/verify-readiness-bundle",
        json={
            "bundle_zip_base64": body["bundle_zip_base64"],
            "signing_key": "api-secret",
            "require_go_verdict": True,
        },
    )
    assert r_ver.status_code == 200
    assert r_ver.json()["valid"] is True

    wb = client.get("/supervised")
    assert wb.status_code == 200
    assert "sec-readiness-bundle-exporter" in wb.text
    assert "runReadinessBundleExport" in wb.text
