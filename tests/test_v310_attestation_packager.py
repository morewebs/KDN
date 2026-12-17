"""Tests for Project KDN v3.1.0 — Ed25519-Signed Grand Readiness Attestation & Supply-Chain Anti-Trojan Packager."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import KDNMCPServer, TOOLS_SCHEMA
from kdn.probe.v310_attestation_packager import (
    build_and_verify_v310_attestation_bundle,
    derive_ed25519_keypair,
    verify_v310_attestation_bundle_bytes,
)


def test_v310_version_bumped() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (3, 1, 0)


def test_v310_ed25519_pack_and_verify_linux(tmp_path: Path) -> None:
    out_zip = tmp_path / "kdn-v310-linux.zip"
    res = build_and_verify_v310_attestation_bundle(
        profile="iran-nin-tiered-failover",
        target_os="linux",
        out_zip_path=str(out_zip),
        run_tamper_selftest=True,
    )
    assert res["version"] == __version__
    assert res["overall_passed"] is True
    assert res["offline_verification"]["verified"] is True
    assert res["offline_verification"]["signature_valid"] is True
    assert res["supply_chain_hygiene"]["passed"] is True
    assert res["tamper_gate_passed"] is True
    assert res["tamper_selftest"]["trojan_downgrade_rejected"] is True
    assert res["tamper_selftest"]["wrong_operator_pubkey_rejected"] is True
    assert out_zip.exists()

    # Re-verify written bytes directly with public key only
    re_ver = verify_v310_attestation_bundle_bytes(
        out_zip.read_bytes(),
        expected_pubkey_hex=res["ed25519_pubkey_hex"],
    )
    assert re_ver["verified"] is True
    assert re_ver["verified_file_count"] == len(res["attested_files"])


def test_v310_android_root_bundle_and_su_script(tmp_path: Path) -> None:
    out_zip = tmp_path / "kdn-v310-android.zip"
    res = build_and_verify_v310_attestation_bundle(
        profile="total-blackout-survival-stack",
        target_os="android-root",
        out_zip_path=str(out_zip),
    )
    assert res["overall_passed"] is True
    assert "os/android-root/deploy_v310_android_su.sh" in res["attested_files"]


def test_v310_windows_bundle_and_ps1_script(tmp_path: Path) -> None:
    out_zip = tmp_path / "kdn-v310-windows.zip"
    res = build_and_verify_v310_attestation_bundle(
        profile="enterprise-multi-carrier-go-nogo",
        target_os="windows",
        out_zip_path=str(out_zip),
    )
    assert res["overall_passed"] is True
    assert "os/windows/deploy_v310_windows.ps1" in res["attested_files"]


def test_v310_invalid_inputs_and_corrupt_zip() -> None:
    with pytest.raises(ValueError, match="Unsupported target_os"):
        build_and_verify_v310_attestation_bundle(target_os="macos")
    with pytest.raises(ValueError, match="Unsupported profile"):
        build_and_verify_v310_attestation_bundle(profile="bad-profile")

    _, pub_hex = derive_ed25519_keypair()
    bad = verify_v310_attestation_bundle_bytes(b"not-a-zip", expected_pubkey_hex=pub_hex)
    assert bad["verified"] is False
    assert bad["errors"]


def test_v310_fastapi_route_and_supervised_section_50() -> None:
    client = TestClient(app)
    resp = client.post(
        "/api/v2/eval/v310-attestation-pack",
        json={"profile": "iran-nin-tiered-failover", "target_os": "linux"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["overall_passed"] is True
    assert data["tamper_gate_passed"] is True

    html = client.get("/supervised").text
    assert 'id="sec-v310-attestation-packager"' in html
    assert "runV310AttestationPack()" in html
    assert "/api/v2/eval/v310-attestation-pack" in html


def test_v310_mcp_tool_121_and_cli_125(tmp_path: Path) -> None:
    names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_v310_attestation_pack" in names
    assert len(names) >= 121

    server = KDNMCPServer()
    mcp_res = asyncio.run(
        server.dispatch_tool(
            "kdn_v310_attestation_pack",
            {"profile": "total-blackout-survival-stack", "target_os": "android-root"},
        )
    )
    assert mcp_res["overall_passed"] is True
    assert mcp_res["target_os"] == "android-root"

    out_zip = tmp_path / "cli_v310.zip"
    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        [
            "v310-attestation-pack",
            "--profile",
            "enterprise-multi-carrier-go-nogo",
            "--target-os",
            "windows",
            "--out-zip",
            str(out_zip),
        ],
    )
    assert cli_res.exit_code == 0, cli_res.output
    parsed = json.loads(cli_res.output)
    assert parsed["overall_passed"] is True
    assert parsed["target_os"] == "windows"
    assert out_zip.exists()
