"""Tests for Project KDN v3.2.0 — Air-Gapped Fountain-QR & Acoustic-FSK Transport Bridge for Ed25519 Attestation Bundles."""

from __future__ import annotations

import asyncio
import json

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import KDNMCPServer, TOOLS_SCHEMA
from kdn.probe.v320_airgap_attestation_bridge import (
    run_v320_airgap_attestation_bridge,
    verify_signed_airgap_capsule,
)


def test_v320_version_bumped() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (3, 2, 0)


def test_v320_both_channels_linux_audible() -> None:
    res = run_v320_airgap_attestation_bridge(
        profile="iran-nin-tiered-failover",
        target_os="linux",
        channel="both",
        acoustic_profile="audible",
        drop_rate=0.25,
        noise_stddev=0.04,
    )
    assert res["version"] == __version__
    assert res["overall_passed"] is True
    assert res["fountain_qr"]["passed"] is True
    assert res["fountain_qr"]["ed25519_zip_verified"] is True
    assert res["fountain_qr"]["rogue_droplet_rejected"] is True
    assert res["fountain_qr"]["reconstructed_sha256"] == res["v310_bundle_sha256"]
    assert res["acoustic_fsk"]["passed"] is True
    assert res["acoustic_fsk"]["ed25519_capsule_verified"] is True
    assert res["acoustic_fsk"]["tampered_capsule_rejected"] is True
    assert res["acoustic_fsk"]["crc_failures"] == 0


def test_v320_android_root_fountain_qr_only() -> None:
    res = run_v320_airgap_attestation_bridge(
        profile="total-blackout-survival-stack",
        target_os="android-root",
        channel="fountain-qr",
        drop_rate=0.30,
    )
    assert res["overall_passed"] is True
    assert res["fountain_qr"]["passed"] is True
    assert res["acoustic_fsk"] is None
    assert any("su -c" in cmd for cmd in res["os_airgap_instructions"])


def test_v320_windows_ultrasound_acoustic_only() -> None:
    res = run_v320_airgap_attestation_bridge(
        profile="enterprise-multi-carrier-go-nogo",
        target_os="windows",
        channel="acoustic-fsk",
        acoustic_profile="ultrasound",
        noise_stddev=0.03,
    )
    assert res["overall_passed"] is True
    assert res["fountain_qr"] is None
    assert res["acoustic_fsk"]["passed"] is True
    assert res["acoustic_fsk"]["acoustic_profile"] == "ultrasound"
    assert any("deploy_v310_windows.ps1" in cmd for cmd in res["os_airgap_instructions"])


def test_v320_invalid_inputs_and_corrupt_capsule() -> None:
    with pytest.raises(ValueError, match="Unsupported target_os"):
        run_v320_airgap_attestation_bridge(target_os="macos")
    with pytest.raises(ValueError, match="Unsupported channel"):
        run_v320_airgap_attestation_bridge(channel="bluetooth")
    with pytest.raises(ValueError, match="Unsupported acoustic_profile"):
        run_v320_airgap_attestation_bridge(acoustic_profile="subsonic")

    bad = verify_signed_airgap_capsule(b"corrupt-bytes", expected_pubkey_hex="00" * 32)
    assert bad["verified"] is False
    assert bad["errors"]


def test_v320_fastapi_route_and_supervised_section_51() -> None:
    client = TestClient(app)
    resp = client.post(
        "/api/v2/eval/v320-airgap-attestation",
        json={
            "profile": "iran-nin-tiered-failover",
            "target_os": "linux",
            "channel": "fountain-qr",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["overall_passed"] is True
    assert data["fountain_qr"]["ed25519_zip_verified"] is True

    html = client.get("/supervised").text
    assert 'id="sec-v320-airgap-attestation"' in html
    assert "runV320AirgapAttestation()" in html
    assert "/api/v2/eval/v320-airgap-attestation" in html


def test_v320_mcp_tool_122_and_cli_126() -> None:
    names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_v320_airgap_attestation" in names
    assert len(names) >= 122

    server = KDNMCPServer()
    mcp_res = asyncio.run(
        server.dispatch_tool(
            "kdn_v320_airgap_attestation",
            {
                "profile": "total-blackout-survival-stack",
                "target_os": "android-root",
                "channel": "fountain-qr",
            },
        )
    )
    assert mcp_res["overall_passed"] is True
    assert mcp_res["target_os"] == "android-root"

    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        [
            "v320-airgap-attestation",
            "--profile",
            "enterprise-multi-carrier-go-nogo",
            "--target-os",
            "windows",
            "--channel",
            "fountain-qr",
        ],
    )
    assert cli_res.exit_code == 0, cli_res.output
    parsed = json.loads(cli_res.output)
    assert parsed["overall_passed"] is True
    assert parsed["target_os"] == "windows"
