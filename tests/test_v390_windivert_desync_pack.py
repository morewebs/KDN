"""
Tests for Project KDN v3.9.0 — Windows WinDivert 2.2 Service Packager,
HVCI/Driver-Signing Readiness Auditor & Dual-Plane TCP/QUIC DPI Desync Engine.
"""

from __future__ import annotations

import io
import json
import zipfile

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import V390_TOOL_NAMES, V390_TOOLS_SCHEMA
from kdn.mcp.server import KDNMCPServer
from kdn.platforms.v390_windivert_desync_packager import (
    VALID_DESYNC_PROFILES,
    audit_windows_hvci_windivert_readiness,
    build_v390_windivert_filter,
    package_v390_desync_bundle_zip,
    run_inline_dpi_desync_simulation,
    run_v390_windivert_desync_pack,
    verify_v390_bundle_zip,
)


def test_v390_hvci_arm64_and_driver_signing_readiness_audit() -> None:
    clean = audit_windows_hvci_windivert_readiness(
        {
            "arch": "x64",
            "hvci_enabled": True,
            "vbs_status": 2,
            "driver_signed_attestation": True,
            "is_admin": True,
            "windivert_version": "2.2.2",
            "code_integrity_event_3087_count": 0,
        }
    )
    assert clean["verdict"] == "PASS"
    assert clean["score"] == 100
    assert clean["recommended_runtime_mode"] == "windivert-2.2-kernel"

    arm64_blocked = audit_windows_hvci_windivert_readiness(
        {
            "arch": "arm64",
            "hvci_enabled": True,
            "driver_signed_attestation": False,
            "is_admin": False,
            "windivert_version": "2.1.0",
            "code_integrity_event_3087_count": 2,
        }
    )
    codes = {f["code"] for f in arm64_blocked["findings"]}
    assert arm64_blocked["verdict"] == "FAIL"
    assert arm64_blocked["recommended_runtime_mode"] == "userspace-splithttp-ech-fallback"
    assert "WINDIVERT_ARM64_UNSUPPORTED" in codes
    assert "WINDIVERT_HVCI_DRIVER_BLOCKED" in codes
    assert "WINDOWS_CODE_INTEGRITY_EVENT_3087" in codes
    assert "WINDIVERT_ADMIN_REQUIRED" in codes
    assert "WINDIVERT_VERSION_OUTDATED" in codes


@pytest.mark.parametrize("profile", VALID_DESYNC_PROFILES)
def test_v390_all_6_profiles_filter_and_inline_dpi_sim(profile: str) -> None:
    filt = build_v390_windivert_filter(profile)
    assert filt["valid"] is True
    assert "!impostor" in filt["filter_expression"]
    assert "!loopback" in filt["filter_expression"]

    sim = run_inline_dpi_desync_simulation(
        profile,
        blocked_sni="discord.com",
        decoy_sni="www.microsoft.com",
    )
    assert sim["ok"] is True
    assert sim["baseline_verdict"] == "BLOCKED"
    assert sim["desync_verdict"] == "BYPASSED"
    assert sim["stateless_dpi_evaded"] is True
    assert sim["stateful_dpi_poisoned"] is True
    assert sim["server_reassembly_exact"] is True
    assert sim["all_real_checksums_valid"] is True
    assert sim["domestic_whitelist_passthrough"] is True


def test_v390_pq_clienthello_padding_and_quic_udp443_filter() -> None:
    pq_sim = run_inline_dpi_desync_simulation("pq-clienthello-multisplit")
    assert pq_sim["client_hello_bytes"] >= 950
    assert pq_sim["ok"] is True

    quic_filt = build_v390_windivert_filter("quic-udp443-fake-initial")
    assert quic_filt["include_quic_udp"] is True
    assert "udp.DstPort == 443" in quic_filt["filter_expression"]

    quic_sim = run_inline_dpi_desync_simulation("quic-udp443-fake-initial")
    assert quic_sim["quic_udp_check"]["enabled"] is True
    assert quic_sim["quic_udp_check"]["rfc9000_min_1200b_ok"] is True
    assert quic_sim["quic_udp_check"]["quic_long_header_ok"] is True


def test_v390_deterministic_zip_bundle_and_tamper_rejection() -> None:
    z1, m1 = package_v390_desync_bundle_zip("iran-nin-whitelisted-hybrid")
    z2, m2 = package_v390_desync_bundle_zip("iran-nin-whitelisted-hybrid")
    assert m1["zip_sha256"] == m2["zip_sha256"]
    assert z1 == z2

    verified = verify_v390_bundle_zip(z1)
    assert verified["ok"] is True
    assert verified["verified_files"] == 9

    # Tamper with a script inside the ZIP and ensure SHA-256 verification fails
    tampered_buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(z1), "r") as zin, zipfile.ZipFile(tampered_buf, "w") as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename == "windows/kdn_windivert_desync.ps1":
                data = data + b"\n# tampered\n"
            zout.writestr(item, data)

    tampered_check = verify_v390_bundle_zip(tampered_buf.getvalue())
    assert tampered_check["ok"] is False
    assert any("SHA-256 mismatch" in e for e in tampered_check["errors"])


def test_v390_fastapi_route_and_supervised_section_58() -> None:
    client = TestClient(app)
    r = client.post(
        "/api/v2/eval/v390-windivert-desync-pack",
        json={
            "profile": "quic-udp443-fake-initial",
            "target_os": "windows",
            "decoy_sni": "www.microsoft.com",
            "run_dpi_simulation": True,
        },
    )
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True
    assert body["version"] == "3.9.0"
    assert body["bundle"]["verification"]["ok"] is True

    r_ui = client.get("/supervised")
    assert r_ui.status_code == 200
    assert "sec-v390-windivert-desync-pack" in r_ui.text
    assert "runV390WinDivertDesyncPack()" in r_ui.text
    assert f"v{__version__}" in r_ui.text


@pytest.mark.asyncio
async def test_v390_mcp_tool_129_dispatch() -> None:
    assert V390_TOOL_NAMES == ("kdn_v390_windivert_desync_pack",)
    assert len(V390_TOOLS_SCHEMA) == 1

    server = KDNMCPServer()
    res = await server.dispatch_tool(
        "kdn_v390_windivert_desync_pack",
        {"profile": "stateful-dpi-fake-autottl", "target_os": "android-root"},
    )
    assert res["ok"] is True
    assert res["target_os"] == "android-root"


def test_v390_cli_subcommand_133() -> None:
    runner = CliRunner()
    out = runner.invoke(
        cli,
        [
            "v390-windivert-desync-pack",
            "--profile",
            "wrong-seq-disorder",
            "--target-os",
            "linux",
        ],
    )
    assert out.exit_code == 0, out.output
    parsed = json.loads(out.output)
    assert parsed["ok"] is True
    assert parsed["inline_dpi_simulation"]["desync_verdict"] == "BYPASSED"
