"""
Project KDN v2.18.0 Test Suite — AmneziaWG 2.0 / 3.1 Obfuscated UDP Carrier,
CPS Signature Engine, Config Synthesizer, MCP Tool, SDK, Telemetry v3 API & CLI.
"""

from __future__ import annotations

import json
import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.carriers import (
    AWG_V2_SCHEMA_VERSION,
    CPS_PRESETS,
    VALID_AWG_VERSIONS,
    VALID_CPS_PRESETS,
    AmneziaWGv2Profile,
    HeaderRange,
    compile_cps_template,
    generate_awg_profile,
    run_live_amneziawg_v2_test,
    synthesize_awg_v2_bundle,
    validate_awg_params,
)
from kdn.cli.main import cli
from kdn.gui.app import app
from kdn.mcp.agent_sdk import AutonomousBlackoutAgent
from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA


def test_v218_awg2_parameter_invariants_and_cps_compiler():
    """Verify AWG 2.0/3.1 generation, invariant enforcement, and CPS I1-I5 tag compilation."""
    assert tuple(int(x) for x in __version__.split(".")) >= (2, 18, 0)

    # Every built-in version & CPS preset generates a valid profile
    for ver in VALID_AWG_VERSIONS:
        for preset in VALID_CPS_PRESETS:
            prof = generate_awg_profile(version=ver, cps_preset=preset, seed=f"seed-{ver}-{preset}")
            val = validate_awg_params(prof)
            assert val["valid"] is True, f"Failed for {ver}/{preset}: {val['errors']}"
            assert val["invariants"]["s1_plus_56_ne_s2"] is True
            assert val["invariants"]["s3_ne_s2_plus_28"] is True
            assert val["invariants"]["s4_ne_16"] is True
            assert val["invariants"]["h1_h4_non_overlapping"] is True
            assert len(val["cps_compiled_lengths"]) == len(CPS_PRESETS[preset]["templates"])
            assert all(n > 0 for n in val["cps_compiled_lengths"])

    # CPS tag DSL compilation checks (<b 0xHEX>, <r N>, <rc N>, <rd N>, <t>)
    raw = compile_cps_template("<b 0xc3000001><r 4><rc 3><rd 2><t>")
    assert raw[:4] == b"\xc3\x00\x00\x01"
    assert len(raw) == 4 + 4 + 3 + 2 + 4

    # Invalid invariants must be caught explicitly
    bad = AmneziaWGv2Profile(
        version="awg-2.0",
        s1=20,
        s2=76,  # violates S1 + 56 != S2
        s3=104,  # violates S3 != S2 + 28
        s4=16,  # violates S4 != 16
        h1=HeaderRange(100, 500),
        h2=HeaderRange(400, 900),  # overlaps H1
        h3=HeaderRange(2000, 3000),
        h4=HeaderRange(4000, 5000),
    )
    bad_val = validate_awg_params(bad)
    assert bad_val["valid"] is False
    assert bad_val["invariants"]["s1_plus_56_ne_s2"] is False
    assert bad_val["invariants"]["s3_ne_s2_plus_28"] is False
    assert bad_val["invariants"]["s4_ne_16"] is False
    assert bad_val["invariants"]["h1_h4_non_overlapping"] is False


@pytest.mark.asyncio
async def test_v218_live_loopback_awg2_and_awg31():
    """Verify real encrypted UDP loopback for both AWG 2.0 (dynamic H1-H4) and AWG 3.1 (HP key)."""
    res_20 = await run_live_amneziawg_v2_test(
        version="awg-2.0",
        cps_preset="quic_initial",
        payload_bytes=2048,
        target_os="linux",
        seed="loopback-20",
    )
    assert res_20["schema_version"] == AWG_V2_SCHEMA_VERSION
    assert res_20["passed"] is True
    assert res_20["plaintext_verified"] is True
    assert res_20["probe_silently_dropped"] is True
    assert res_20["wire_telemetry"]["cps_packets_sent"] >= 1
    assert res_20["wire_telemetry"]["unique_h4_headers_observed"] >= 2
    assert res_20["wire_telemetry"]["wireguard_mod16_leak_detected"] is False
    assert res_20["wire_telemetry"]["header_protection_active"] is False

    res_31 = await run_live_amneziawg_v2_test(
        version="awg-3.1",
        cps_preset="dns_reply",
        payload_bytes=2048,
        target_os="android-root",
        seed="loopback-31",
    )
    assert res_31["passed"] is True
    assert res_31["plaintext_verified"] is True
    assert res_31["probe_silently_dropped"] is True
    assert res_31["wire_telemetry"]["header_protection_active"] is True
    assert "HeaderProtectionKey =" in res_31["bundle"]["client_awg0_conf"]
    assert "ContentPaddingAddition = on" in res_31["bundle"]["server_awg0_conf"]


def test_v218_bundle_synthesis_cross_platform():
    """Verify server/client awg0.conf generation for Windows, Linux, and Rooted Android."""
    bundle = synthesize_awg_v2_bundle(
        version="awg-2.0",
        cps_preset="sip_invite",
        server_host="198.51.100.77",
        server_port=443,
        iran_split_tunnel=True,
        target_os="windows",
        seed="bundle-test",
    )
    assert bundle["validation"]["valid"] is True
    assert "S3 =" in bundle["server_awg0_conf"]
    assert "S4 =" in bundle["client_awg0_conf"]
    assert "I1 =" in bundle["client_awg0_conf"]
    assert "Endpoint = 198.51.100.77:443" in bundle["client_awg0_conf"]
    assert set(bundle["platform_commands"].keys()) == {"windows", "linux", "android-root"}
    assert any("amneziawg.exe" in c for c in bundle["platform_commands"]["windows"])
    assert any("awg-quick" in c for c in bundle["platform_commands"]["linux"])
    assert any("su -c" in c for c in bundle["platform_commands"]["android-root"])


@pytest.mark.asyncio
async def test_v218_mcp_tool_and_agent_sdk():
    """Verify kdn_amneziawg_v2 (38th MCP tool) and AutonomousBlackoutAgent.run_amneziawg_v2()."""
    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_amneziawg_v2" in tool_names
    assert len(TOOLS_SCHEMA) >= 38

    mcp = KDNMCPServer()
    res = await mcp.dispatch_tool(
        "kdn_amneziawg_v2",
        {"mode": "live_test", "version": "awg-2.0", "cps_preset": "stun_binding", "payload_bytes": 1024},
    )
    assert res["passed"] is True
    assert res["cps_preset"] == "stun_binding"

    agent = AutonomousBlackoutAgent()
    sdk_res = await agent.run_amneziawg_v2(mode="synth", version="awg-3.1", cps_preset="dtls_hello")
    assert sdk_res["validation"]["valid"] is True
    assert sdk_res["version"] == "awg-3.1"


def test_v218_telemetry_api_and_cli():
    """Verify Telemetry v3 POST /api/v2/runtime/amneziawg-v2, GUI badge, and `kdn awg2` CLI."""
    client = TestClient(app)
    resp = client.post(
        "/api/v2/runtime/amneziawg-v2",
        json={"mode": "live_test", "version": "awg-2.0", "cps_preset": "quic_initial", "payload_bytes": 1024},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["passed"] is True
    assert data["events_published"] >= 1

    html = client.get("/").text
    assert "runAwg2Btn" in html
    assert f"v{__version__}" in html

    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        ["--json", "awg2", "--mode", "synth", "--version", "awg-2.0", "--cps", "dns_reply"],
    )
    assert cli_res.exit_code == 0, cli_res.output
    parsed = json.loads(cli_res.output)
    assert parsed["validation"]["valid"] is True
    assert parsed["cps_preset"] == "dns_reply"
