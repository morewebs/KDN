"""
Tests for Project KDN v3.8.0 — Cross-Core Xray-core 26.10+ & sing-box 1.14+
VLESS REALITY + Hysteria2 Bidirectional Interop & Schema Drift Verifier.
"""

from __future__ import annotations

import copy
import json

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.carriers.v380_crosscore_reality_interop import (
    audit_crosscore_reality_pair,
    audit_singbox_v114_schema_drift,
    generate_reality_keypair,
    run_v380_crosscore_reality_interop,
    synthesize_singbox_v114_client,
    synthesize_xray_v2610_server,
    verify_reality_keypair,
)
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import V380_TOOL_NAMES, V380_TOOLS_SCHEMA
from kdn.mcp.server import KDNMCPServer


def test_v380_x25519_reality_keypair_generation_and_verification() -> None:
    kp = generate_reality_keypair(seed="unit-test-seed")
    assert len(kp["private_key"]) == 43
    assert len(kp["public_key"]) == 43
    assert verify_reality_keypair(kp["private_key"], kp["public_key"]) is True

    other = generate_reality_keypair(seed="different-seed")
    assert verify_reality_keypair(kp["private_key"], other["public_key"]) is False


@pytest.mark.parametrize(
    "mode",
    [
        "xray-server-to-singbox-client",
        "singbox-server-to-xray-client",
        "dual-core-fleet-bundle",
    ],
)
def test_v380_synthesized_interop_modes_pass_100(mode: str) -> None:
    res = run_v380_crosscore_reality_interop(
        mode=mode,
        target_os="linux",
        sni="www.microsoft.com",
        run_loopback_gate=True,
    )
    assert res["ok"] is True
    assert res["version"] == "3.8.0"
    assert res["audit"]["verdict"] == "PASS"
    assert res["audit"]["score"] == 100
    assert res["audit"]["keypair_cryptographically_verified"] is True
    assert res["loopback_gate"]["ok"] is True
    assert res["share_link"].startswith("vless://")


def test_v380_catches_keypair_sni_shortid_freedom_and_clockskew_faults() -> None:
    kp1 = generate_reality_keypair(seed="srv")
    kp2 = generate_reality_keypair(seed="wrong-cli")
    srv = synthesize_xray_v2610_server(
        client_uuid="11111111-1111-4111-8111-111111111111",
        private_key=kp1["private_key"],
        short_id="aabbccdd",
        sni="www.microsoft.com",
        max_time_diff_ms=5000,  # too tight (<30s)
    )
    srv["outbounds"] = [{"tag": "block", "protocol": "blackhole"}]  # missing freedom

    cli_cfg = synthesize_singbox_v114_client(
        server_host="203.0.113.10",
        client_uuid="11111111-1111-4111-8111-111111111111",
        public_key=kp2["public_key"],  # mismatched key
        short_id="deadbeef",  # mismatched sid
        sni="www.apple.com",  # mismatched sni
    )
    audit = audit_crosscore_reality_pair(srv, cli_cfg)
    codes = {f["code"] for f in audit["findings"]}
    assert audit["verdict"] == "FAIL"
    assert "REALITY_KEYPAIR_MISMATCH" in codes
    assert "REALITY_SNI_MISMATCH" in codes
    assert "REALITY_SHORT_ID_MISMATCH" in codes
    assert "XRAY_MISSING_FREEDOM_OUTBOUND" in codes
    assert "REALITY_TIGHT_CLOCK_SKEW" in codes


def test_v380_singbox_114_schema_drift_and_xhttp_incompatibility() -> None:
    legacy_sb = {
        "inbounds": [
            {"type": "mixed", "sniff": True, "domain_strategy": "prefer_ipv4"},
            {"type": "tun", "stack": "gvisor"},
        ],
        "outbounds": [
            {"type": "block", "tag": "block"},
            {"type": "dns", "tag": "dns-out"},
        ],
        "dns": {
            "independent_cache": True,
            "rules": [{"domain": "google.com", "server": "google", "strategy": "ipv4_only"}],
        },
    }
    drift = audit_singbox_v114_schema_drift(legacy_sb)
    codes = {f["code"] for f in drift}
    assert "SINGBOX_DEPRECATED_INBOUND_SNIFF" in codes
    assert "SINGBOX_DEPRECATED_INBOUND_DOMAIN_STRATEGY" in codes
    assert "SINGBOX_DEPRECATED_TUN_STACK" in codes
    assert "SINGBOX_DEPRECATED_SPECIAL_OUTBOUND" in codes
    assert "SINGBOX_DEPRECATED_INDEPENDENT_CACHE" in codes
    assert "SINGBOX_114_DNS_RULE_STRATEGY_FAIL" in codes

    kp = generate_reality_keypair(seed="xhttp-test")
    srv = synthesize_xray_v2610_server(
        client_uuid="22222222-2222-4222-8222-222222222222",
        private_key=kp["private_key"],
        short_id="12345678",
    )
    srv = copy.deepcopy(srv)
    srv["inbounds"][0]["streamSettings"]["network"] = "xhttp"
    cli_cfg = synthesize_singbox_v114_client(
        server_host="203.0.113.10",
        client_uuid="22222222-2222-4222-8222-222222222222",
        public_key=kp["public_key"],
        short_id="12345678",
    )
    audit = audit_crosscore_reality_pair(srv, cli_cfg)
    assert "SINGBOX_XHTTP_UNSUPPORTED" in {f["code"] for f in audit["findings"]}


def test_v380_fastapi_route_and_supervised_section_57() -> None:
    client = TestClient(app)
    r = client.post(
        "/api/v2/eval/v380-crosscore-reality-interop",
        json={
            "mode": "singbox-server-to-xray-client",
            "target_os": "android-root",
            "sni": "www.microsoft.com",
            "run_loopback_gate": True,
        },
    )
    assert r.status_code == 200
    body = r.json()
    assert body["audit"]["verdict"] == "PASS"
    assert body["target_os"] == "android-root"

    r_ui = client.get("/supervised")
    assert r_ui.status_code == 200
    assert "sec-v380-crosscore-reality-interop" in r_ui.text
    assert "runV380CrosscoreRealityInterop()" in r_ui.text
    assert f"v{__version__}" in r_ui.text


@pytest.mark.asyncio
async def test_v380_mcp_tool_128_dispatch() -> None:
    assert V380_TOOL_NAMES == ("kdn_v380_crosscore_reality_interop",)
    assert len(V380_TOOLS_SCHEMA) == 1

    server = KDNMCPServer()
    res = await server.dispatch_tool(
        "kdn_v380_crosscore_reality_interop",
        {"mode": "xray-server-to-singbox-client", "target_os": "windows"},
    )
    assert res["ok"] is True
    assert res["audit"]["verdict"] == "PASS"


def test_v380_cli_subcommand_132() -> None:
    runner = CliRunner()
    out = runner.invoke(
        cli,
        [
            "v380-crosscore-reality-interop",
            "--mode",
            "dual-core-fleet-bundle",
            "--target-os",
            "linux",
        ],
    )
    assert out.exit_code == 0, out.output
    parsed = json.loads(out.output)
    assert parsed["audit"]["verdict"] == "PASS"
    assert parsed["audit"]["score"] == 100
