"""Tests for Project KDN v2.1.0 — Tor Pluggable Transport Synthesizer & Bridge Validator."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.carriers.tor_bridge import (
    SUPPORTED_TOR_TRANSPORTS,
    TorBridgeSpec,
    compute_rfc6455_accept_key,
    craft_webtunnel_upgrade_request,
    generate_obfs4_cert,
    generate_tor_fingerprint,
    generate_webtunnel_secret_path,
    parse_bridge_line,
    synthesize_tor_bundle,
    validate_bridge_line,
    verify_webtunnel_upgrade,
)
from kdn.cli.main import cli
from kdn.gui.app import app
from kdn.mcp.agent_sdk import AutonomousBlackoutAgent
from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA


def test_version_is_2_1_0():
    assert tuple(int(x) for x in __version__.split(".")) >= (2, 1, 0)
    assert len(TOOLS_SCHEMA) >= 21


def test_deterministic_generators():
    fp1 = generate_tor_fingerprint("kdn-seed-1")
    fp2 = generate_tor_fingerprint("kdn-seed-1")
    assert fp1 == fp2 and len(fp1) == 40
    p1 = generate_webtunnel_secret_path("kdn-seed-1")
    p2 = generate_webtunnel_secret_path("kdn-seed-1")
    assert p1 == p2 and p1.startswith("/") and len(p1) >= 24
    c1 = generate_obfs4_cert("kdn-seed-1")
    c2 = generate_obfs4_cert("kdn-seed-1")
    assert c1 == c2 and "=" not in c1 and len(c1) >= 68


def test_rfc6455_websocket_accept_vector():
    # Official RFC 6455 §1.3 test vector
    assert compute_rfc6455_accept_key("dGhlIHNhbXBsZSBub25jZQ==") == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="


def test_webtunnel_upgrade_and_active_probe_decoy():
    req = craft_webtunnel_upgrade_request(
        domain="mirror.example.org",
        secret_path="/x9K2mPq7vR4tL8wN2zB5cF1hJ6kM",
        sec_websocket_key="dGhlIHNhbXBsZSBub25jZQ==",
    )
    ok = verify_webtunnel_upgrade(req["request_raw"], "/x9K2mPq7vR4tL8wN2zB5cF1hJ6kM", "mirror.example.org")
    assert ok["upgraded"] is True
    assert ok["status_code"] == 101
    assert ok["sec_websocket_accept"] == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="

    # Active DPI probe hitting wrong path must receive benign 200 OK decoy HTML
    probe = craft_webtunnel_upgrade_request(domain="mirror.example.org", secret_path="/admin")
    decoy = verify_webtunnel_upgrade(probe["request_raw"], "/x9K2mPq7vR4tL8wN2zB5cF1hJ6kM", "mirror.example.org")
    assert decoy["upgraded"] is False
    assert decoy["status_code"] == 200
    assert decoy["decoy_served"] is True
    assert "Static Mirror Node" in decoy["response_raw"]


def test_synthesize_webtunnel_bundle_and_write(tmp_path: Path):
    spec = TorBridgeSpec(
        transport="webtunnel",
        server_ip="198.51.100.55",
        domain="cdn.mirror-ir.org",
        sni_override="cdn.mirror-ir.org",
        seed="wt-test",
    )
    out = synthesize_tor_bundle(spec, out_dir=str(tmp_path))
    assert out["transport"] == "webtunnel"
    assert out["validation"]["valid"] is True
    assert out["validation"]["censorship_resilience_score"] == 100
    assert out["webtunnel_upgrade_probe"]["secret_path_upgraded"] is True
    assert out["webtunnel_upgrade_probe"]["active_probe_decoy_served"] is True
    assert out["webtunnel_upgrade_probe"]["sec_websocket_accept_verified"] is True
    assert "location =" in out["reverse_proxy_nginx"]
    assert "reverse_proxy @webtunnel" in out["reverse_proxy_caddy"]
    assert len(out["written_files"]) == 5
    for fp in out["written_files"]:
        assert Path(fp).exists()


def test_synthesize_obfs4_snowflake_and_kdn_chain():
    for transport in ("obfs4", "snowflake", "kdn-chain"):
        out = synthesize_tor_bundle(TorBridgeSpec(transport=transport, seed=f"seed-{transport}"))
        assert out["transport"] == transport
        assert out["validation"]["valid"] is True
        assert "SocksPort 127.0.0.1:9050" in out["client_torrc"]
    # Verify kdn-chain specifically sets Socks5Proxy to KDN's local SOCKS5 port
    chain = synthesize_tor_bundle(TorBridgeSpec(transport="kdn-chain", kdn_socks_port=1085))
    assert "Socks5Proxy 127.0.0.1:1085" in chain["client_torrc"]


def test_parse_and_validate_bridge_lines_good_and_bad():
    wt = synthesize_tor_bundle(TorBridgeSpec(transport="webtunnel", seed="v1"))["bridge_line"]
    parsed = parse_bridge_line(wt)
    assert parsed.transport == "webtunnel"
    assert parsed.port == 443
    assert parsed.params["ver"] == "0.0.2"

    # Weak short WebTunnel path triggers warning
    weak_wt = f"Bridge webtunnel 198.51.100.1:443 {'A' * 40} url=https://ex.org/short ver=0.0.2"
    v_weak = validate_bridge_line(weak_wt)
    assert v_weak["valid"] is True
    assert any("shorter than 16" in w for w in v_weak["warnings"])
    assert v_weak["censorship_resilience_score"] < 100

    # Invalid obfs4 (bad fingerprint + missing cert + invalid iat-mode)
    bad_obfs4 = "Bridge obfs4 999.999.1.1:443 NOTAHEX iat-mode=9"
    v_bad = validate_bridge_line(bad_obfs4)
    assert v_bad["valid"] is False
    assert v_bad["censorship_resilience_score"] == 0
    assert len(v_bad["errors"]) >= 3


def test_cli_tor_synth_and_validate():
    runner = CliRunner()
    res = runner.invoke(cli, ["--json", "tor-synth", "--transport", "webtunnel", "--domain", "edge.kdn.test", "--seed", "cli1"])
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert data["transport"] == "webtunnel"
    assert data["validation"]["valid"] is True

    # Validate mode via --bridge-line
    res2 = runner.invoke(cli, ["--json", "tor-synth", "--bridge-line", data["bridge_line"]])
    assert res2.exit_code == 0, res2.output
    v = json.loads(res2.output)
    assert v["valid"] is True
    assert v["transport"] == "webtunnel"


def test_mcp_and_agent_sdk_tor_bridge():
    async def _run():
        srv = KDNMCPServer()
        out = await srv.dispatch_tool(
            "kdn_synthesize_tor_bridge",
            {"transport": "obfs4", "iat_mode": 1, "seed": "mcp-tor"},
        )
        assert out["transport"] == "obfs4"
        assert out["validation"]["valid"] is True

        agent = AutonomousBlackoutAgent()
        sdk_out = await agent.synthesize_tor_bridge(transport="snowflake", seed="sdk-sf")
        assert sdk_out["transport"] == "snowflake"
        assert sdk_out["validation"]["valid"] is True

    asyncio.run(_run())


def test_telemetry_v3_tor_endpoints():
    client = TestClient(app)
    r = client.post("/api/v2/tor/synth", json={"transport": "webtunnel", "domain": "cdn.test.org", "seed": "api1"})
    assert r.status_code == 200
    body = r.json()
    assert body["transport"] == "webtunnel"
    assert body["validation"]["valid"] is True

    r2 = client.post("/api/v2/tor/validate", json={"bridge_line": body["bridge_line"]})
    assert r2.status_code == 200
    v = r2.json()
    assert v["valid"] is True
    assert v["transport"] == "webtunnel"
