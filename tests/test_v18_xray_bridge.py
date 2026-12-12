"""
Project KDN v1.8.0 — Xray-core (REALITY + XHTTP) & sing-box Sidecar Bridge Tests.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

import kdn
from kdn.carriers.xray_bridge import (
    SidecarProfile,
    XraySingboxBridge,
    generate_reality_identity,
)
from kdn.cli.main import cli
from kdn.gui.app import app
from kdn.gui.telemetry import telemetry_recorder
from kdn.mcp.agent_sdk import AutonomousBlackoutAgent
from kdn.mcp.server import KDNMCPServer


def test_version_at_least_1_8_0():
    parts = tuple(int(x) for x in kdn.__version__.split(".")[:3])
    assert parts >= (1, 8, 0)


def test_reality_x25519_identity_generation():
    id1 = generate_reality_identity(seed="kdn-test-seed")
    id2 = generate_reality_identity(seed="kdn-test-seed")
    id3 = generate_reality_identity()

    assert id1 == id2
    assert id1.public_key != id3.public_key
    # RFC 7748 32-byte key in unpadded base64url is always 43 chars
    assert len(id1.private_key) == 43
    assert len(id1.public_key) == 43
    assert "=" not in id1.public_key
    assert len(id1.short_id) == 16
    assert id1.xhttp_path.startswith("/") and id1.xhttp_path.endswith("/")


def test_synthesize_reality_xhttp_and_fragment_dialer():
    profile = SidecarProfile(
        server_host="198.51.100.42",
        server_port=443,
        sni="www.microsoft.com",
        mode="reality-xhttp",
        xhttp_mode="packet-up",
        padding_range="128-512",
        enable_tls_fragment=True,
    )
    ident = generate_reality_identity(seed="xhttp-check")
    bundle = XraySingboxBridge.synthesize_bundle(profile, identity=ident)

    assert bundle.validation["valid"] is True
    assert bundle.validation["xhttp_flow_empty"] is True
    assert bundle.validation["tls_fragment_wired"] is True

    proxy_out = bundle.xray_client_config["outbounds"][0]
    assert proxy_out["protocol"] == "vless"
    user = proxy_out["settings"]["vnext"][0]["users"][0]
    # Official XHTTP spec: flow MUST be omitted for XHTTP
    assert "flow" not in user
    ss = proxy_out["streamSettings"]
    assert ss["network"] == "xhttp"
    assert ss["security"] == "reality"
    assert ss["realitySettings"]["publicKey"] == ident.public_key
    assert ss["xhttpSettings"]["path"] == ident.xhttp_path
    assert ss["xhttpSettings"]["mode"] == "packet-up"
    assert ss["xhttpSettings"]["extra"]["xPaddingBytes"] == "128-512"
    assert ss["sockopt"]["dialerProxy"] == "fragment"

    # Fragment dialer outbound must exist
    tags = [o["tag"] for o in bundle.xray_client_config["outbounds"]]
    assert "fragment" in tags

    # Server config must match privateKey & shortId
    srv_in = bundle.xray_server_config["inbounds"][0]
    assert srv_in["streamSettings"]["realitySettings"]["privateKey"] == ident.private_key
    assert ident.short_id in srv_in["streamSettings"]["realitySettings"]["shortIds"]
    assert srv_in["streamSettings"]["xhttpSettings"]["path"] == ident.xhttp_path


def test_synthesize_reality_vision_and_singbox_tun():
    profile = SidecarProfile(
        server_host="198.51.100.77",
        server_port=8443,
        sni="www.cloudflare.com",
        mode="reality-vision",
        enable_tls_fragment=False,
        enable_tun=True,
    )
    ident = generate_reality_identity(seed="vision-check")
    bundle = XraySingboxBridge.synthesize_bundle(profile, identity=ident)

    user = bundle.xray_client_config["outbounds"][0]["settings"]["vnext"][0]["users"][0]
    assert user["flow"] == "xtls-rprx-vision"
    assert bundle.xray_client_config["outbounds"][0]["streamSettings"]["network"] == "raw"

    # sing-box client includes mixed + tun inbound and REALITY outbound
    sb = bundle.singbox_client_config
    inbound_types = [ib["type"] for ib in sb["inbounds"]]
    assert "mixed" in inbound_types
    assert "tun" in inbound_types
    sb_out = sb["outbounds"][0]
    assert sb_out["type"] == "vless"
    assert sb_out["tls"]["reality"]["public_key"] == ident.public_key
    assert sb_out["tls"]["utls"]["fingerprint"] == "chrome"

    # VLESS share URI round-trip
    parsed = urlparse(bundle.vless_uri)
    assert parsed.scheme == "vless"
    assert parsed.username == ident.client_uuid
    assert parsed.hostname == "198.51.100.77"
    assert parsed.port == 8443
    qs = parse_qs(parsed.query)
    assert qs["security"] == ["reality"]
    assert qs["flow"] == ["xtls-rprx-vision"]
    assert qs["pbk"] == [ident.public_key]


def test_export_bundle_to_dir(tmp_path: Path):
    profile = SidecarProfile(server_host="203.0.113.55", sni="cdn.aparat.com")
    bundle = XraySingboxBridge.synthesize_bundle(profile, identity=generate_reality_identity(seed="exp"))
    written = XraySingboxBridge.export_bundle_to_dir(bundle, tmp_path)

    for fname in ("xray-client.json", "xray-server.json", "singbox-client.json", "share-uri.txt", "manifest.json"):
        assert fname in written
        p = Path(written[fname])
        assert p.exists() and p.stat().st_size > 20
    loaded = json.loads((tmp_path / "xray-client.json").read_text())
    assert loaded["outbounds"][0]["protocol"] == "vless"


def test_cli_mcp_sdk_and_gui_endpoint(tmp_path: Path):
    # 1. CLI
    runner = CliRunner()
    res = runner.invoke(
        cli,
        ["--json", "xray-synth", "--server", "203.0.113.9", "--sni", "www.microsoft.com", "--seed", "cli-test", "--out-dir", str(tmp_path)],
    )
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert data["mode"] == "reality-xhttp"
    assert data["vless_uri"].startswith("vless://")
    assert "exported_files" in data

    # 2. MCP server tool listing & dispatch
    mcp = KDNMCPServer()
    listed = asyncio.run(mcp.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
    tool_names = [t["name"] for t in listed["result"]["tools"]]
    assert "kdn_synthesize_sidecar" in tool_names
    mcp_res = asyncio.run(
        mcp.dispatch_tool("kdn_synthesize_sidecar", {"mode": "reality-vision", "seed": "mcp-test"})
    )
    assert mcp_res["mode"] == "reality-vision"
    assert mcp_res["validation"]["valid"] is True

    # 3. Agent SDK
    agent = AutonomousBlackoutAgent()
    sdk_res = asyncio.run(agent.synthesize_sidecar(mode="reality-xhttp", seed="sdk-test"))
    assert sdk_res["mode"] == "reality-xhttp"
    assert sdk_res["validation"]["xhttp_flow_empty"] is True

    # 4. FastAPI Telemetry v3 endpoint
    telemetry_recorder.clear()
    client = TestClient(app)
    r = client.post("/api/v2/sidecar/synth", json={"mode": "reality-xhttp", "sni": "www.microsoft.com", "seed": "gui-test"})
    assert r.status_code == 200
    body = r.json()
    assert body["vless_uri"].startswith("vless://")
    hist = client.get("/api/v2/telemetry/history").json()
    assert any(ev["kind"] == "sidecar_synth" for ev in hist["events"])
