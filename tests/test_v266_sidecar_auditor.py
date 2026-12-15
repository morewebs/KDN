"""
Tests for Project KDN v2.66.0 — Offline Multi-Core Sidecar Config Validator &
Cross-Core Parity Auditor (`kdn.carriers.sidecar_auditor`).
"""

from __future__ import annotations

import asyncio
import json

from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.carriers.sidecar_auditor import (
    SIDECAR_AUDIT_SCHEMA_VERSION,
    audit_awg_conf_text,
    audit_sidecar_parity_suite,
    audit_singbox_config,
    audit_xray_config,
    build_sidecar_audit_os_commands,
)
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import KDNMCPServer, TOOLS_SCHEMA


def test_v266_version_and_mcp_registration() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (2, 66, 0)
    names = {t["name"] for t in TOOLS_SCHEMA}
    assert "kdn_sidecar_audit" in names
    assert len(TOOLS_SCHEMA) >= 86


def test_clean_sidecar_parity_suite_all_cores_pass() -> None:
    res = audit_sidecar_parity_suite(
        sni="www.microsoft.com",
        server_host="203.0.113.10",
        server_port=443,
        awg_version="awg-3.1",
        cps_preset="quic_initial",
        target_os="linux",
        seed="kdn-test-v266",
    )
    assert res["ok"] is True
    assert res["schema_version"] == SIDECAR_AUDIT_SCHEMA_VERSION
    assert res["evidence_type"] == "local_sidecar_config_audit"
    assert res["overall_score"] >= 92.0
    assert res["grade"] == "A_PARITY_VERIFIED"
    parity = res["cross_core_parity"]
    assert parity["endpoint_parity"] is True
    assert parity["sni_parity"] is True
    assert parity["all_sinkhole_clean"] is True
    assert parity["all_cores_valid"] is True
    assert len(res["core_reports"]) == 4
    assert len(res["audit_sha256"]) == 64


def test_iran_sinkhole_ip_detected_across_cores() -> None:
    poisoned_xray = {
        "inbounds": [{"port": 10808, "protocol": "socks"}],
        "outbounds": [
            {
                "protocol": "vless",
                "settings": {"vnext": [{"address": "10.10.34.36", "port": 443, "users": [{"id": "u", "flow": ""}]}]},
                "streamSettings": {
                    "network": "xhttp",
                    "security": "reality",
                    "realitySettings": {
                        "publicKey": "A" * 43,
                        "serverName": "www.microsoft.com",
                        "shortId": "1a2b3c4d",
                        "fingerprint": "chrome",
                    },
                    "xhttpSettings": {"extra": {"xPaddingBytes": "210-1480"}},
                },
            }
        ],
    }
    xres = audit_xray_config(poisoned_xray, role="client")
    assert xres["checks"]["no_iran_sinkhole_ips"] is False
    assert xres["valid"] is False
    assert xres["score"] <= 65

    poisoned_sb = {
        "inbounds": [{"type": "socks", "listen": "127.0.0.1", "listen_port": 10808}],
        "outbounds": [
            {
                "type": "vless",
                "server": "10.10.34.34",
                "server_port": 443,
                "tls": {
                    "enabled": True,
                    "server_name": "www.microsoft.com",
                    "utls": {"enabled": True, "fingerprint": "chrome"},
                    "reality": {"enabled": True, "public_key": "A" * 43, "short_id": "1a2b3c4d"},
                },
            }
        ],
        "route": {"rules": []},
    }
    sres = audit_singbox_config(poisoned_sb)
    assert sres["checks"]["no_iran_sinkhole_ips"] is False
    assert sres["valid"] is False


def test_awg_conf_detects_broken_s1_s4_and_overlapping_h1_h4() -> None:
    bad_awg = """
[Interface]
PrivateKey = privkey123
S1 = 10
S2 = 66
S3 = 4
S4 = 16
H1 = 100-200
H2 = 150-250
H3 = 300-400
H4 = 500-600
DNS = 10.10.34.35

[Peer]
PublicKey = pubkey456
Endpoint = 203.0.113.10:51820
"""
    res = audit_awg_conf_text(bad_awg, role="client")
    assert res["checks"]["no_iran_sinkhole_ips"] is False
    assert res["checks"]["s1_s4_invariants_valid"] is False
    assert res["checks"]["h1_h4_disjoint"] is False
    assert res["checks"]["cps_i1_present"] is False
    assert res["valid"] is False
    assert res["grade"] == "F_CONFIG_FAULT"


def test_os_commands_supported_platforms_and_rejection() -> None:
    for os_name in ("windows", "linux", "android-root"):
        plan = build_sidecar_audit_os_commands(target_os=os_name)
        assert plan["target_os"] == os_name
        assert len(plan["commands"]) >= 2

    try:
        build_sidecar_audit_os_commands(target_os="macos")
        assert False, "Expected ValueError for unsupported OS"
    except ValueError:
        pass


def test_mcp_and_cli_sidecar_audit() -> None:
    srv = KDNMCPServer()
    mcp_res = asyncio.run(
        srv.dispatch_tool(
            "kdn_sidecar_audit",
            {"sni": "www.cloudflare.com", "awg_version": "awg-3.1", "target_os": "windows"},
        )
    )
    assert mcp_res["ok"] is True
    assert mcp_res["os_plan"]["target_os"] == "windows"
    assert mcp_res["cross_core_parity"]["all_cores_valid"] is True

    runner = CliRunner()
    cli_res = runner.invoke(cli, ["--json", "sidecar-audit", "--target-os", "android-root"])
    assert cli_res.exit_code == 0, cli_res.output
    parsed = json.loads(cli_res.output)
    assert parsed["ok"] is True
    assert parsed["os_plan"]["target_os"] == "android-root"
    assert parsed["grade"] == "A_PARITY_VERIFIED"


def test_fastapi_sidecar_audit_and_supervised_section_15() -> None:
    client = TestClient(app)
    resp = client.post(
        "/api/v2/eval/sidecar-audit",
        json={"sni": "www.microsoft.com", "awg_version": "awg-3.1", "target_os": "linux"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True
    assert data["evidence_type"] == "local_sidecar_config_audit"
    assert len(data["core_reports"]) == 4

    bad_resp = client.post("/api/v2/eval/sidecar-audit", json={"target_os": "darwin"})
    assert bad_resp.status_code == 400

    html_resp = client.get("/supervised")
    assert html_resp.status_code == 200
    assert "sec-sidecar-audit" in html_resp.text
    assert "/api/v2/eval/sidecar-audit" in html_resp.text
