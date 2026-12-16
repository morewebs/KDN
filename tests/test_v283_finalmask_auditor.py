"""
Project KDN v2.83.0 — Tests for Xray-core FinalMask UDP/TCP Header Obfuscation
& Iran DPI Protocol-Whitelist Auditor (`tests/test_v283_finalmask_auditor.py`)
"""

from __future__ import annotations

import asyncio
import json

from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.carriers.finalmask_auditor import (
    FINALMASK_AUDITOR_VERSION,
    FINALMASK_SCENARIOS,
    IRAN_SAFE_MIRAGE_SIZES,
    MIN_QUIC_BRUTAL_BPS,
    SUPPORTED_TARGET_OS,
    audit_finalmask_config,
    parse_bps_value,
    verify_finalmask_chain,
    verify_finalmask_chain_async,
)
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import KDNMCPServer, TOOLS_SCHEMA


def test_v283_version_and_constants() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (2, 83, 0)
    assert FINALMASK_AUDITOR_VERSION == "2.83.0"
    assert SUPPORTED_TARGET_OS == ("windows", "linux", "android-root")
    assert IRAN_SAFE_MIRAGE_SIZES == frozenset({1, 2, 4, 5})
    assert MIN_QUIC_BRUTAL_BPS == 65535
    assert len(FINALMASK_SCENARIOS) == 3
    assert parse_bps_value("20 mb") == 20_000_000
    assert parse_bps_value("100kbps") == 100_000


def test_v283_audit_catches_plane_mismatch_spinloop_and_mirage_size() -> None:
    bad_cfg = {
        "tcp": [
            {"type": "salamander", "settings": {"password": "abc"}},  # UDP-only in tcp[]
            {"type": "fragment", "settings": {"packets": "tlshello", "lengths": ["3-5", "0"]}},  # spin-loop!
            {"type": "mirage", "settings": {"size": 3, "layout": "separate"}},  # dropped in Iran 2026
        ],
        "udp": [
            {"type": "filter", "settings": {"allowedSourceIPs": ["geoip:ir"]}},  # not outermost!
            {"type": "mkcp-legacy", "settings": {"header": "dns", "value": "cdn.aparat.com"}},
        ],
        "quicParams": {"up": "10000", "down": "20mbps"},  # < 65535 bps
    }
    res = audit_finalmask_config(bad_cfg, role="inbound", core="xray")
    assert res["valid"] is False
    assert any("UDP-only mask 'salamander'" in e for e in res["errors"])
    assert any("infinite spin loop" in e for e in res["errors"])
    assert any("mirage size=3" in e for e in res["errors"])
    assert any("outermost layer" in e for e in res["errors"])
    assert any("65535 bps" in e for e in res["errors"])


def test_v283_audit_catches_header_custom_conflict_and_hiddify_inbound() -> None:
    cfg = {
        "tcp": [
            {
                "type": "header-custom",
                "settings": {"clients": [[{"rand": 8, "packet": [1, 2, 3]}]]},
            }
        ],
        "udp": [],
    }
    res = audit_finalmask_config(cfg, role="inbound", core="hiddify-sing-box")
    assert res["valid"] is False
    assert any("outbound-only" in e for e in res["errors"])
    assert any("mutually exclusive" in e for e in res["errors"])


def test_v283_loopback_dpi_whitelist_and_mirage_gates() -> None:
    udp_res = asyncio.run(
        verify_finalmask_chain_async(
            scenario="iran-udp-whitelist-mkcp-dns",
            target_os="windows",
        )
    )
    assert udp_res["ok"] is True
    assert udp_res["dpi_whitelist_gate_verified"] is True
    assert udp_res["recommended_bundle"]["os_deployment_plan"]["target_os"] == "windows"
    assert any(p["case"] == "raw_wireguard_udp_blocked" and p["passed"] for p in udp_res["loopback_probes"])

    mirage_res = verify_finalmask_chain(
        scenario="iran-mci-mirage-tcp-sni",
        target_os="android-root",
    )
    assert mirage_res["ok"] is True
    assert any(p["case"] == "mirage_size_3_dropped_by_iran_dpi" and p["passed"] for p in mirage_res["loopback_probes"])
    assert mirage_res["recommended_bundle"]["os_deployment_plan"]["target_os"] == "android-root"

    xdns_res = verify_finalmask_chain(
        scenario="iran-ip-block-xdns-udphop",
        target_os="linux",
    )
    assert xdns_res["ok"] is True
    assert xdns_res["recommended_bundle"]["os_deployment_plan"]["target_os"] == "linux"


def test_v283_mcp_tool_103_registered_and_dispatchable() -> None:
    names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_finalmask_audit" in names
    assert len(TOOLS_SCHEMA) >= 103

    srv = KDNMCPServer()
    res = asyncio.run(
        srv.dispatch_tool(
            "kdn_finalmask_audit",
            {"scenario": "iran-mci-mirage-tcp-sni", "target_os": "linux"},
        )
    )
    assert res["ok"] is True
    assert res["dpi_whitelist_gate_verified"] is True


def test_v283_cli_subcommand_107() -> None:
    runner = CliRunner()
    res = runner.invoke(
        cli,
        ["finalmask-audit", "--scenario", "iran-ip-block-xdns-udphop", "--target-os", "windows"],
    )
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert data["ok"] is True
    assert data["dpi_whitelist_gate_verified"] is True


def test_v283_fastapi_route_and_workbench_section_32() -> None:
    client = TestClient(app)
    r = client.post(
        "/api/v2/eval/finalmask-audit",
        json={"scenario": "iran-udp-whitelist-mkcp-dns", "target_os": "android-root"},
    )
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True
    assert body["dpi_whitelist_gate_verified"] is True

    wb = client.get("/supervised")
    assert wb.status_code == 200
    assert "sec-finalmask-audit" in wb.text
    assert "runFinalmaskAudit" in wb.text
