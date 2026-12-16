"""
Project KDN v2.84.0 — Tests for XHTTP v2 `downloadSettings` & `XMUX`
Asymmetric CDN Stealth & Stall-Recovery Auditor (`test_v284_xhttp_xmux_auditor.py`)
"""

from __future__ import annotations

import asyncio
import json

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn.carriers.xhttp_xmux_auditor import (
    audit_xhttp_config,
    parse_xhttp_range,
    synthesize_xhttp_xmux_bundle,
    verify_xhttp_xmux,
    verify_xhttp_xmux_async,
)


def test_parse_xhttp_range_and_audit_rejects_invalid_combinations() -> None:
    assert parse_xhttp_range("100-1000") == (100, 1000)
    assert parse_xhttp_range(4096) == (4096, 4096)
    assert parse_xhttp_range(-1, allow_negative_one=True) == (-1, -1)

    with pytest.raises(ValueError):
        parse_xhttp_range("900-300")
    with pytest.raises(ValueError):
        parse_xhttp_range(-5)

    # 1. stream-one + downloadSettings conflict + xmux mutual exclusion + Iran sinkhole
    bad = audit_xhttp_config(
        {
            "host": "10.10.34.35",
            "path": "/api/v2/assets",
            "mode": "stream-one",
            "extra": {
                "downloadSettings": {"address": "10.10.34.36", "port": 443},
                "xmux": {
                    "maxConcurrency": "4-6",
                    "maxConnections": "2-4",
                    "hMaxReusableSecs": "7200",
                    "hKeepAlivePeriod": -1,
                },
                "uplinkDataPlacement": "header",
                "uplinkDataKey": "X-Tok",
                "xPaddingObfsMode": True,
                "xPaddingPlacement": "header",
                "xPaddingHeader": "X-Tok",
                "scMaxEachPostBytes": 1000000,
                "serverMaxHeaderBytes": 8192,
            },
        },
        role="outbound",
        core="xray",
    )
    codes = {f["code"] for f in bad["findings"]}
    assert not bad["passed"]
    assert "IRAN_SINKHOLE_ADDRESS" in codes
    assert "STREAM_ONE_DOWNLOAD_SETTINGS_CONFLICT" in codes
    assert "XMUX_CONCURRENCY_CONNECTIONS_MUTUAL_EXCLUSION" in codes
    assert "UPLINK_PLACEMENT_REQUIRES_PACKET_UP" in codes
    assert "UPLINK_HEADER_431_OVERFLOW" in codes
    assert "PLACEMENT_KEY_COLLISION" in codes
    assert "XMUX_LONG_REUSE_STALL_RISK" in codes
    assert "XMUX_KEEPALIVE_DISABLED_IDLE_DRIFT" in codes

    # 2. sing-box core with downloadSettings must fail
    sb_bad = audit_xhttp_config(
        {
            "host": "up.cdn-edge.example",
            "path": "/api",
            "mode": "packet-up",
            "extra": {"downloadSettings": {"address": "dl.cdn-edge.example", "port": 443}},
        },
        role="outbound",
        core="sing-box",
    )
    assert not sb_bad["passed"]
    assert any(f["code"] == "NON_XRAY_DOWNLOAD_SETTINGS_UNSUPPORTED" for f in sb_bad["findings"])


def test_live_loopback_asymmetric_cdn_split() -> None:
    res = verify_xhttp_xmux(
        scenario="iran-cdn-asymmetric-split",
        uplink_host="up.cdn-edge.example",
        downlink_host="dl.cdn-edge.example",
        target_os="linux",
    )
    assert res["status"] == "ok"
    assert res["passed"] is True
    assert res["score"] >= 90
    gate = res["loopback_gate"]
    assert gate["gate_name"] == "iran-cdn-asymmetric-split"
    assert gate["passed"] is True
    assert gate["sha256_match"] is True
    assert gate["uplink_chunks_sent"] == 3
    assert gate["tokenish_headers_verified"] == 3
    assert gate["negative_control_stream_one_rejected"] is True


def test_live_loopback_xmux_stall_recovery() -> None:
    res = asyncio.run(
        verify_xhttp_xmux_async(
            scenario="iran-dpi-xmux-stall-recovery",
            target_os="android-root",
        )
    )
    assert res["passed"] is True
    gate = res["loopback_gate"]
    assert gate["gate_name"] == "iran-dpi-xmux-stall-recovery"
    assert gate["passed"] is True
    assert gate["sha256_match"] is True
    assert gate["xmux_rotations"] == 1
    assert "slot-0" in gate["stalled_slots_quarantined"]
    assert "pref 9000" in " ".join(res["synthesized_bundle"]["selected_os_plan"]["commands"])


def test_live_loopback_cdn_header_limit_431_gate() -> None:
    res = verify_xhttp_xmux(
        scenario="cdn-header-limit-431-gate",
        target_os="windows",
    )
    assert res["passed"] is True
    gate = res["loopback_gate"]
    assert gate["gate_name"] == "cdn-header-limit-431-gate"
    assert gate["naive_oversized_status"] == 431
    assert all(code == 200 for code in gate["tuned_chunk_statuses"])
    assert gate["sha256_match"] is True
    assert "windivert-live" in " ".join(res["synthesized_bundle"]["selected_os_plan"]["commands"])


def test_synthesized_bundle_passes_client_and_server_audits() -> None:
    bundle = synthesize_xhttp_xmux_bundle(
        scenario="iran-cdn-asymmetric-split",
        uplink_host="up.cdn-edge.example",
        downlink_host="dl.cdn-edge.example",
        target_os="linux",
    )
    c_audit = audit_xhttp_config(
        bundle["xray_client"]["outbound"]["streamSettings"]["xhttpSettings"],
        role="outbound",
        core="xray",
    )
    s_audit = audit_xhttp_config(
        bundle["xray_server"]["inbound"]["streamSettings"]["xhttpSettings"],
        role="inbound",
        core="xray",
    )
    assert c_audit["passed"] is True
    assert s_audit["passed"] is True
    assert c_audit["score"] == 100
    assert set(bundle["os_deployment_plans"].keys()) == {"windows", "linux", "android-root"}


def test_mcp_tool_104_and_cli_108_wired() -> None:
    from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA
    from kdn.cli import cli

    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_xhttp_xmux_audit" in tool_names
    assert len(tool_names) >= 104

    server = KDNMCPServer()
    mcp_res = asyncio.run(
        server.dispatch_tool(
            "kdn_xhttp_xmux_audit",
            {"scenario": "iran-cdn-asymmetric-split", "target_os": "linux"},
        )
    )
    assert mcp_res["passed"] is True
    assert mcp_res["version"] == "2.84.0"

    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        ["xhttp-xmux-audit", "--scenario", "cdn-header-limit-431-gate", "--target-os", "windows"],
    )
    assert cli_res.exit_code == 0
    parsed = json.loads(cli_res.output)
    assert parsed["passed"] is True
    assert parsed["loopback_gate"]["naive_oversized_status"] == 431


def test_fastapi_route_and_supervised_workbench_section_33() -> None:
    from kdn.gui.app import app

    client = TestClient(app)
    resp = client.post(
        "/api/v2/eval/xhttp-xmux-audit",
        json={"scenario": "iran-dpi-xmux-stall-recovery", "target_os": "android-root"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["passed"] is True
    assert data["loopback_gate"]["xmux_rotations"] == 1

    wb = client.get("/supervised")
    assert wb.status_code == 200
    assert "sec-xhttp-xmux-audit" in wb.text
    assert "runXhttpXmuxAudit" in wb.text
