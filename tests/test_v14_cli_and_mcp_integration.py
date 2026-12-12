"""
Project KDN v1.4.0 CLI & MCP Integration Tests
==============================================

Verifies:
- New MCP tools: `kdn_craft_sni_spoof`, `kdn_scan_snis`, `kdn_evasion_matrix`, `kdn_android_netd_bypass`
- New CLI commands: `kdn --json matrix`, `kdn --json android-netd`, `kdn --json scan-snis`
"""

from __future__ import annotations

import asyncio
import json

import pytest
from click.testing import CliRunner

import kdn
from kdn.cli.main import cli
from kdn.evasion import locate_tls_sni
from kdn.mcp.server import KDNMCPServer


@pytest.mark.asyncio
async def test_mcp_v14_sni_spoof_matrix_and_android_netd() -> None:
    assert tuple(int(x) for x in kdn.__version__.split(".")) >= (1, 4, 0)
    mcp = KDNMCPServer()

    # 1. kdn_craft_sni_spoof
    spoof = await mcp.dispatch_tool(
        "kdn_craft_sni_spoof",
        {
            "real_sni": "blocked.example.com",
            "fake_sni": "cdn.aparat.com",
            "mode": "hybrid",
            "profile": "firefox",
            "enable_fragment": True,
        },
    )
    assert spoof["mode"] == "hybrid"
    assert spoof["fake_sni"] == "cdn.aparat.com"
    assert spoof["packet_count"] >= 4
    assert spoof["delays_ms"][0] == 0

    # 2. kdn_evasion_matrix
    matrix = await mcp.dispatch_tool("kdn_evasion_matrix", {"target": "simulation://iran-filternet"})
    assert matrix["total"] >= 6
    assert matrix["passed_count"] >= 1
    assert matrix["recommended_strategy"] is not None

    # 3. kdn_android_netd_bypass
    sample_rules = (
        "0:\tfrom all lookup local\n"
        "13000:\tfrom all fwmark 0x10063/0x1ffff iif lo lookup wlan0\n"
    )
    netd = await mcp.dispatch_tool(
        "kdn_android_netd_bypass",
        {"ip_rule_output": sample_rules, "fwmark": "0x2000", "nfqueue_num": 200},
    )
    assert netd["active_table"] == "wlan0"
    assert netd["fwmark_hex"] == "0x2000"
    assert any("lookup wlan0" in cmd for cmd in netd["commands"]["apply"])
    assert any("NFQUEUE" in cmd for cmd in netd["commands"]["apply"])


@pytest.mark.asyncio
async def test_mcp_v14_scan_snis_against_loopback_mock() -> None:
    allowed = {"cdn.aparat.com", "api.arvancloud.ir"}

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            data = await asyncio.wait_for(reader.read(2048), timeout=2.0)
            loc = locate_tls_sni(data)
            if loc.is_tls_client_hello and loc.sni_hostname in allowed:
                writer.write(b"\x16\x03\x03\x00\x05\x02\x00\x00\x01\x00")
                await writer.drain()
            else:
                writer.write(b"\x15\x03\x03\x00\x02\x02\x28")
                await writer.drain()
        finally:
            writer.close()

    srv = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    try:
        mcp = KDNMCPServer()
        res = await mcp.dispatch_tool(
            "kdn_scan_snis",
            {
                "target_host": "127.0.0.1",
                "target_port": port,
                "candidates": ["cdn.aparat.com", "blocked.test", "api.arvancloud.ir"],
                "timeout": 2.0,
            },
        )
        assert res["tested"] == 3
        assert res["passed_count"] == 2
        assert set(res["passed_snis"]) == allowed
    finally:
        srv.close()
        await srv.wait_closed()


def test_cli_v14_matrix_and_android_netd() -> None:
    runner = CliRunner()

    res_matrix = runner.invoke(cli, ["--json", "matrix"])
    assert res_matrix.exit_code == 0, res_matrix.output
    data_m = json.loads(res_matrix.output)
    assert data_m["total"] >= 6
    assert data_m["passed_count"] >= 1
    assert data_m["recommended_strategy"] is not None

    res_netd = runner.invoke(
        cli,
        ["--json", "android-netd", "--table", "rmnet_data0", "--fwmark", "0x2000"],
    )
    assert res_netd.exit_code == 0, res_netd.output
    data_n = json.loads(res_netd.output)
    assert data_n["active_table"] == "rmnet_data0"
    assert any("lookup rmnet_data0" in cmd for cmd in data_n["commands"]["apply"])
