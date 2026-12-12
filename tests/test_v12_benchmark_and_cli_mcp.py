"""
Project KDN v1.2.0 — Carrier Benchmark Harness, MCP & CLI Integration Tests
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from kdn.cli.main import cli
from kdn.mcp.server import KDNMCPServer
from kdn.probe import CarrierBenchmarkHarness


@pytest.mark.asyncio
async def test_carrier_benchmark_harness_all_carriers() -> None:
    report = await CarrierBenchmarkHarness.run(payload_bytes=2048)
    assert report["all_passed"] is True
    assert report["carriers_tested"] >= 6
    assert report["fastest_carrier"] is not None
    by_name = {r["carrier"]: r for r in report["results"]}
    assert {"fakehttp", "splithttp", "amnezia-udp", "dns-txt", "dns-aaaa", "mesh-3hop"}.issubset(set(by_name.keys()))
    for r in report["results"]:
        assert r["ok"] is True
        assert r["throughput_kbps"] > 0


@pytest.mark.asyncio
async def test_mcp_benchmark_and_magisk_tools(tmp_path: Path) -> None:
    mcp = KDNMCPServer()
    tools = {t["name"] for t in (await mcp.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))["result"]["tools"]}
    assert {"kdn_benchmark_carriers", "kdn_build_magisk_module"} <= tools

    bench_resp = await mcp.handle_jsonrpc({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {"name": "kdn_benchmark_carriers", "arguments": {"carriers": ["fakehttp", "amnezia-udp"], "payload_bytes": 1024}},
    })
    bench_data = json.loads(bench_resp["result"]["content"][0]["text"])
    assert bench_data["all_passed"] is True
    assert bench_data["carriers_tested"] == 2

    magisk_dir = tmp_path / "magisk_out"
    magisk_resp = await mcp.handle_jsonrpc({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "kdn_build_magisk_module",
            "arguments": {"output_dir": str(magisk_dir), "hotspot_iface": "wlan1"},
        },
    })
    magisk_data = json.loads(magisk_resp["result"]["content"][0]["text"])
    assert "service.sh" in magisk_data["files"]
    assert (magisk_dir / "service.sh").exists()


def test_cli_bench_and_magisk_build(tmp_path: Path) -> None:
    runner = CliRunner()
    out_dir = tmp_path / "cli_magisk"
    res = runner.invoke(cli, ["--json", "magisk-build", "--out", str(out_dir), "--kdn-uid", "10400"])
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert "module.prop" in data["files"]
    assert (out_dir / "kdn-boot.conf").exists()

    bench_res = runner.invoke(cli, ["--json", "bench", "--carrier", "amnezia-udp", "--bytes", "1024"])
    assert bench_res.exit_code == 0, bench_res.output
    bdata = json.loads(bench_res.output)
    assert bdata["all_passed"] is True
    assert bdata["results"][0]["carrier"] == "amnezia-udp"
