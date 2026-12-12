"""
Project KDN v1.3.0 — GUI Telemetry API v2 & Local AI Agent SDK Verification Suite
"""

from __future__ import annotations

import json

import httpx
import pytest
from fastapi import FastAPI

from kdn import __version__
from kdn.gui.telemetry import telemetry_router
from kdn.mcp.agent_sdk import (
    AutonomousBlackoutAgent,
    dispatch_agent_tool_call,
    export_ollama_tool_schemas,
    export_openai_tool_schemas,
)
from kdn.mcp.server import TOOLS_SCHEMA
from kdn.probe import ALL_BENCH_CARRIERS


def _create_test_app() -> FastAPI:
    app = FastAPI(title="KDN Telemetry Test App")
    app.include_router(telemetry_router)
    return app


@pytest.mark.asyncio
async def test_telemetry_v2_status_and_sse() -> None:
    app = _create_test_app()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.get("/api/v2/status")
        assert resp.status_code == 200
        data = resp.json()
        assert data["version"] == __version__
        assert data["mcp_tool_count"] == len(TOOLS_SCHEMA)
        assert set(data["carriers"]) == set(ALL_BENCH_CARRIERS)
        assert "os" in data["host_environment"]
        assert "arch" in data["host_environment"]

        sse_resp = await client.get("/api/v2/telemetry/stream", params={"max_events": 1, "interval_ms": 50})
        assert sse_resp.status_code == 200
        assert "text/event-stream" in sse_resp.headers["content-type"]
        assert "event: status" in sse_resp.text
        assert "data: " in sse_resp.text


@pytest.mark.asyncio
async def test_telemetry_v2_mcp_bridge() -> None:
    app = _create_test_app()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        list_resp = await client.post(
            "/api/v2/mcp",
            json={"jsonrpc": "2.0", "id": 10, "method": "tools/list"},
        )
        assert list_resp.status_code == 200
        list_body = list_resp.json()
        assert list_body["jsonrpc"] == "2.0"
        assert list_body["id"] == 10
        assert len(list_body["result"]["tools"]) == len(TOOLS_SCHEMA)

        call_resp = await client.post(
            "/api/v2/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "kdn_blackout_probe",
                    "arguments": {"offline_simulation": "dns-only"},
                },
            },
        )
        assert call_resp.status_code == 200
        call_body = call_resp.json()
        assert call_body["result"]["isError"] is False
        probe_data = json.loads(call_body["result"]["content"][0]["text"])
        assert probe_data["regime"] == "DNS_ONLY_SURVIVAL"


@pytest.mark.asyncio
async def test_telemetry_v2_magisk_generator() -> None:
    app = _create_test_app()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post(
            "/api/v2/magisk",
            json={
                "kdn_uid": 10444,
                "tproxy_port": 12555,
                "hotspot_iface": "ap0",
                "enable_hotspot_gateway": True,
            },
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["file_count"] == 5
        files = data["files"]
        assert set(files.keys()) == {
            "module.prop",
            "kdn-boot.conf",
            "post-fs-data.sh",
            "service.sh",
            "uninstall.sh",
        }
        assert "KDN_UID=10444" in files["kdn-boot.conf"]
        assert "KDN_HOTSPOT_IFACE=ap0" in files["kdn-boot.conf"]
        assert "ip rule add pref 9000" in files["service.sh"]


@pytest.mark.asyncio
async def test_telemetry_v2_live_benchmark() -> None:
    app = _create_test_app()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post(
            "/api/v2/bench",
            json={"carriers": ["fakehttp", "amnezia-udp"], "payload_bytes": 1024},
        )
        assert resp.status_code == 200
        report = resp.json()
        assert report["all_passed"] is True
        assert report["carriers_tested"] == 2
        assert report["fastest_carrier"] in {"fakehttp", "amnezia-udp"}
        assert len(report["results"]) == 2
        for entry in report["results"]:
            assert entry["ok"] is True
            assert entry["throughput_kbps"] > 0


def test_export_openai_and_ollama_tool_schemas() -> None:
    openai_schemas = export_openai_tool_schemas()
    ollama_schemas = export_ollama_tool_schemas()

    assert len(openai_schemas) == len(TOOLS_SCHEMA)
    assert len(ollama_schemas) == len(TOOLS_SCHEMA)

    expected_names = {t["name"] for t in TOOLS_SCHEMA}
    for bundle in (openai_schemas, ollama_schemas):
        seen_names = set()
        for item in bundle:
            assert item["type"] == "function"
            fn = item["function"]
            assert isinstance(fn["name"], str) and fn["name"]
            assert isinstance(fn["description"], str) and fn["description"]
            assert isinstance(fn["parameters"], dict)
            assert fn["parameters"].get("type") == "object"
            seen_names.add(fn["name"])
        assert seen_names == expected_names


@pytest.mark.asyncio
async def test_dispatch_agent_tool_call_and_autonomous_playbook() -> None:
    # Verify OpenAI-style JSON string arguments dispatch
    call_res = await dispatch_agent_tool_call(
        {
            "id": "call_001",
            "type": "function",
            "function": {
                "name": "kdn_keygen",
                "arguments": json.dumps({"seed_phrase": "kdn-v13-agent-test"}),
            },
        }
    )
    assert call_res["role"] == "tool"
    assert call_res["tool_call_id"] == "call_001"
    assert call_res["parsed"]["deterministic"] is True
    assert len(call_res["parsed"]["public_key_hex"]) == 64

    # Verify full AutonomousBlackoutAgent playbook under NIN blackout simulation
    agent = AutonomousBlackoutAgent()
    trace = await agent.run_playbook(offline_simulation="nin-blackout", run_benchmark=True)

    assert trace["regime"] == "NIN_INTRANET_ONLY"
    assert trace["recommended_plan"]["primary_carrier"] == "fakehttp"
    assert trace["recommended_plan"]["backup_carrier"] == "dns"
    assert [s["tool"] for s in trace["steps"]] == [
        "kdn_env_inspect",
        "kdn_blackout_probe",
        "kdn_os_hook_plan",
        "kdn_benchmark_carriers",
    ]
    assert trace["os_hook_plan"]["dry_run"] is True
    assert len(trace["os_hook_plan"]["plan"]["commands"]) > 0
    assert trace["benchmark"] is not None
    assert trace["benchmark"]["all_passed"] is True
    assert set(r["carrier"] for r in trace["benchmark"]["results"]) == {"fakehttp", "dns-txt"}
    assert len(trace["ready_commands"]) >= len(trace["os_hook_plan"]["plan"]["commands"])
    assert any("kdn" in cmd for cmd in trace["ready_commands"])
