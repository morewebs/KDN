"""
KDN Live GUI Telemetry & API v2 Router (`kdn.gui.telemetry`)
============================================================

FastAPI `APIRouter(prefix="/api/v2", tags=["telemetry"])` providing live
JSON-RPC 2.0 MCP bridging, real-time carrier loopback benchmarking,
Rooted Android Magisk/KernelSU module generation, host status inspection,
and Server-Sent Events (SSE) telemetry streaming.
"""

from __future__ import annotations

import asyncio
import json
import time
from dataclasses import asdict
from typing import Any, AsyncIterator, Dict, List, Optional

from fastapi import APIRouter, Query
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field

from kdn import __engine_name__, __version__
from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA
from kdn.platforms import MagiskModuleConfig, build_magisk_module_files, detect_host_environment
from kdn.probe import ALL_BENCH_CARRIERS, CarrierBenchmarkHarness


telemetry_router = APIRouter(prefix="/api/v2", tags=["telemetry"])
_mcp_server = KDNMCPServer()


class BenchRequest(BaseModel):
    carriers: Optional[List[str]] = Field(
        default=None,
        description="Subset of carriers to benchmark; defaults to all carriers.",
    )
    payload_bytes: int = Field(
        default=4096,
        ge=64,
        le=1048576,
        description="Encrypted echo payload size in bytes.",
    )


class MagiskRequest(BaseModel):
    module_id: str = "kdn_blackout_engine"
    module_name: str = "Project KDN Blackout Bypass Engine"
    version: str = "v1.1.0"
    version_code: int = 110
    kdn_uid: int = 10250
    tproxy_port: int = 12345
    dns_port: int = 5353
    fwmark: str = "0x2000"
    route_table: int = 200
    enable_hotspot_gateway: bool = True
    hotspot_iface: str = "wlan1"
    normalize_ttl: int = 64


def _build_status_payload() -> Dict[str, Any]:
    return {
        "engine": __engine_name__,
        "version": __version__,
        "timestamp": int(time.time()),
        "host_environment": detect_host_environment(),
        "mcp_tool_count": len(TOOLS_SCHEMA),
        "mcp_tools": [t["name"] for t in TOOLS_SCHEMA],
        "carriers": list(ALL_BENCH_CARRIERS),
    }


@telemetry_router.get("/status")
async def get_status() -> JSONResponse:
    """Return live host environment, KDN version, MCP tool count, and carrier catalog."""
    return JSONResponse(_build_status_payload())


@telemetry_router.post("/mcp")
async def mcp_bridge(payload: Dict[str, Any]) -> JSONResponse:
    """Direct JSON-RPC 2.0 bridge forwarding requests to `KDNMCPServer().handle_jsonrpc(...)`."""
    resp = await _mcp_server.handle_jsonrpc(payload)
    if resp is None:
        return JSONResponse({"status": "accepted"})
    return JSONResponse(resp)


@telemetry_router.post("/bench")
async def run_benchmark(req: Optional[BenchRequest] = None) -> JSONResponse:
    """Run live encrypted loopback benchmarks across selected KDN carriers."""
    params = req or BenchRequest()
    report = await CarrierBenchmarkHarness.run(
        carriers=params.carriers,
        payload_bytes=params.payload_bytes,
    )
    return JSONResponse(report)


@telemetry_router.post("/magisk")
async def generate_magisk_module(req: Optional[MagiskRequest] = None) -> JSONResponse:
    """Generate Rooted Android Magisk / KernelSU module scripts as JSON."""
    params = req or MagiskRequest()
    cfg = MagiskModuleConfig(
        module_id=params.module_id,
        module_name=params.module_name,
        version=params.version,
        version_code=params.version_code,
        kdn_uid=params.kdn_uid,
        tproxy_port=params.tproxy_port,
        dns_port=params.dns_port,
        fwmark=params.fwmark,
        route_table=params.route_table,
        enable_hotspot_gateway=params.enable_hotspot_gateway,
        hotspot_iface=params.hotspot_iface,
        normalize_ttl=params.normalize_ttl,
    )
    files = build_magisk_module_files(cfg)
    return JSONResponse(
        {
            "config": asdict(cfg),
            "file_count": len(files),
            "files": files,
        }
    )


@telemetry_router.get("/telemetry/stream")
async def telemetry_sse_stream(
    interval_ms: int = Query(default=1000, ge=50, le=60000),
    max_events: int = Query(default=1, ge=1, le=100),
) -> StreamingResponse:
    """Server-Sent Events (SSE) stream emitting live KDN telemetry status snapshots."""

    async def event_generator() -> AsyncIterator[str]:
        for seq in range(1, max_events + 1):
            payload = _build_status_payload()
            payload["seq"] = seq
            yield f"event: status\ndata: {json.dumps(payload)}\n\n"
            if seq < max_events:
                await asyncio.sleep(interval_ms / 1000.0)

    return StreamingResponse(event_generator(), media_type="text/event-stream")
