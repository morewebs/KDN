"""
Project KDN v4.5.0 — FastAPI Routes for Persistent Fleet Ledger SQLite Store,
Longitudinal Drift Detector & Live Multi-Node Remediation MCP 2026-07-28 SSE
(`kdn.gui.v450_routes`)
=============================================================================

Exposes:
  - `POST /api/v2/eval/v450-fleet-ledger-store`
  - `POST /api/v2/mcp/v450-fleet-remediate-stream` (`text/event-stream`, MCP 2026-07-28)
  - `GET /api/v2/eval/v450-fleet-ledger-store/prometheus` (Prometheus 0.0.4)
"""

from __future__ import annotations

from typing import Any, AsyncIterator, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse, PlainTextResponse, StreamingResponse


v450_router = APIRouter()


@v450_router.post("/api/v2/eval/v450-fleet-ledger-store")
async def api_v450_fleet_ledger_store(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.mcp.v450_fleet_ledger_store_sse import run_v450_fleet_ledger_store_async

    res = await run_v450_fleet_ledger_store_async(
        backend=str(payload.get("backend", "ollama")).strip().lower(),
        model=payload.get("model"),
        endpoint=payload.get("endpoint"),
        scenario=str(payload.get("scenario", "iran-phased-nin-blackout-drill")).strip(),
        rounds=int(payload.get("rounds", 3)),
        ledger_path=str(payload.get("ledger_path", ":memory:")),
        simulate_asn_drift=bool(payload.get("simulate_asn_drift", True)),
        include_rogue_node=bool(payload.get("include_rogue_node", True)),
        auto_remediate=bool(payload.get("auto_remediate", True)),
        max_turns=int(payload.get("max_turns", 4)),
        progress_token=payload.get("progress_token", "kdn-v450-fleet-sse-1"),
        live_probe=bool(payload.get("live_probe", False)),
        allow_lan=bool(payload.get("allow_lan", False)),
    )
    return JSONResponse(res)


@v450_router.post("/api/v2/mcp/v450-fleet-remediate-stream")
async def api_v450_mcp_fleet_remediate_stream(payload: Dict[str, Any]) -> StreamingResponse:
    from kdn.mcp.v420_live_llm_sse_ledger import MCP_STREAMABLE_PROTOCOL_VERSION
    from kdn.mcp.v450_fleet_ledger_store_sse import run_v450_fleet_ledger_store_async

    res = await run_v450_fleet_ledger_store_async(
        backend=str(payload.get("backend", "ollama")).strip().lower(),
        model=payload.get("model"),
        endpoint=payload.get("endpoint"),
        scenario=str(payload.get("scenario", "iran-phased-nin-blackout-drill")).strip(),
        rounds=int(payload.get("rounds", 3)),
        ledger_path=str(payload.get("ledger_path", ":memory:")),
        simulate_asn_drift=bool(payload.get("simulate_asn_drift", True)),
        include_rogue_node=bool(payload.get("include_rogue_node", True)),
        auto_remediate=True,
        max_turns=int(payload.get("max_turns", 4)),
        progress_token=payload.get("progress_token", "kdn-v450-sse-stream-1"),
        live_probe=bool(payload.get("live_probe", False)),
        allow_lan=bool(payload.get("allow_lan", False)),
    )
    frames = (res.get("remediation_sse") or {}).get("sse_frames") or []

    async def _event_gen() -> AsyncIterator[str]:
        for frame in frames:
            yield frame

    return StreamingResponse(
        _event_gen(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "MCP-Protocol-Version": MCP_STREAMABLE_PROTOCOL_VERSION,
        },
    )


@v450_router.get("/api/v2/eval/v450-fleet-ledger-store/prometheus")
async def api_v450_fleet_ledger_store_prometheus() -> PlainTextResponse:
    from kdn.mcp.v450_fleet_ledger_store_sse import get_last_v450_prometheus_metrics

    return PlainTextResponse(
        content=get_last_v450_prometheus_metrics(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


__all__ = ["v450_router"]
