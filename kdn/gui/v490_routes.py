"""
Project KDN v4.9.0 — FastAPI Routes for Canary-Staged Multi-Wave Fleet Rollout,
Persistent WAL Bandit Penalty Store & MCP 2026-07-28 Wave-Progress SSE
(`kdn.gui.v490_routes`)
==============================================================================

Exposes:
  - `POST /api/v2/eval/v490-canary-wave-rollout`
  - `POST /api/v2/mcp/v490-wave-progress-stream` (`text/event-stream`, MCP 2026-07-28)
  - `GET /api/v2/eval/v490-canary-wave-rollout/prometheus` (Prometheus 0.0.4)
"""

from __future__ import annotations

from typing import Any, AsyncIterator, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse, PlainTextResponse, StreamingResponse


v490_router = APIRouter()


@v490_router.post("/api/v2/eval/v490-canary-wave-rollout")
async def api_v490_canary_wave_rollout(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.router.v490_canary_wave_rollout import run_v490_canary_wave_rollout_async

    res = await run_v490_canary_wave_rollout_async(
        initial_policy_epoch=int(payload.get("initial_policy_epoch", 5)),
        canary_os=str(payload.get("canary_os", "android-root")).strip().lower(),
        simulate_canary_failure=bool(payload.get("simulate_canary_failure", True)),
        min_wave_quorum=float(payload.get("min_wave_quorum", 1.0)),
        autonomy_mode=str(payload.get("autonomy_mode", "supervised")).strip().lower(),
        algorithm=str(payload.get("algorithm", "discounted_thompson")).strip().lower(),
        include_rogue_receipt=bool(payload.get("include_rogue_receipt", True)),
        progress_token=str(payload.get("progress_token", "kdn-v490-wave-rollout-1")),
    )
    return JSONResponse(res)


@v490_router.post("/api/v2/mcp/v490-wave-progress-stream")
async def api_v490_mcp_wave_progress_stream(payload: Dict[str, Any]) -> StreamingResponse:
    from kdn.mcp.v420_live_llm_sse_ledger import MCP_STREAMABLE_PROTOCOL_VERSION
    from kdn.router.v490_canary_wave_rollout import run_v490_canary_wave_rollout_async

    res = await run_v490_canary_wave_rollout_async(
        initial_policy_epoch=int(payload.get("initial_policy_epoch", 5)),
        canary_os=str(payload.get("canary_os", "android-root")).strip().lower(),
        simulate_canary_failure=bool(payload.get("simulate_canary_failure", True)),
        min_wave_quorum=float(payload.get("min_wave_quorum", 1.0)),
        autonomy_mode=str(payload.get("autonomy_mode", "supervised")).strip().lower(),
        algorithm=str(payload.get("algorithm", "discounted_thompson")).strip().lower(),
        include_rogue_receipt=bool(payload.get("include_rogue_receipt", True)),
        progress_token=str(payload.get("progress_token", "kdn-v490-sse-stream-1")),
    )
    frames = res.get("sse_frames") or []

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


@v490_router.get("/api/v2/eval/v490-canary-wave-rollout/prometheus")
async def api_v490_canary_wave_rollout_prometheus() -> PlainTextResponse:
    from kdn.router.v490_canary_wave_rollout import get_last_v490_prometheus_metrics

    return PlainTextResponse(
        content=get_last_v490_prometheus_metrics(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


__all__ = ["v490_router"]
