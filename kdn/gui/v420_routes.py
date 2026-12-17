"""
Project KDN v4.2.0 — FastAPI Routes for Live Ollama/vLLM Adapter,
MCP 2026-07-28 Streamable HTTP Progress SSE & Persistent Signed Drill-Ledger
(`kdn.gui.v420_routes`)
=============================================================================

Exposes:
  - `POST /api/v2/eval/v420-live-llm-sse-ledger`
  - `POST /api/v2/mcp/v420-stream-progress` (`text/event-stream`, MCP 2026-07-28)
"""

from __future__ import annotations

from typing import Any, AsyncIterator, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse, StreamingResponse


v420_router = APIRouter()


@v420_router.post("/api/v2/eval/v420-live-llm-sse-ledger")
async def api_v420_live_llm_sse_ledger(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.mcp.v420_live_llm_sse_ledger import run_v420_live_llm_sse_ledger_async

    res = await run_v420_live_llm_sse_ledger_async(
        backend=str(payload.get("backend", "ollama")).strip().lower(),
        model=payload.get("model"),
        endpoint=payload.get("endpoint"),
        scenario=str(payload.get("scenario", "iran-phased-nin-blackout-drill")).strip(),
        target_os=str(payload.get("target_os", "linux")).strip().lower(),
        live_probe=bool(payload.get("live_probe", False)),
        allow_lan=bool(payload.get("allow_lan", False)),
        allow_remote=bool(payload.get("allow_remote", False)),
        timeout_s=float(payload.get("timeout_s", 3.0)),
        progress_token=payload.get("progress_token", "kdn-v420-progress-1"),
        ledger_path=str(payload.get("ledger_path", ":memory:")),
    )
    return JSONResponse(res)


@v420_router.post("/api/v2/mcp/v420-stream-progress")
async def api_v420_mcp_stream_progress(payload: Dict[str, Any]) -> StreamingResponse:
    from kdn.mcp.v420_live_llm_sse_ledger import (
        MCP_STREAMABLE_PROTOCOL_VERSION,
        run_v420_live_llm_sse_ledger_async,
    )

    res = await run_v420_live_llm_sse_ledger_async(
        backend=str(payload.get("backend", "ollama")).strip().lower(),
        model=payload.get("model"),
        endpoint=payload.get("endpoint"),
        scenario=str(payload.get("scenario", "iran-phased-nin-blackout-drill")).strip(),
        target_os=str(payload.get("target_os", "linux")).strip().lower(),
        live_probe=bool(payload.get("live_probe", False)),
        allow_lan=bool(payload.get("allow_lan", False)),
        allow_remote=bool(payload.get("allow_remote", False)),
        timeout_s=float(payload.get("timeout_s", 3.0)),
        progress_token=payload.get("progress_token", "kdn-v420-sse-1"),
        ledger_path=str(payload.get("ledger_path", ":memory:")),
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


__all__ = ["v420_router"]
