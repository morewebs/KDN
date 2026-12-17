"""
Project KDN v4.3.0 — FastAPI Routes for Multi-Turn Local-LLM Autonomous Recovery
Loop & Ed25519-Signed Drill-Ledger Export / Fleet-Diff Bundle
(`kdn.gui.v430_routes`)
================================================================================

Exposes:
  - `POST /api/v2/eval/v430-multiturn-ledger-bundle`
  - `POST /api/v2/mcp/v430-multiturn-stream` (`text/event-stream`, MCP 2026-07-28)
"""

from __future__ import annotations

from typing import Any, AsyncIterator, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse, StreamingResponse


v430_router = APIRouter()


@v430_router.post("/api/v2/eval/v430-multiturn-ledger-bundle")
async def api_v430_multiturn_ledger_bundle(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.mcp.v430_multiturn_ledger_bundle import run_v430_multiturn_ledger_bundle_async

    res = await run_v430_multiturn_ledger_bundle_async(
        backend=str(payload.get("backend", "ollama")).strip().lower(),
        model=payload.get("model"),
        endpoint=payload.get("endpoint"),
        scenario=str(payload.get("scenario", "iran-phased-nin-blackout-drill")).strip(),
        target_os=str(payload.get("target_os", "linux")).strip().lower(),
        max_turns=int(payload.get("max_turns", 4)),
        max_tool_calls=int(payload.get("max_tool_calls", 8)),
        max_tokens_budget=int(payload.get("max_tokens_budget", 8192)),
        live_probe=bool(payload.get("live_probe", False)),
        allow_lan=bool(payload.get("allow_lan", False)),
        allow_remote=bool(payload.get("allow_remote", False)),
        timeout_s=float(payload.get("timeout_s", 5.0)),
        progress_token=str(payload.get("progress_token", "kdn-v430-multiturn-1")),
        host_id=str(payload.get("host_id", "kdn-node-primary")),
        peer_host_id=str(payload.get("peer_host_id", "kdn-node-canary")),
        ledger_path=str(payload.get("ledger_path", ":memory:")),
    )
    return JSONResponse(res)


@v430_router.post("/api/v2/mcp/v430-multiturn-stream")
async def api_v430_mcp_multiturn_stream(payload: Dict[str, Any]) -> StreamingResponse:
    from kdn.mcp.v420_live_llm_sse_ledger import MCP_STREAMABLE_PROTOCOL_VERSION
    from kdn.mcp.v430_multiturn_ledger_bundle import run_v430_multiturn_ledger_bundle_async

    res = await run_v430_multiturn_ledger_bundle_async(
        backend=str(payload.get("backend", "ollama")).strip().lower(),
        model=payload.get("model"),
        endpoint=payload.get("endpoint"),
        scenario=str(payload.get("scenario", "iran-phased-nin-blackout-drill")).strip(),
        target_os=str(payload.get("target_os", "linux")).strip().lower(),
        max_turns=int(payload.get("max_turns", 4)),
        max_tool_calls=int(payload.get("max_tool_calls", 8)),
        max_tokens_budget=int(payload.get("max_tokens_budget", 8192)),
        live_probe=bool(payload.get("live_probe", False)),
        allow_lan=bool(payload.get("allow_lan", False)),
        allow_remote=bool(payload.get("allow_remote", False)),
        timeout_s=float(payload.get("timeout_s", 5.0)),
        progress_token=str(payload.get("progress_token", "kdn-v430-sse-1")),
        host_id=str(payload.get("host_id", "kdn-node-primary")),
        peer_host_id=str(payload.get("peer_host_id", "kdn-node-canary")),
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


__all__ = ["v430_router"]
