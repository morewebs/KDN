"""
Project KDN v2.53.0 — FastAPI Routes & Real-Time SSE Stream for Drift-Aware Bandit Scheduler
(`kdn.gui.v253_routes`)
"""

from __future__ import annotations

import asyncio
import json
from typing import Any, AsyncIterator, Dict, Optional

from fastapi import APIRouter
from fastapi.responses import JSONResponse, StreamingResponse

from ..router.bandit_scheduler import (
    GLOBAL_BANDIT_EVENT_BUS,
    build_bandit_scheduler_os_plan,
    run_live_bandit_scheduler_test,
)

v253_router = APIRouter(prefix="/api/v2/runtime", tags=["bandit-scheduler-v253"])


@v253_router.post("/bandit-scheduler")
async def api_bandit_scheduler(body: Optional[Dict[str, Any]] = None) -> JSONResponse:
    req = body or {}
    mode = str(req.get("mode", "live_test"))
    target_os = str(req.get("target_os", "linux"))
    if mode == "plan":
        return JSONResponse(
            {
                "ok": True,
                "os_plan": build_bandit_scheduler_os_plan(target_os=target_os),
                "recent_events": GLOBAL_BANDIT_EVENT_BUS.replay(limit=10),
            }
        )
    res = run_live_bandit_scheduler_test(
        algorithm=str(req.get("algorithm", "discounted_ucb")),
        target_os=target_os,
        network_context=str(req.get("network_context", "AS197207:SNI_DPI_FILTERED")),
    )
    return JSONResponse(res)


@v253_router.get("/bandit-stream")
async def api_bandit_sse_stream(
    replay: int = 5,
    max_events: int = 10,
    timeout_sec: float = 2.0,
) -> StreamingResponse:
    """
    Server-Sent Events (`text/event-stream`) stream of live `bandit_tick`,
    `drift_shock`, and `priority_reordered` events from `GLOBAL_BANDIT_EVENT_BUS`.
    """

    async def _event_gen() -> AsyncIterator[str]:
        sent = 0
        for evt in GLOBAL_BANDIT_EVENT_BUS.replay(limit=max(0, replay)):
            yield f"event: {evt['event']}\ndata: {json.dumps(evt)}\n\n"
            sent += 1
            if max_events > 0 and sent >= max_events:
                return

        q = GLOBAL_BANDIT_EVENT_BUS.subscribe()
        try:
            while max_events <= 0 or sent < max_events:
                try:
                    evt = await asyncio.wait_for(q.get(), timeout=max(0.1, timeout_sec))
                    yield f"event: {evt['event']}\ndata: {json.dumps(evt)}\n\n"
                    sent += 1
                except asyncio.TimeoutError:
                    yield f"event: heartbeat\ndata: {json.dumps({'event': 'heartbeat', 'sent': sent})}\n\n"
                    sent += 1
                    if max_events > 0 and sent >= max_events:
                        break
        finally:
            GLOBAL_BANDIT_EVENT_BUS.unsubscribe(q)

    return StreamingResponse(_event_gen(), media_type="text/event-stream")


__all__ = ["v253_router"]
