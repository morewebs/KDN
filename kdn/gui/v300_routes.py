"""
Project KDN v3.0.0 — FastAPI Routes for Grand Blackout Readiness
Meta-Orchestrator & Multi-Tier Failover Matrix (`kdn.gui.v300_routes`)
======================================================================

Exposes:
  - `POST /api/v2/eval/v300-blackout-orchestrator`
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse


v300_router = APIRouter()


@v300_router.post("/api/v2/eval/v300-blackout-orchestrator")
async def api_v300_blackout_orchestrator(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.probe.v300_blackout_orchestrator import run_v300_blackout_orchestrator_async

    res = await run_v300_blackout_orchestrator_async(
        profile=str(payload.get("profile", "iran-nin-tiered-failover")).strip(),
        target_os=str(payload.get("target_os", "linux")).strip().lower(),
        min_go_score=float(payload.get("min_go_score", 92.0)),
    )
    return JSONResponse(res)


__all__ = ["v300_router"]
