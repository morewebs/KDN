"""
Project KDN v4.0.0 — FastAPI Routes for Autonomous Local-AI Blackout Drill
Runner & End-to-End MCP Playbook Harness (`kdn.gui.v400_routes`)
==========================================================================

Exposes:
  - `POST /api/v2/eval/v400-blackout-drill`
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse


v400_router = APIRouter()


@v400_router.post("/api/v2/eval/v400-blackout-drill")
async def api_v400_blackout_drill(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.mcp.v400_blackout_drill_runner import (
        run_v400_blackout_drill_async,
    )

    res = await run_v400_blackout_drill_async(
        scenario=str(payload.get("scenario", "iran-phased-nin-blackout-drill")).strip(),
        target_os=str(payload.get("target_os", "linux")).strip().lower(),
        autonomy_mode=str(payload.get("autonomy_mode", "dry_run")).strip().lower(),
        approve_high_risk=bool(payload.get("approve_high_risk", False)),
        host=payload.get("host"),
    )
    return JSONResponse(res)


__all__ = ["v400_router"]
