"""
Project KDN v3.6.0 — FastAPI Routes for Cross-Platform Pre-Blackout Canary
Watchdog Daemon & Magisk/KernelSU Module Packager (`kdn.gui.v360_routes`)
==========================================================================

Exposes:
  - `POST /api/v2/eval/v360-canary-watchdog-pack`
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse


v360_router = APIRouter()


@v360_router.post("/api/v2/eval/v360-canary-watchdog-pack")
async def api_v360_canary_watchdog_pack(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.platforms.v360_canary_watchdog_packager import (
        run_v360_canary_watchdog_pack_async,
    )

    res = await run_v360_canary_watchdog_pack_async(
        target_os=str(payload.get("target_os", "android-root")).strip().lower(),
        scenario=str(payload.get("scenario", "foci2026-pre-shutdown-cascade")).strip(),
        poll_interval_sec=int(payload.get("poll_interval_sec", 300)),
        battery_floor_pct=int(payload.get("battery_floor_pct", 20)),
        mesh_handoff_enabled=bool(payload.get("mesh_handoff_enabled", True)),
        run_escalation_drill=bool(payload.get("run_escalation_drill", True)),
    )
    return JSONResponse(res)


__all__ = ["v360_router"]
