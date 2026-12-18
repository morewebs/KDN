"""
Project KDN v5.4.0 — FastAPI Routes for Live Hardware Signer Driver Bridge &
Pre-Blackout Operator Kit Attestation Packager (`kdn.gui.v540_routes`)
============================================================================

Exposes:
  - `POST /api/v2/eval/v540-hardware-driver-bridge`
  - `GET /api/v2/eval/v540-hardware-driver-bridge/prometheus` (Prometheus 0.0.4)
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse, PlainTextResponse


v540_router = APIRouter()


@v540_router.post("/api/v2/eval/v540-hardware-driver-bridge")
async def api_v540_hardware_driver_bridge(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.router.v540_hardware_driver_bridge import run_v540_hardware_driver_bridge_async

    res = await run_v540_hardware_driver_bridge_async(
        live_probe=bool(payload.get("live_probe", True)),
        simulate_optical_jam=bool(payload.get("simulate_optical_jam", False)),
        acoustic_profile=str(payload.get("acoustic_profile", "audible")).strip().lower(),
        threshold=int(payload.get("threshold", 2)),
        total_operators=int(payload.get("total_operators", 3)),
    )
    return JSONResponse(res)


@v540_router.get("/api/v2/eval/v540-hardware-driver-bridge/prometheus")
async def api_v540_hardware_driver_bridge_prometheus() -> PlainTextResponse:
    from kdn.router.v540_hardware_driver_bridge import get_last_v540_prometheus_metrics

    return PlainTextResponse(
        content=get_last_v540_prometheus_metrics(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


__all__ = ["v540_router"]
