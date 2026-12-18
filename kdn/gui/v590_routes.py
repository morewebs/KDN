"""
Project KDN v5.9.0 — FastAPI Routes for Automated Edge-Node Receipt &
Revocation-Gossip Watchdog Packager (`kdn.gui.v590_routes`)
=====================================================================

Exposes:
  - `POST /api/v2/eval/v590-edge-convergence-packager`
  - `GET /api/v2/eval/v590-edge-convergence-packager/prometheus` (Prometheus 0.0.4)
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse, PlainTextResponse


v590_router = APIRouter()


@v590_router.post("/api/v2/eval/v590-edge-convergence-packager")
async def api_v590_edge_convergence_packager(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.platforms.v590_edge_convergence_packager import (
        run_v590_edge_convergence_packager_async,
    )

    res = await run_v590_edge_convergence_packager_async(
        target_os=str(payload.get("target_os", "all")),
        poll_interval_sec=int(payload.get("poll_interval_sec", 60)),
        battery_floor_pct=int(payload.get("battery_floor_pct", 15)),
        cutover_epoch=int(payload.get("cutover_epoch", 8)),
        revocation_epoch=int(payload.get("revocation_epoch", 4)),
        target_asn=str(payload.get("target_asn", "AS197207-MCI")),
        run_live_convergence_drill=bool(payload.get("run_live_convergence_drill", True)),
    )
    return JSONResponse(res)


@v590_router.get("/api/v2/eval/v590-edge-convergence-packager/prometheus")
async def api_v590_edge_convergence_packager_prometheus() -> PlainTextResponse:
    from kdn.platforms.v590_edge_convergence_packager import (
        get_last_v590_prometheus_metrics,
    )

    return PlainTextResponse(
        content=get_last_v590_prometheus_metrics(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


__all__ = ["v590_router"]
