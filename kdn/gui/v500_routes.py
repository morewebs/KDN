"""
Project KDN v5.0.0 — FastAPI Routes for Ed25519-Signed Control-Plane State
Snapshot Export, Air-Gapped Standby Cold-Boot Recovery & Anti-Rollback Verifier
(`kdn.gui.v500_routes`)
===============================================================================

Exposes:
  - `POST /api/v2/eval/v500-control-plane-recovery`
  - `GET /api/v2/eval/v500-control-plane-recovery/prometheus` (Prometheus 0.0.4)
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse, PlainTextResponse


v500_router = APIRouter()


@v500_router.post("/api/v2/eval/v500-control-plane-recovery")
async def api_v500_control_plane_recovery(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.router.v500_control_plane_recovery import run_v500_control_plane_recovery_async

    res = await run_v500_control_plane_recovery_async(
        initial_policy_epoch=int(payload.get("initial_policy_epoch", 5)),
        canary_os=str(payload.get("canary_os", "android-root")).strip().lower(),
        simulate_canary_failure=bool(payload.get("simulate_canary_failure", True)),
        simulate_optical_jam=bool(payload.get("simulate_optical_jam", False)),
        optical_drop_rate=float(payload.get("optical_drop_rate", 0.2)),
        acoustic_profile=str(payload.get("acoustic_profile", "audible")).strip().lower(),
        autonomy_mode=str(payload.get("autonomy_mode", "supervised")).strip().lower(),
        algorithm=str(payload.get("algorithm", "discounted_thompson")).strip().lower(),
    )
    return JSONResponse(res)


@v500_router.get("/api/v2/eval/v500-control-plane-recovery/prometheus")
async def api_v500_control_plane_recovery_prometheus() -> PlainTextResponse:
    from kdn.router.v500_control_plane_recovery import get_last_v500_prometheus_metrics

    return PlainTextResponse(
        content=get_last_v500_prometheus_metrics(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


__all__ = ["v500_router"]
