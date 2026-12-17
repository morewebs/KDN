"""
Project KDN v5.1.0 — FastAPI Routes for Multi-Operator Threshold Quorum
Signing (M-of-N Ed25519 Root Rotation & Compromised-Key Revocation Lists)
(`kdn.gui.v510_routes`)
=========================================================================

Exposes:
  - `POST /api/v2/eval/v510-threshold-quorum-rotation`
  - `GET /api/v2/eval/v510-threshold-quorum-rotation/prometheus` (Prometheus 0.0.4)
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse, PlainTextResponse


v510_router = APIRouter()


@v510_router.post("/api/v2/eval/v510-threshold-quorum-rotation")
async def api_v510_threshold_quorum_rotation(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.router.v510_threshold_quorum_rotation import run_v510_threshold_quorum_rotation_async

    res = await run_v510_threshold_quorum_rotation_async(
        threshold=int(payload.get("threshold", 2)),
        total_operators=int(payload.get("total_operators", 3)),
        initial_policy_epoch=int(payload.get("initial_policy_epoch", 5)),
        canary_os=str(payload.get("canary_os", "android-root")).strip().lower(),
        simulate_optical_jam=bool(payload.get("simulate_optical_jam", False)),
        optical_drop_rate=float(payload.get("optical_drop_rate", 0.2)),
        acoustic_profile=str(payload.get("acoustic_profile", "audible")).strip().lower(),
        autonomy_mode=str(payload.get("autonomy_mode", "supervised")).strip().lower(),
        algorithm=str(payload.get("algorithm", "discounted_thompson")).strip().lower(),
    )
    return JSONResponse(res)


@v510_router.get("/api/v2/eval/v510-threshold-quorum-rotation/prometheus")
async def api_v510_threshold_quorum_rotation_prometheus() -> PlainTextResponse:
    from kdn.router.v510_threshold_quorum_rotation import get_last_v510_prometheus_metrics

    return PlainTextResponse(
        content=get_last_v510_prometheus_metrics(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


__all__ = ["v510_router"]
