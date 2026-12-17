"""
Project KDN v3.5.0 — FastAPI Routes for FOCI-2026 Pre-Blackout Canary Detector
& Phased Shutdown Auto-Staging Engine (`kdn.gui.v350_routes`)
==============================================================================

Exposes:
  - `POST /api/v2/eval/v350-pre-blackout-canary`
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse


v350_router = APIRouter()


@v350_router.post("/api/v2/eval/v350-pre-blackout-canary")
async def api_v350_pre_blackout_canary(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.probe.v310_attestation_packager import DEFAULT_OPERATOR_SEED
    from kdn.probe.v350_pre_blackout_canary import (
        run_v350_pre_blackout_canary_async,
    )

    res = await run_v350_pre_blackout_canary_async(
        scenario=str(payload.get("scenario", "foci2026-pre-shutdown-cascade")).strip(),
        target_os=str(payload.get("target_os", "linux")).strip().lower(),
        auto_stage=bool(payload.get("auto_stage", True)),
        operator_seed=str(payload.get("operator_seed", DEFAULT_OPERATOR_SEED)),
    )
    return JSONResponse(res)


__all__ = ["v350_router"]
