"""
Project KDN v2.94.0 — FastAPI Routes for TUIC v5 + Juicity + Mieru Multiplexed
TCP/UDP & Congestion-Control Active-Probe Hygiene Auditor
(`kdn.gui.v294_routes`)
==============================================================================

Exposes:
  - `POST /api/v2/eval/tuic-juicity-mieru-audit`
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse


v294_router = APIRouter()


@v294_router.post("/api/v2/eval/tuic-juicity-mieru-audit")
async def api_tuic_juicity_mieru_audit(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.carriers.tuic_juicity_mieru_auditor import verify_tjm_audit_async

    res = await verify_tjm_audit_async(
        scenario=str(payload.get("scenario", "tuic-v5-bbr-replay-hardening")).strip(),
        target_os=str(payload.get("target_os", "linux")).strip().lower(),
        custom_profile=payload.get("custom_profile"),
    )
    return JSONResponse(res)


__all__ = ["v294_router"]
