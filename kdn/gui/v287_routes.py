"""
Project KDN v2.87.0 — FastAPI Routes for Active-Probe & Decoy-Certificate
Fallback Auditor (`kdn.gui.v287_routes`)
=========================================================================

Exposes:
  - `POST /api/v2/eval/active-probe-audit`
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse


v287_router = APIRouter()


@v287_router.post("/api/v2/eval/active-probe-audit")
async def api_active_probe_audit(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.carriers.active_probe_auditor import verify_active_probe_async

    res = await verify_active_probe_async(
        scenario=str(payload.get("scenario", "shadowtls-v3-strict-active-probe")).strip(),
        target_os=str(payload.get("target_os", "linux")).strip().lower(),
        custom_shadowtls=payload.get("custom_shadowtls"),
        custom_reality=payload.get("custom_reality"),
        custom_webtunnel=payload.get("custom_webtunnel"),
    )
    return JSONResponse(res)


__all__ = ["v287_router"]
