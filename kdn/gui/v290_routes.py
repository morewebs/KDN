"""
Project KDN v2.90.0 — FastAPI Routes for NaiveProxy & Caddy Decoy Active-Probe
Auditor (`kdn.gui.v290_routes`)
==============================================================================

Exposes:
  - `POST /api/v2/eval/naiveproxy-audit`
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse


v290_router = APIRouter()


@v290_router.post("/api/v2/eval/naiveproxy-audit")
async def api_naiveproxy_audit(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.carriers.naiveproxy_auditor import verify_naiveproxy_audit_async

    res = await verify_naiveproxy_audit_async(
        scenario=str(payload.get("scenario", "caddy-forwardproxy-active-probe-decoy")).strip(),
        target_os=str(payload.get("target_os", "linux")).strip().lower(),
        custom_profile=payload.get("custom_profile"),
    )
    return JSONResponse(res)


__all__ = ["v290_router"]
