"""
Project KDN v2.92.0 — FastAPI Routes for Cloudflare WARP / MASQUE-Plus &
WireGuard-in-WireGuard (AmneziaWG) Endpoint Hygiene & Nested-MTU Auditor
(`kdn.gui.v292_routes`)
========================================================================

Exposes:
  - `POST /api/v2/eval/warp-masque-audit`
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse


v292_router = APIRouter()


@v292_router.post("/api/v2/eval/warp-masque-audit")
async def api_warp_masque_audit(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.carriers.warp_masque_auditor import verify_warp_masque_audit_async

    res = await verify_warp_masque_audit_async(
        scenario=str(payload.get("scenario", "warp-masque-h3-to-h2-fragment")).strip(),
        target_os=str(payload.get("target_os", "linux")).strip().lower(),
        custom_profile=payload.get("custom_profile"),
    )
    return JSONResponse(res)


__all__ = ["v292_router"]
