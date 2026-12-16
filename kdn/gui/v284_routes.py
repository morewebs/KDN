"""
Project KDN v2.84.0 — FastAPI Routes for XHTTP v2 `downloadSettings` & `XMUX`
Asymmetric CDN Stealth & Stall-Recovery Auditor (`kdn.gui.v284_routes`)
=============================================================================

Exposes:
  - `POST /api/v2/eval/xhttp-xmux-audit`
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse


v284_router = APIRouter()


@v284_router.post("/api/v2/eval/xhttp-xmux-audit")
async def api_xhttp_xmux_audit(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.carriers.xhttp_xmux_auditor import verify_xhttp_xmux_async

    res = await verify_xhttp_xmux_async(
        scenario=str(payload.get("scenario", "iran-cdn-asymmetric-split")).strip(),
        uplink_host=str(payload.get("uplink_host", "up.cdn-edge.example")).strip(),
        downlink_host=str(payload.get("downlink_host", "dl.cdn-edge.example")).strip(),
        path=str(payload.get("path", "/api/v2/assets")).strip(),
        target_os=str(payload.get("target_os", "linux")).strip().lower(),
    )
    return JSONResponse(res)


__all__ = ["v284_router"]
