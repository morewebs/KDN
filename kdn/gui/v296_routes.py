"""
Project KDN v2.96.0 — FastAPI Routes for Trojan-GFW / Trojan-Go &
WebSocket-Mux + CDN Fallback Active-Probe Hygiene Auditor
(`kdn.gui.v296_routes`)
=================================================================

Exposes:
  - `POST /api/v2/eval/trojan-cdn-audit`
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse


v296_router = APIRouter()


@v296_router.post("/api/v2/eval/trojan-cdn-audit")
async def api_trojan_cdn_audit(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.carriers.trojan_cdn_auditor import verify_trojan_audit_async

    res = await verify_trojan_audit_async(
        scenario=str(payload.get("scenario", "trojan-gfw-fallback-alpn-hardening")).strip(),
        target_os=str(payload.get("target_os", "linux")).strip().lower(),
        custom_profile=payload.get("custom_profile"),
    )
    return JSONResponse(res)


__all__ = ["v296_router"]
