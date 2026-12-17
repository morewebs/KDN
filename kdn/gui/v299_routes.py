"""
Project KDN v2.99.0 — FastAPI Routes for Domain-Fronting / CDN-Worker /
WebSocket-Tunnel & Host-SNI Parity Hygiene Auditor (`kdn.gui.v299_routes`)
==========================================================================

Exposes:
  - `POST /api/v2/eval/cdn-fronting-worker-audit`
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse


v299_router = APIRouter()


@v299_router.post("/api/v2/eval/cdn-fronting-worker-audit")
async def api_cdn_fronting_worker_audit(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.carriers.cdn_fronting_worker_auditor import verify_cdn_fronting_audit_async

    res = await verify_cdn_fronting_audit_async(
        scenario=str(payload.get("scenario", "cloudflare-worker-ws-custom-domain-hardening")).strip(),
        target_os=str(payload.get("target_os", "linux")).strip().lower(),
        custom_profile=payload.get("custom_profile"),
    )
    return JSONResponse(res)


__all__ = ["v299_router"]
