"""
Project KDN v2.86.0 — FastAPI Routes for sing-box 1.14+ AnyTLS & HTTP/3
CONNECT-UDP MASQUE Metadata-Leak & Fingerprint Auditor (`kdn.gui.v286_routes`)
==============================================================================

Exposes:
  - `POST /api/v2/eval/anytls-masque-audit`
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse


v286_router = APIRouter()


@v286_router.post("/api/v2/eval/anytls-masque-audit")
async def api_anytls_masque_audit(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.carriers.anytls_masque_auditor import verify_anytls_masque_async

    res = await verify_anytls_masque_async(
        scenario=str(payload.get("scenario", "anytls-1.14-metadata-leak-hardening")).strip(),
        target_os=str(payload.get("target_os", "linux")).strip().lower(),
        custom_anytls=payload.get("custom_anytls"),
        custom_masque=payload.get("custom_masque"),
    )
    return JSONResponse(res)


__all__ = ["v286_router"]
