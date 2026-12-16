"""
Project KDN v2.83.0 — FastAPI Routes for Xray-core FinalMask UDP/TCP Header
Obfuscation & Iran DPI Protocol-Whitelist Auditor (`kdn.gui.v283_routes`)
===========================================================================

Exposes:
  - `POST /api/v2/eval/finalmask-audit`
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse


v283_router = APIRouter()


@v283_router.post("/api/v2/eval/finalmask-audit")
async def api_finalmask_audit(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.carriers.finalmask_auditor import verify_finalmask_chain_async

    res = await verify_finalmask_chain_async(
        scenario=str(payload.get("scenario", "iran-udp-whitelist-mkcp-dns")).strip(),
        sni=str(payload.get("sni", "www.microsoft.com")).strip(),
        target_os=str(payload.get("target_os", "linux")).strip().lower(),
        dns_cover_domain=str(payload.get("dns_cover_domain", "cdn.aparat.com")).strip(),
    )
    return JSONResponse(res)


__all__ = ["v283_router"]
