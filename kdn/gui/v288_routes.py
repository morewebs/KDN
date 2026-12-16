"""
Project KDN v2.88.0 — FastAPI Routes for Hysteria 2 Brutal, Salamander/Gecko
& UDP Port-Hopping Auditor (`kdn.gui.v288_routes`)
============================================================================

Exposes:
  - `POST /api/v2/eval/hysteria2-audit`
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse


v288_router = APIRouter()


@v288_router.post("/api/v2/eval/hysteria2-audit")
async def api_hysteria2_audit(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.carriers.hysteria2_auditor import verify_hysteria2_audit_async

    res = await verify_hysteria2_audit_async(
        scenario=str(payload.get("scenario", "iran-cellular-udp-port-hop")).strip(),
        target_os=str(payload.get("target_os", "linux")).strip().lower(),
        custom_profile=payload.get("custom_profile"),
    )
    return JSONResponse(res)


__all__ = ["v288_router"]
