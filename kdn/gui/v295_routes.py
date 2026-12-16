"""
Project KDN v2.95.0 — FastAPI Routes for WireGuard-over-TCP
(wstunnel / udp2raw / phantun) & TCP-Only Blackout Encapsulation Auditor
(`kdn.gui.v295_routes`)
========================================================================

Exposes:
  - `POST /api/v2/eval/wg-over-tcp-audit`
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse


v295_router = APIRouter()


@v295_router.post("/api/v2/eval/wg-over-tcp-audit")
async def api_wg_over_tcp_audit(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.carriers.wg_over_tcp_auditor import verify_wg_tcp_audit_async

    res = await verify_wg_tcp_audit_async(
        scenario=str(payload.get("scenario", "wstunnel-h2-sni-routing-loop")).strip(),
        target_os=str(payload.get("target_os", "linux")).strip().lower(),
        custom_profile=payload.get("custom_profile"),
    )
    return JSONResponse(res)


__all__ = ["v295_router"]
