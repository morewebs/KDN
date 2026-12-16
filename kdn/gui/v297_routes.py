"""
Project KDN v2.97.0 — FastAPI Routes for SSH-over-TLS / SSLH / Chisel &
Reverse-Tunnel Blackout Pivot Hygiene Auditor (`kdn.gui.v297_routes`)
=======================================================================

Exposes:
  - `POST /api/v2/eval/ssh-sslh-chisel-audit`
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse


v297_router = APIRouter()


@v297_router.post("/api/v2/eval/ssh-sslh-chisel-audit")
async def api_ssh_sslh_chisel_audit(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.carriers.ssh_sslh_chisel_auditor import verify_ssh_chisel_audit_async

    res = await verify_ssh_chisel_audit_async(
        scenario=str(payload.get("scenario", "sslh-port443-alpn-demux-hardening")).strip(),
        target_os=str(payload.get("target_os", "linux")).strip().lower(),
        custom_profile=payload.get("custom_profile"),
    )
    return JSONResponse(res)


__all__ = ["v297_router"]
