"""
Project KDN v2.98.0 — FastAPI Routes for SoftEther / SSTP / OpenConnect
(`ocserv`) Enterprise-TLS VPN Camouflage & Active-Probe Hygiene Auditor
(`kdn.gui.v298_routes`)
=======================================================================

Exposes:
  - `POST /api/v2/eval/enterprise-tls-vpn-audit`
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse


v298_router = APIRouter()


@v298_router.post("/api/v2/eval/enterprise-tls-vpn-audit")
async def api_enterprise_tls_vpn_audit(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.carriers.enterprise_tls_vpn_auditor import verify_enterprise_tls_vpn_audit_async

    res = await verify_enterprise_tls_vpn_audit_async(
        scenario=str(payload.get("scenario", "ocserv-camouflage-dtls-tcp-fallback")).strip(),
        target_os=str(payload.get("target_os", "linux")).strip().lower(),
        custom_profile=payload.get("custom_profile"),
    )
    return JSONResponse(res)


__all__ = ["v298_router"]
