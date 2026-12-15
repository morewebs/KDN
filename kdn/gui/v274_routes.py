"""
Project KDN v2.74.0 — FastAPI Route for Offline Next-Gen Covert Carrier Suite
Auditor (`kdn.gui.v274_routes`)
=============================================================================

Exposes:
  - `POST /api/v2/eval/nextgen-carrier-audit`
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse


v274_router = APIRouter()


@v274_router.post("/api/v2/eval/nextgen-carrier-audit")
async def api_nextgen_carrier_audit(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.carriers.nextgen_carrier_auditor import audit_nextgen_carriers_async

    target_os = str(payload.get("target_os", "linux")).strip().lower()
    shadowtls_preset = str(payload.get("shadowtls_preset", "strict-icloud-tls13")).strip()
    anytls_preset = str(payload.get("anytls_preset", "default")).strip()
    xhttp_preset = str(payload.get("xhttp_preset", "cdn-asymmetric-iran")).strip()
    vaydns_preset = str(payload.get("vaydns_preset", "iran-nin-survival")).strip()
    payload_bytes = int(payload.get("payload_bytes", 512))

    res = await audit_nextgen_carriers_async(
        target_os=target_os,
        shadowtls_preset=shadowtls_preset,
        anytls_preset=anytls_preset,
        xhttp_preset=xhttp_preset,
        vaydns_preset=vaydns_preset,
        payload_bytes=payload_bytes,
    )
    return JSONResponse(res)


__all__ = ["v274_router"]
