"""
Project KDN v2.81.0 — FastAPI Routes for Post-Quantum X25519MLKEM768 REALITY
ClientHello & Sidecar Compatibility Auditor (`kdn.gui.v281_routes`)
============================================================================

Exposes:
  - `POST /api/v2/eval/pq-reality-audit`
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse


v281_router = APIRouter()


@v281_router.post("/api/v2/eval/pq-reality-audit")
async def api_pq_reality_audit(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.carriers.pq_reality_audit import audit_pq_reality_compatibility_async

    profiles = payload.get("profiles")
    res = await audit_pq_reality_compatibility_async(
        scenario=str(payload.get("scenario", "xray-v26.9.8-strict-pq")).strip(),
        sni=str(payload.get("sni", "www.microsoft.com")).strip(),
        target_os=str(payload.get("target_os", "linux")).strip().lower(),
        profiles=profiles if isinstance(profiles, list) else None,
    )
    return JSONResponse(res)


__all__ = ["v281_router"]
