"""
Project KDN v2.66.0 — FastAPI Routes for Offline Multi-Core Sidecar Config
Validator & Cross-Core Parity Auditor (`kdn.gui.v266_routes`)
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from ..carriers.sidecar_auditor import audit_sidecar_parity_suite

v266_router = APIRouter(tags=["sidecar-auditor-v266"])


@v266_router.post("/api/v2/eval/sidecar-audit")
async def api_sidecar_audit(body: Optional[Dict[str, Any]] = None) -> JSONResponse:
    req = body or {}
    try:
        res = audit_sidecar_parity_suite(
            sni=str(req.get("sni", "www.microsoft.com")).strip(),
            server_host=str(req.get("server_host", "203.0.113.10")).strip(),
            server_port=int(req.get("server_port", 443)),
            awg_version=str(req.get("awg_version", "awg-3.1")).strip().lower(),
            cps_preset=str(req.get("cps_preset", "quic_initial")).strip().lower(),
            target_os=str(req.get("target_os", "linux")).strip().lower(),
            seed=str(req.get("seed", "kdn-v266-audit")).strip(),
        )
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    return JSONResponse(res, status_code=200)


__all__ = ["v266_router"]
