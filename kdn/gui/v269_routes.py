"""
Project KDN v2.69.0 — FastAPI Routes for Offline Per-App Split-Tunnel &
GeoIP/GeoSite Rule-Set Parity Auditor (`kdn.gui.v269_routes`)
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from ..router.split_ruleset_auditor import audit_split_ruleset_suite

v269_router = APIRouter(tags=["split-ruleset-auditor-v269"])


@v269_router.post("/api/v2/eval/split-ruleset-audit")
async def api_split_ruleset_audit(body: Optional[Dict[str, Any]] = None) -> JSONResponse:
    req = body or {}
    try:
        res = audit_split_ruleset_suite(
            target_os=str(req.get("target_os", "linux")).strip().lower(),
            scenario=str(req.get("scenario", "iran-nin-banking-direct")).strip(),
            profile=str(req.get("profile", "iran-nin-full")).strip(),
        )
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    return JSONResponse(res, status_code=200)


__all__ = ["v269_router"]
