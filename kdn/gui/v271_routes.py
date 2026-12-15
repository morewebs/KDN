"""
Project KDN v2.71.0 — FastAPI Routes for Offline QUICstep / Stork Connection
Migration & Mid-Stream Stall Resumption Auditor (`kdn.gui.v271_routes`)
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from ..router.session_migration_auditor import audit_session_migration_suite

v271_router = APIRouter(tags=["session-migration-auditor-v271"])


@v271_router.post("/api/v2/eval/session-migration-audit")
async def api_session_migration_audit(body: Optional[Dict[str, Any]] = None) -> JSONResponse:
    req = body or {}
    try:
        res = audit_session_migration_suite(
            profile=str(req.get("profile", "stork-post-headers")).strip(),
            target_os=str(req.get("target_os", "linux")).strip().lower(),
            payload_bytes=int(req.get("payload_bytes", 4096)),
        )
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    return JSONResponse(res, status_code=200)


__all__ = ["v271_router"]
