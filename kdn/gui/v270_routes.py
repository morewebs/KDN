"""
Project KDN v2.70.0 — FastAPI Routes for Offline OOB Bootstrap &
Air-Gapped Rendezvous Integrity Auditor (`kdn.gui.v270_routes`)
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from ..carriers.oob_bootstrap_auditor import audit_oob_bootstrap_suite

v270_router = APIRouter(tags=["oob-bootstrap-auditor-v270"])


@v270_router.post("/api/v2/eval/oob-bootstrap-audit")
async def api_oob_bootstrap_audit(body: Optional[Dict[str, Any]] = None) -> JSONResponse:
    req = body or {}
    try:
        res = audit_oob_bootstrap_suite(
            target_os=str(req.get("target_os", "linux")).strip().lower(),
            acoustic_profile=str(req.get("acoustic_profile", "audible")).strip().lower(),
            qr_drop_rate=float(req.get("qr_drop_rate", 0.25)),
            subscription_profile=str(
                req.get("subscription_profile", "iran-blackout-resilient")
            ).strip(),
        )
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    return JSONResponse(res, status_code=200)


__all__ = ["v270_router"]
