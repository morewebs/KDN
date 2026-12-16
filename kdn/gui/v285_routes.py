"""
Project KDN v2.85.0 — FastAPI Routes for sing-box 1.12–1.15+ Native `Rule-Set`,
`Endpoint`, `DNS` & Deprecated-Field Migration Auditor (`kdn.gui.v285_routes`)
==============================================================================

Exposes:
  - `POST /api/v2/eval/singbox-migration-audit`
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse


v285_router = APIRouter()


@v285_router.post("/api/v2/eval/singbox-migration-audit")
async def api_singbox_migration_audit(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.carriers.singbox_migration_auditor import verify_singbox_migration_async

    res = await verify_singbox_migration_async(
        scenario=str(payload.get("scenario", "legacy-1.10-iran-tun-to-1.14")).strip(),
        target_os=str(payload.get("target_os", "linux")).strip().lower(),
        custom_config=payload.get("custom_config"),
        target_version=payload.get("target_version"),
    )
    return JSONResponse(res)


__all__ = ["v285_router"]
