"""
Project KDN v2.93.0 — FastAPI Routes for Shadowsocks-2022 (SIP022/SIP023) +
ShadowQUIC / Cloak Active-Probe & Replay-Protection Hygiene Auditor
(`kdn.gui.v293_routes`)
===========================================================================

Exposes:
  - `POST /api/v2/eval/ss2022-cloak-audit`
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse


v293_router = APIRouter()


@v293_router.post("/api/v2/eval/ss2022-cloak-audit")
async def api_ss2022_cloak_audit(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.carriers.ss2022_cloak_auditor import verify_ss2022_cloak_audit_async

    res = await verify_ss2022_cloak_audit_async(
        scenario=str(payload.get("scenario", "ss2022-multiuser-eih-replay")).strip(),
        target_os=str(payload.get("target_os", "linux")).strip().lower(),
        custom_profile=payload.get("custom_profile"),
    )
    return JSONResponse(res)


__all__ = ["v293_router"]
