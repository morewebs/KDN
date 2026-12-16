"""
Project KDN v2.91.0 — FastAPI Routes for Tor Pluggable Transport (WebTunnel,
Snowflake AMP/Fronts, obfs4 IAT) & Active-Probe Hygiene Auditor
(`kdn.gui.v291_routes`)
============================================================================

Exposes:
  - `POST /api/v2/eval/tor-pt-audit`
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse


v291_router = APIRouter()


@v291_router.post("/api/v2/eval/tor-pt-audit")
async def api_tor_pt_audit(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.carriers.tor_pt_auditor import verify_tor_pt_audit_async

    res = await verify_tor_pt_audit_async(
        scenario=str(payload.get("scenario", "webtunnel-nginx-probe-resistance")).strip(),
        target_os=str(payload.get("target_os", "linux")).strip().lower(),
        custom_profile=payload.get("custom_profile"),
    )
    return JSONResponse(res)


__all__ = ["v291_router"]
