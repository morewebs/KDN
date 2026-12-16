"""
Project KDN v2.78.0 — FastAPI Route for Offline Unified Blackout Readiness &
Master Compliance Rollup Auditor (`kdn.gui.v278_routes`)
============================================================================

Exposes:
  - `POST /api/v2/eval/master-readiness-audit`
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse


v278_router = APIRouter()


@v278_router.post("/api/v2/eval/master-readiness-audit")
async def api_master_readiness_audit(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.probe.master_readiness_auditor import audit_master_readiness_async

    res = await audit_master_readiness_async(
        target_os=str(payload.get("target_os", "linux")).strip().lower(),
        traffic_profile=str(payload.get("traffic_profile", "aparat_hls_video")).strip(),
        dpi_scenario=str(payload.get("dpi_scenario", "mci-rst-injection")).strip(),
        cdn_scenario=str(payload.get("cdn_scenario", "iran-nov2026-cf-throttle")).strip(),
        block_dot_853=bool(payload.get("block_dot_853", True)),
        block_webrtc_stun=bool(payload.get("block_webrtc_stun", True)),
        min_go_score=float(payload.get("min_go_score", 90.0)),
    )
    return JSONResponse(res)


__all__ = ["v278_router"]
