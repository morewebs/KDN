"""
Project KDN v2.79.0 — FastAPI Routes for Offline Pre-Blackout Deployment Bundle
& Signed Readiness Attestation Exporter (`kdn.gui.v279_routes`)
===============================================================================

Exposes:
  - `POST /api/v2/eval/export-readiness-bundle`
  - `POST /api/v2/eval/verify-readiness-bundle`
"""

from __future__ import annotations

import base64
from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse


v279_router = APIRouter()


@v279_router.post("/api/v2/eval/export-readiness-bundle")
async def api_export_readiness_bundle(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.probe.readiness_bundle_exporter import (
        DEFAULT_SIGNING_KEY,
        export_readiness_bundle_async,
    )

    res = await export_readiness_bundle_async(
        target_os=str(payload.get("target_os", "linux")).strip().lower(),
        signing_key=str(payload.get("signing_key", DEFAULT_SIGNING_KEY)),
        traffic_profile=str(payload.get("traffic_profile", "aparat_hls_video")).strip(),
        dpi_scenario=str(payload.get("dpi_scenario", "mci-rst-injection")).strip(),
        cdn_scenario=str(payload.get("cdn_scenario", "iran-nov2026-cf-throttle")).strip(),
        block_dot_853=bool(payload.get("block_dot_853", True)),
        block_webrtc_stun=bool(payload.get("block_webrtc_stun", True)),
        min_go_score=float(payload.get("min_go_score", 90.0)),
        require_go_verdict=bool(payload.get("require_go_verdict", False)),
        include_zip_base64=bool(payload.get("include_zip_base64", True)),
    )
    return JSONResponse(res)


@v279_router.post("/api/v2/eval/verify-readiness-bundle")
async def api_verify_readiness_bundle(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.probe.readiness_bundle_exporter import (
        DEFAULT_SIGNING_KEY,
        verify_readiness_bundle,
    )

    b64 = str(payload.get("bundle_zip_base64", "")).strip()
    if not b64:
        return JSONResponse(
            {"ok": False, "valid": False, "error": "bundle_zip_base64 is required"},
            status_code=400,
        )
    try:
        zip_bytes = base64.b64decode(b64)
    except Exception as exc:
        return JSONResponse(
            {"ok": False, "valid": False, "error": f"Invalid base64 payload: {exc}"},
            status_code=400,
        )

    res = verify_readiness_bundle(
        zip_bytes,
        signing_key=str(payload.get("signing_key", DEFAULT_SIGNING_KEY)),
        require_go_verdict=bool(payload.get("require_go_verdict", True)),
    )
    return JSONResponse(res)


__all__ = ["v279_router"]
