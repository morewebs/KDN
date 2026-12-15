"""
Project KDN v2.75.0 — FastAPI Route for Offline Active DPI Recon, `blockcheck`
Desync & Multi-CDN Edge Hygiene Auditor (`kdn.gui.v275_routes`)
==============================================================================

Exposes:
  - `POST /api/v2/eval/dpi-recon-audit`
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse


v275_router = APIRouter()


@v275_router.post("/api/v2/eval/dpi-recon-audit")
async def api_dpi_recon_audit(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.probe.dpi_recon_auditor import audit_dpi_recon_pipeline_async

    res = await audit_dpi_recon_pipeline_async(
        target_os=str(payload.get("target_os", "linux")).strip().lower(),
        asn=str(payload.get("asn", "AS197207")).strip(),
        dpi_scenario=str(payload.get("dpi_scenario", "mci-rst-injection")).strip(),
        blockcheck_scenario=str(payload.get("blockcheck_scenario", "stateful-reassembly-dpi")).strip(),
        cdn_scenario=str(payload.get("cdn_scenario", "iran-nov2026-cf-throttle")).strip(),
        ooni_scenario=str(payload.get("ooni_scenario", "iran-multi-asn")).strip(),
        target_sni=str(payload.get("target_sni", "blocked.example.com")).strip(),
        cdn_sni=str(payload.get("cdn_sni", "speed.cloudflare.com")).strip(),
    )
    return JSONResponse(res)


__all__ = ["v275_router"]
