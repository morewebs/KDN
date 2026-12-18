"""
Project KDN v6.0.0 — FastAPI Routes for Autonomous Blackout Control-Plane
Meta-Certifier & SLSA/in-toto Release Attestation Gate (`kdn.gui.v600_routes`)
==============================================================================

Exposes:
  - `POST /api/v2/eval/v600-control-plane-meta-certifier`
  - `GET /api/v2/eval/v600-control-plane-meta-certifier/prometheus` (Prometheus 0.0.4)
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse, PlainTextResponse


v600_router = APIRouter()


@v600_router.post("/api/v2/eval/v600-control-plane-meta-certifier")
async def api_v600_control_plane_meta_certifier(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.probe.v600_control_plane_meta_certifier import (
        run_v600_control_plane_meta_certifier_async,
    )

    res = await run_v600_control_plane_meta_certifier_async(
        cutover_epoch=int(payload.get("cutover_epoch", 9)),
        revocation_epoch=int(payload.get("revocation_epoch", 5)),
        target_asn=str(payload.get("target_asn", "AS197207-MCI")),
        carrier_plan=str(payload.get("carrier_plan", "vaydns-tcp53-fallback+xhttp-dual")),
        simulate_optical_jam=bool(payload.get("simulate_optical_jam", False)),
        threshold=int(payload.get("threshold", 2)),
    )
    return JSONResponse(res)


@v600_router.get("/api/v2/eval/v600-control-plane-meta-certifier/prometheus")
async def api_v600_control_plane_meta_certifier_prometheus() -> PlainTextResponse:
    from kdn.probe.v600_control_plane_meta_certifier import (
        get_last_v600_prometheus_metrics,
    )

    return PlainTextResponse(
        content=get_last_v600_prometheus_metrics(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


__all__ = ["v600_router"]
