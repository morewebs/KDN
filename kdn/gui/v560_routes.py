"""
Project KDN v5.6.0 — FastAPI Routes for Hardware-Attested Quorum-Signed
Emergency Cutover & Compromised-Device Revocation Synchronizer
(`kdn.gui.v560_routes`)
=======================================================================

Exposes:
  - `POST /api/v2/eval/v560-quorum-emergency-cutover`
  - `GET /api/v2/eval/v560-quorum-emergency-cutover/prometheus` (Prometheus 0.0.4)
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse, PlainTextResponse


v560_router = APIRouter()


@v560_router.post("/api/v2/eval/v560-quorum-emergency-cutover")
async def api_v560_quorum_emergency_cutover(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.router.v560_quorum_emergency_cutover import run_v560_quorum_emergency_cutover_async

    res = await run_v560_quorum_emergency_cutover_async(
        cutover_epoch=int(payload.get("cutover_epoch", 5)),
        target_asn=str(payload.get("target_asn", "AS197207-MCI")),
        carrier_plan=str(payload.get("carrier_plan", "vaydns-tcp53-fallback+xhttp-dual")),
        simulate_optical_jam=bool(payload.get("simulate_optical_jam", False)),
        acoustic_profile=str(payload.get("acoustic_profile", "audible")).strip().lower(),
        threshold=int(payload.get("threshold", 2)),
    )
    return JSONResponse(res)


@v560_router.get("/api/v2/eval/v560-quorum-emergency-cutover/prometheus")
async def api_v560_quorum_emergency_cutover_prometheus() -> PlainTextResponse:
    from kdn.router.v560_quorum_emergency_cutover import get_last_v560_prometheus_metrics

    return PlainTextResponse(
        content=get_last_v560_prometheus_metrics(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


__all__ = ["v560_router"]
