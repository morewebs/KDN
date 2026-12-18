"""
Project KDN v5.8.0 — FastAPI Routes for Cross-Fleet Signed Edge Receipt
Aggregator & Quorum Convergence Verifier (`kdn.gui.v580_routes`)
=======================================================================

Exposes:
  - `POST /api/v2/eval/v580-fleet-receipt-convergence`
  - `GET /api/v2/eval/v580-fleet-receipt-convergence/prometheus` (Prometheus 0.0.4)
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse, PlainTextResponse


v580_router = APIRouter()


@v580_router.post("/api/v2/eval/v580-fleet-receipt-convergence")
async def api_v580_fleet_receipt_convergence(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.router.v580_fleet_receipt_convergence import run_v580_fleet_receipt_convergence_async

    res = await run_v580_fleet_receipt_convergence_async(
        cutover_epoch=int(payload.get("cutover_epoch", 7)),
        revocation_epoch=int(payload.get("revocation_epoch", 3)),
        target_asn=str(payload.get("target_asn", "AS197207-MCI")),
        carrier_plan=str(payload.get("carrier_plan", "vaydns-tcp53-fallback+xhttp-dual")),
        simulate_rollback_node=str(payload.get("simulate_rollback_node", "edge-and-03")),
        airgap_failover_node=str(payload.get("airgap_failover_node", "edge-win-01")),
    )
    return JSONResponse(res)


@v580_router.get("/api/v2/eval/v580-fleet-receipt-convergence/prometheus")
async def api_v580_fleet_receipt_convergence_prometheus() -> PlainTextResponse:
    from kdn.router.v580_fleet_receipt_convergence import get_last_v580_prometheus_metrics

    return PlainTextResponse(
        content=get_last_v580_prometheus_metrics(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


__all__ = ["v580_router"]
