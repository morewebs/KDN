"""
Project KDN v6.5.0 — FastAPI Routes for Air-Gapped Convergence Proof
Aggregator & Cross-Node Fleet Certification Packager (`kdn.gui.v650_routes`)
============================================================================

Exposes:
  - `POST /api/v2/eval/v650-fleet-convergence-certifier`
  - `GET /api/v2/eval/v650-fleet-convergence-certifier/prometheus` (Prometheus 0.0.4)
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse, PlainTextResponse


v650_router = APIRouter()


@v650_router.post("/api/v2/eval/v650-fleet-convergence-certifier")
async def api_v650_fleet_convergence_certifier(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.probe.v650_fleet_convergence_certifier import (
        run_v650_fleet_convergence_certifier_async,
    )

    res = await run_v650_fleet_convergence_certifier_async(
        fleet_id=str(payload.get("fleet_id", "kdn-iran-nin-fleet-alpha")),
        cutover_epoch=int(payload.get("cutover_epoch", 12)),
        revocation_epoch=int(payload.get("revocation_epoch", 6)),
        initial_device_epoch=int(payload.get("initial_device_epoch", 11)),
        carrier_plan=str(payload.get("carrier_plan", "vaydns-tcp53-fallback+xhttp-dual")),
        node_count=int(payload.get("node_count", 3)),
        witness_quorum=int(payload.get("witness_quorum", 2)),
        simulate_return_optical_jam=bool(payload.get("simulate_return_optical_jam", False)),
        threshold=int(payload.get("threshold", 2)),
    )
    return JSONResponse(res)


@v650_router.get("/api/v2/eval/v650-fleet-convergence-certifier/prometheus")
async def api_v650_fleet_convergence_certifier_prometheus() -> PlainTextResponse:
    from kdn.probe.v650_fleet_convergence_certifier import (
        get_last_v650_prometheus_metrics,
    )

    return PlainTextResponse(
        content=get_last_v650_prometheus_metrics(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


__all__ = ["v650_router"]
