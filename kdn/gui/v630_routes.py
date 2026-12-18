"""
Project KDN v6.3.0 — FastAPI Routes for Air-Gapped Post-Cutover Receipt
Return-Channel Bridge & Closed-Loop Bandit Fleet Reconciler
(`kdn.gui.v630_routes`)
=======================================================================

Exposes:
  - `POST /api/v2/eval/v630-airgap-receipt-reconciler`
  - `GET /api/v2/eval/v630-airgap-receipt-reconciler/prometheus` (Prometheus 0.0.4)
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse, PlainTextResponse


v630_router = APIRouter()


@v630_router.post("/api/v2/eval/v630-airgap-receipt-reconciler")
async def api_v630_airgap_receipt_reconciler(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.router.v630_airgap_receipt_reconciler import (
        run_v630_airgap_receipt_reconciler_async,
    )

    res = await run_v630_airgap_receipt_reconciler_async(
        cutover_epoch=int(payload.get("cutover_epoch", 12)),
        revocation_epoch=int(payload.get("revocation_epoch", 6)),
        initial_device_epoch=int(payload.get("initial_device_epoch", 11)),
        target_asn=str(payload.get("target_asn", "AS197207-MCI")),
        carrier_plan=str(payload.get("carrier_plan", "vaydns-tcp53-fallback+xhttp-dual")),
        simulate_health_failure_os=str(payload.get("simulate_health_failure_os", "linux")),
        simulate_return_optical_jam=bool(payload.get("simulate_return_optical_jam", False)),
        threshold=int(payload.get("threshold", 2)),
        node_id=str(payload.get("node_id", "kdn-field-node-01")),
    )
    return JSONResponse(res)


@v630_router.get("/api/v2/eval/v630-airgap-receipt-reconciler/prometheus")
async def api_v630_airgap_receipt_reconciler_prometheus() -> PlainTextResponse:
    from kdn.router.v630_airgap_receipt_reconciler import (
        get_last_v630_prometheus_metrics,
    )

    return PlainTextResponse(
        content=get_last_v630_prometheus_metrics(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


__all__ = ["v630_router"]
