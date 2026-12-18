"""
Project KDN v6.1.0 — FastAPI Routes for Air-Gapped SLSA Release Attestation
Verifier & Multi-OS Watchdog Field-Import Gate (`kdn.gui.v610_routes`)
===========================================================================

Exposes:
  - `POST /api/v2/eval/v610-airgap-slsa-field-importer`
  - `GET /api/v2/eval/v610-airgap-slsa-field-importer/prometheus` (Prometheus 0.0.4)
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse, PlainTextResponse


v610_router = APIRouter()


@v610_router.post("/api/v2/eval/v610-airgap-slsa-field-importer")
async def api_v610_airgap_slsa_field_importer(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.platforms.v610_airgap_slsa_field_importer import (
        run_v610_airgap_slsa_field_importer_async,
    )

    res = await run_v610_airgap_slsa_field_importer_async(
        cutover_epoch=int(payload.get("cutover_epoch", 10)),
        revocation_epoch=int(payload.get("revocation_epoch", 6)),
        initial_device_epoch=int(payload.get("initial_device_epoch", 9)),
        target_asn=str(payload.get("target_asn", "AS197207-MCI")),
        carrier_plan=str(payload.get("carrier_plan", "vaydns-tcp53-fallback+xhttp-dual")),
        simulate_optical_jam=bool(payload.get("simulate_optical_jam", False)),
        threshold=int(payload.get("threshold", 2)),
    )
    return JSONResponse(res)


@v610_router.get("/api/v2/eval/v610-airgap-slsa-field-importer/prometheus")
async def api_v610_airgap_slsa_field_importer_prometheus() -> PlainTextResponse:
    from kdn.platforms.v610_airgap_slsa_field_importer import (
        get_last_v610_prometheus_metrics,
    )

    return PlainTextResponse(
        content=get_last_v610_prometheus_metrics(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


__all__ = ["v610_router"]
