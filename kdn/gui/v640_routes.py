"""
Project KDN v6.4.0 — FastAPI Routes for Multi-Node Air-Gapped Remediation Wave
Dispatcher & Targeted OS Delta Re-Cutover Verifier (`kdn.gui.v640_routes`)
==============================================================================

Exposes:
  - `POST /api/v2/eval/v640-remediation-wave-dispatcher`
  - `GET /api/v2/eval/v640-remediation-wave-dispatcher/prometheus` (Prometheus 0.0.4)
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse, PlainTextResponse


v640_router = APIRouter()


@v640_router.post("/api/v2/eval/v640-remediation-wave-dispatcher")
async def api_v640_remediation_wave_dispatcher(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.platforms.v640_remediation_wave_dispatcher import (
        run_v640_remediation_wave_dispatcher_async,
    )

    res = await run_v640_remediation_wave_dispatcher_async(
        cutover_epoch=int(payload.get("cutover_epoch", 12)),
        revocation_epoch=int(payload.get("revocation_epoch", 6)),
        initial_device_epoch=int(payload.get("initial_device_epoch", 11)),
        target_asn=str(payload.get("target_asn", "AS197207-MCI")),
        carrier_plan=str(payload.get("carrier_plan", "vaydns-tcp53-fallback+xhttp-dual")),
        simulate_health_failure_os=str(payload.get("simulate_health_failure_os", "linux")),
        simulate_wave_optical_jam=bool(payload.get("simulate_wave_optical_jam", False)),
        threshold=int(payload.get("threshold", 2)),
        node_id=str(payload.get("node_id", "kdn-field-node-01")),
        wave_ttl_seconds=int(payload.get("wave_ttl_seconds", 3600)),
    )
    return JSONResponse(res)


@v640_router.get("/api/v2/eval/v640-remediation-wave-dispatcher/prometheus")
async def api_v640_remediation_wave_dispatcher_prometheus() -> PlainTextResponse:
    from kdn.platforms.v640_remediation_wave_dispatcher import (
        get_last_v640_prometheus_metrics,
    )

    return PlainTextResponse(
        content=get_last_v640_prometheus_metrics(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


__all__ = ["v640_router"]
