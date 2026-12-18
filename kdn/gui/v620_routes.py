"""
Project KDN v6.2.0 — FastAPI Routes for Offline Multi-OS Atomic Staging
Applier, Persistent SQLite EdgeEpochStore & Post-Cutover Self-Healing
Rollback Executor (`kdn.gui.v620_routes`)
=======================================================================

Exposes:
  - `POST /api/v2/eval/v620-atomic-staging-executor`
  - `GET /api/v2/eval/v620-atomic-staging-executor/prometheus` (Prometheus 0.0.4)
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse, PlainTextResponse


v620_router = APIRouter()


@v620_router.post("/api/v2/eval/v620-atomic-staging-executor")
async def api_v620_atomic_staging_executor(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.platforms.v620_atomic_staging_executor import (
        run_v620_atomic_staging_executor_async,
    )

    res = await run_v620_atomic_staging_executor_async(
        cutover_epoch=int(payload.get("cutover_epoch", 11)),
        revocation_epoch=int(payload.get("revocation_epoch", 6)),
        initial_device_epoch=int(payload.get("initial_device_epoch", 10)),
        target_asn=str(payload.get("target_asn", "AS197207-MCI")),
        carrier_plan=str(payload.get("carrier_plan", "vaydns-tcp53-fallback+xhttp-dual")),
        simulate_optical_jam=bool(payload.get("simulate_optical_jam", False)),
        simulate_health_failure_os=str(payload.get("simulate_health_failure_os", "")),
        threshold=int(payload.get("threshold", 2)),
        node_id=str(payload.get("node_id", "kdn-field-node-01")),
    )
    return JSONResponse(res)


@v620_router.get("/api/v2/eval/v620-atomic-staging-executor/prometheus")
async def api_v620_atomic_staging_executor_prometheus() -> PlainTextResponse:
    from kdn.platforms.v620_atomic_staging_executor import (
        get_last_v620_prometheus_metrics,
    )

    return PlainTextResponse(
        content=get_last_v620_prometheus_metrics(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


__all__ = ["v620_router"]
