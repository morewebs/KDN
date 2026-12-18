"""
Project KDN v6.6.0 — FastAPI Routes for Air-Gapped Fleet Certificate Field
Auditor & Offline Cross-Node Drift Diff Verifier (`kdn.gui.v660_routes`)
==========================================================================

Exposes:
  - `POST /api/v2/eval/v660-offline-fleet-auditor`
  - `GET /api/v2/eval/v660-offline-fleet-auditor/prometheus` (Prometheus 0.0.4)
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse, PlainTextResponse


v660_router = APIRouter()


@v660_router.post("/api/v2/eval/v660-offline-fleet-auditor")
async def api_v660_offline_fleet_auditor(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.probe.v660_offline_fleet_auditor import (
        run_v660_offline_fleet_auditor_async,
    )

    sim_node = payload.get("simulate_drift_node_id") or None
    sim_os = payload.get("simulate_drift_os") or None
    res = await run_v660_offline_fleet_auditor_async(
        fleet_id=str(payload.get("fleet_id", "kdn-iran-nin-fleet-alpha")),
        auditor_id=str(payload.get("auditor_id", "kdn-airgap-auditor-tehran-01")),
        cutover_epoch=int(payload.get("cutover_epoch", 12)),
        revocation_epoch=int(payload.get("revocation_epoch", 6)),
        initial_device_epoch=int(payload.get("initial_device_epoch", 11)),
        carrier_plan=str(payload.get("carrier_plan", "vaydns-tcp53-fallback+xhttp-dual")),
        node_count=int(payload.get("node_count", 3)),
        witness_quorum=int(payload.get("witness_quorum", 2)),
        tuf_root_version=int(payload.get("tuf_root_version", 7)),
        simulate_drift_node_id=str(sim_node) if sim_node else None,
        simulate_drift_os=str(sim_os) if sim_os else None,
        threshold=int(payload.get("threshold", 2)),
    )
    return JSONResponse(res)


@v660_router.get("/api/v2/eval/v660-offline-fleet-auditor/prometheus")
async def api_v660_offline_fleet_auditor_prometheus() -> PlainTextResponse:
    from kdn.probe.v660_offline_fleet_auditor import (
        get_last_v660_prometheus_metrics,
    )

    return PlainTextResponse(
        content=get_last_v660_prometheus_metrics(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


__all__ = ["v660_router"]
