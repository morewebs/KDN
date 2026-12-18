"""
Project KDN v5.7.0 — FastAPI Routes for Live Hardware-Quorum Cutover Applier
& Multi-Node Revocation Gossip Synchronizer (`kdn.gui.v570_routes`)
============================================================================

Exposes:
  - `POST /api/v2/eval/v570-quorum-revocation-gossip`
  - `GET /api/v2/eval/v570-quorum-revocation-gossip/prometheus` (Prometheus 0.0.4)
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse, PlainTextResponse


v570_router = APIRouter()


@v570_router.post("/api/v2/eval/v570-quorum-revocation-gossip")
async def api_v570_quorum_revocation_gossip(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.router.v570_quorum_revocation_gossip import run_v570_quorum_revocation_gossip_async

    res = await run_v570_quorum_revocation_gossip_async(
        cutover_epoch=int(payload.get("cutover_epoch", 6)),
        revocation_epoch=int(payload.get("revocation_epoch", 2)),
        target_asn=str(payload.get("target_asn", "AS197207-MCI")),
        carrier_plan=str(payload.get("carrier_plan", "vaydns-tcp53-fallback+xhttp-dual")),
        simulate_partition_node=str(payload.get("simulate_partition_node", "edge-and-03")),
        threshold=int(payload.get("threshold", 2)),
    )
    return JSONResponse(res)


@v570_router.get("/api/v2/eval/v570-quorum-revocation-gossip/prometheus")
async def api_v570_quorum_revocation_gossip_prometheus() -> PlainTextResponse:
    from kdn.router.v570_quorum_revocation_gossip import get_last_v570_prometheus_metrics

    return PlainTextResponse(
        content=get_last_v570_prometheus_metrics(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


__all__ = ["v570_router"]
