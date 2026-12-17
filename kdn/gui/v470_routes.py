"""
Project KDN v4.7.0 — FastAPI Routes for Edge-Node Offline Cutover Applier,
Dual-Channel Air-Gap Sync & Auto-Rollback Receipt Engine (`kdn.gui.v470_routes`)
================================================================================

Exposes:
  - `POST /api/v2/eval/v470-edge-cutover-agent`
  - `GET /api/v2/eval/v470-edge-cutover-agent/prometheus` (Prometheus 0.0.4)
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse, PlainTextResponse


v470_router = APIRouter()


@v470_router.post("/api/v2/eval/v470-edge-cutover-agent")
async def api_v470_edge_cutover_agent(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.router.v470_edge_cutover_agent import run_v470_edge_cutover_agent_async

    res = await run_v470_edge_cutover_agent_async(
        policy_epoch=int(payload.get("policy_epoch", 3)),
        autonomy_mode=str(payload.get("autonomy_mode", "supervised")).strip().lower(),
        simulate_optical_jam=bool(payload.get("simulate_optical_jam", False)),
        simulate_health_failure_os=str(payload.get("simulate_health_failure_os", "none")).strip().lower(),
        include_rogue_receipt=bool(payload.get("include_rogue_receipt", True)),
        acoustic_profile=str(payload.get("acoustic_profile", "audible")).strip().lower(),
    )
    return JSONResponse(res)


@v470_router.get("/api/v2/eval/v470-edge-cutover-agent/prometheus")
async def api_v470_edge_cutover_agent_prometheus() -> PlainTextResponse:
    from kdn.router.v470_edge_cutover_agent import get_last_v470_prometheus_metrics

    return PlainTextResponse(
        content=get_last_v470_prometheus_metrics(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


__all__ = ["v470_router"]
