"""
Project KDN v3.7.0 — FastAPI Routes for Live Telemetry v3 Canary Fleet
Aggregator & Multi-Node Quorum Alerting (`kdn.gui.v370_routes`)
======================================================================

Exposes:
  - `POST /api/v2/eval/v370-canary-fleet-telemetry`
  - `GET /api/v2/eval/v370-canary-fleet-telemetry/prometheus`
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse, PlainTextResponse


v370_router = APIRouter()


@v370_router.post("/api/v2/eval/v370-canary-fleet-telemetry")
async def api_v370_canary_fleet_telemetry(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.gui.v370_canary_fleet_telemetry import (
        run_v370_canary_fleet_telemetry_async,
    )

    res = await run_v370_canary_fleet_telemetry_async(
        profile=str(payload.get("profile", "iran-multi-asn-cascade")).strip(),
        fleet_reports=payload.get("fleet_reports"),
        quorum_threshold=float(payload.get("quorum_threshold", 0.5)),
        battery_alert_pct=int(payload.get("battery_alert_pct", 20)),
        run_live_canary_probe=bool(payload.get("run_live_canary_probe", True)),
        record_history=bool(payload.get("record_history", True)),
    )
    return JSONResponse(res)


@v370_router.get("/api/v2/eval/v370-canary-fleet-telemetry/prometheus")
async def api_v370_canary_fleet_prometheus() -> PlainTextResponse:
    from kdn.gui.v370_canary_fleet_telemetry import get_latest_v370_prometheus_metrics

    return PlainTextResponse(
        content=get_latest_v370_prometheus_metrics(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


__all__ = ["v370_router"]
