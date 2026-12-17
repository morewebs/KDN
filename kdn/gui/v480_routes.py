"""
Project KDN v4.8.0 — FastAPI Routes for Fleet Receipt Ingestion & Automatic
Rollback-Feedback Bandit Re-Planner (`kdn.gui.v480_routes`)
===========================================================================

Exposes:
  - `POST /api/v2/eval/v480-rollback-feedback-replanner`
  - `GET /api/v2/eval/v480-rollback-feedback-replanner/prometheus` (Prometheus 0.0.4)
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse, PlainTextResponse


v480_router = APIRouter()


@v480_router.post("/api/v2/eval/v480-rollback-feedback-replanner")
async def api_v480_rollback_feedback_replanner(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.router.v480_rollback_feedback_replanner import run_v480_rollback_feedback_replanner_async

    res = await run_v480_rollback_feedback_replanner_async(
        initial_policy_epoch=int(payload.get("initial_policy_epoch", 3)),
        simulate_health_failure_os=str(payload.get("simulate_health_failure_os", "android-root")).strip().lower(),
        autonomy_mode=str(payload.get("autonomy_mode", "supervised")).strip().lower(),
        algorithm=str(payload.get("algorithm", "discounted_thompson")).strip().lower(),
        include_rogue_receipt=bool(payload.get("include_rogue_receipt", True)),
    )
    return JSONResponse(res)


@v480_router.get("/api/v2/eval/v480-rollback-feedback-replanner/prometheus")
async def api_v480_rollback_feedback_replanner_prometheus() -> PlainTextResponse:
    from kdn.router.v480_rollback_feedback_replanner import get_last_v480_prometheus_metrics

    return PlainTextResponse(
        content=get_last_v480_prometheus_metrics(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


__all__ = ["v480_router"]
