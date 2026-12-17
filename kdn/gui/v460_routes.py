"""
Project KDN v4.6.0 — FastAPI Routes for Autonomous Drift-Triggered Bandit
Policy Re-Compiler & Air-Gapped Fleet Cutover Packager (`kdn.gui.v460_routes`)
==============================================================================

Exposes:
  - `POST /api/v2/eval/v460-drift-bandit-cutover`
  - `GET /api/v2/eval/v460-drift-bandit-cutover/prometheus` (Prometheus 0.0.4)
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse, PlainTextResponse


v460_router = APIRouter()


@v460_router.post("/api/v2/eval/v460-drift-bandit-cutover")
async def api_v460_drift_bandit_cutover(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.router.v460_drift_bandit_cutover import run_v460_drift_bandit_cutover_async

    res = await run_v460_drift_bandit_cutover_async(
        algorithm=str(payload.get("algorithm", "discounted_thompson")).strip().lower(),
        discount_gamma=float(payload.get("discount_gamma", 0.90)),
        rounds=int(payload.get("rounds", 3)),
        policy_epoch=int(payload.get("policy_epoch", 2)),
        simulate_asn_drift=bool(payload.get("simulate_asn_drift", True)),
        airgap_drop_rate=float(payload.get("airgap_drop_rate", 0.20)),
        target_oses=tuple(payload.get("target_oses") or ("windows", "linux", "android-root")),
    )
    return JSONResponse(res)


@v460_router.get("/api/v2/eval/v460-drift-bandit-cutover/prometheus")
async def api_v460_drift_bandit_cutover_prometheus() -> PlainTextResponse:
    from kdn.router.v460_drift_bandit_cutover import get_last_v460_prometheus_metrics

    return PlainTextResponse(
        content=get_last_v460_prometheus_metrics(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


__all__ = ["v460_router"]
