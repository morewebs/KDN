"""
Project KDN v5.2.0 — FastAPI Routes for Air-Gapped Split-Custody Co-Signing
Ceremony & Partial-Signature Aggregator (`kdn.gui.v520_routes`)
===========================================================================

Exposes:
  - `POST /api/v2/eval/v520-airgap-cosigning-ceremony`
  - `GET /api/v2/eval/v520-airgap-cosigning-ceremony/prometheus` (Prometheus 0.0.4)
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse, PlainTextResponse


v520_router = APIRouter()


@v520_router.post("/api/v2/eval/v520-airgap-cosigning-ceremony")
async def api_v520_airgap_cosigning_ceremony(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.router.v520_airgap_cosigning_ceremony import run_v520_airgap_cosigning_ceremony_async

    res = await run_v520_airgap_cosigning_ceremony_async(
        threshold=int(payload.get("threshold", 2)),
        total_operators=int(payload.get("total_operators", 3)),
        simulate_optical_jam=bool(payload.get("simulate_optical_jam", False)),
        optical_drop_rate=float(payload.get("optical_drop_rate", 0.2)),
        acoustic_profile=str(payload.get("acoustic_profile", "audible")).strip().lower(),
        ceremony_ttl_seconds=int(payload.get("ceremony_ttl_seconds", 3600)),
    )
    return JSONResponse(res)


@v520_router.get("/api/v2/eval/v520-airgap-cosigning-ceremony/prometheus")
async def api_v520_airgap_cosigning_ceremony_prometheus() -> PlainTextResponse:
    from kdn.router.v520_airgap_cosigning_ceremony import get_last_v520_prometheus_metrics

    return PlainTextResponse(
        content=get_last_v520_prometheus_metrics(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


__all__ = ["v520_router"]
