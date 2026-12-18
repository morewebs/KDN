"""
Project KDN v5.5.0 — FastAPI Routes for Hardware-Attested Operator Kit
Air-Gap Field Importer & Multi-Device Enrollment Synchronizer
(`kdn.gui.v550_routes`)
======================================================================

Exposes:
  - `POST /api/v2/eval/v550-operator-kit-importer`
  - `GET /api/v2/eval/v550-operator-kit-importer/prometheus` (Prometheus 0.0.4)
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse, PlainTextResponse


v550_router = APIRouter()


@v550_router.post("/api/v2/eval/v550-operator-kit-importer")
async def api_v550_operator_kit_importer(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.router.v550_operator_kit_importer import run_v550_operator_kit_importer_async

    res = await run_v550_operator_kit_importer_async(
        kit_epoch=int(payload.get("kit_epoch", 2)),
        simulate_optical_jam=bool(payload.get("simulate_optical_jam", False)),
        acoustic_profile=str(payload.get("acoustic_profile", "audible")).strip().lower(),
        threshold=int(payload.get("threshold", 2)),
    )
    return JSONResponse(res)


@v550_router.get("/api/v2/eval/v550-operator-kit-importer/prometheus")
async def api_v550_operator_kit_importer_prometheus() -> PlainTextResponse:
    from kdn.router.v550_operator_kit_importer import get_last_v550_prometheus_metrics

    return PlainTextResponse(
        content=get_last_v550_prometheus_metrics(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


__all__ = ["v550_router"]
