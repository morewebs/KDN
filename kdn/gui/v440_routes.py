"""
Project KDN v4.4.0 — FastAPI Routes for Multi-Host Ed25519 Fleet Ledger
Aggregator, Air-Gap Fountain-QR/Acoustic-FSK Sync & Autonomous Remediation
(`kdn.gui.v440_routes`)
==========================================================================

Exposes:
  - `POST /api/v2/eval/v440-fleet-ledger-airgap`
  - `GET /api/v2/eval/v440-fleet-ledger-airgap/prometheus` (Prometheus 0.0.4)
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse, PlainTextResponse


v440_router = APIRouter()


@v440_router.post("/api/v2/eval/v440-fleet-ledger-airgap")
async def api_v440_fleet_ledger_airgap(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.mcp.v440_fleet_ledger_airgap_remediator import run_v440_fleet_ledger_airgap_async

    res = await run_v440_fleet_ledger_airgap_async(
        backend=str(payload.get("backend", "ollama")).strip().lower(),
        model=payload.get("model"),
        endpoint=payload.get("endpoint"),
        scenario=str(payload.get("scenario", "iran-phased-nin-blackout-drill")).strip(),
        airgap_channel=str(payload.get("airgap_channel", "both")).strip().lower(),
        acoustic_profile=str(payload.get("acoustic_profile", "audible")).strip().lower(),
        drop_rate=float(payload.get("drop_rate", 0.25)),
        noise_stddev=float(payload.get("noise_stddev", 0.04)),
        include_rogue_node=bool(payload.get("include_rogue_node", True)),
        include_degraded_node=bool(payload.get("include_degraded_node", True)),
        auto_remediate=bool(payload.get("auto_remediate", True)),
        max_turns=int(payload.get("max_turns", 4)),
        live_probe=bool(payload.get("live_probe", False)),
        allow_lan=bool(payload.get("allow_lan", False)),
    )
    return JSONResponse(res)


@v440_router.get("/api/v2/eval/v440-fleet-ledger-airgap/prometheus")
async def api_v440_fleet_ledger_prometheus() -> PlainTextResponse:
    from kdn.mcp.v440_fleet_ledger_airgap_remediator import get_last_fleet_prometheus_metrics

    return PlainTextResponse(
        content=get_last_fleet_prometheus_metrics(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


__all__ = ["v440_router"]
