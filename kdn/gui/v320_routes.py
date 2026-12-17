"""
Project KDN v3.2.0 — FastAPI Routes for Air-Gapped Fountain-QR & Acoustic-FSK
Ed25519 Attestation Transport Bridge (`kdn.gui.v320_routes`)
=============================================================================

Exposes:
  - `POST /api/v2/eval/v320-airgap-attestation`
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse


v320_router = APIRouter()


@v320_router.post("/api/v2/eval/v320-airgap-attestation")
async def api_v320_airgap_attestation(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.probe.v310_attestation_packager import DEFAULT_OPERATOR_SEED
    from kdn.probe.v320_airgap_attestation_bridge import (
        run_v320_airgap_attestation_bridge_async,
    )

    res = await run_v320_airgap_attestation_bridge_async(
        profile=str(payload.get("profile", "iran-nin-tiered-failover")).strip(),
        target_os=str(payload.get("target_os", "linux")).strip().lower(),
        channel=str(payload.get("channel", "both")).strip().lower(),
        acoustic_profile=str(payload.get("acoustic_profile", "audible")).strip().lower(),
        drop_rate=float(payload.get("drop_rate", 0.25)),
        noise_stddev=float(payload.get("noise_stddev", 0.04)),
        operator_seed=str(payload.get("operator_seed", DEFAULT_OPERATOR_SEED)),
    )
    return JSONResponse(res)


__all__ = ["v320_router"]
