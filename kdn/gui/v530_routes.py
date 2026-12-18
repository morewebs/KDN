"""
Project KDN v5.3.0 — FastAPI Routes for Hardware-Backed Split-Custody Signer
Adapter & YubiKey / TPM2 / Android-StrongBox Ceremony Verifier
(`kdn.gui.v530_routes`)
===========================================================================

Exposes:
  - `POST /api/v2/eval/v530-hardware-signer-attestation`
  - `GET /api/v2/eval/v530-hardware-signer-attestation/prometheus` (Prometheus 0.0.4)
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse, PlainTextResponse


v530_router = APIRouter()


@v530_router.post("/api/v2/eval/v530-hardware-signer-attestation")
async def api_v530_hardware_signer_attestation(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.router.v530_hardware_signer_attestation import run_v530_hardware_signer_attestation_async

    res = await run_v530_hardware_signer_attestation_async(
        threshold=int(payload.get("threshold", 2)),
        total_operators=int(payload.get("total_operators", 3)),
        simulate_optical_jam=bool(payload.get("simulate_optical_jam", False)),
        optical_drop_rate=float(payload.get("optical_drop_rate", 0.2)),
        acoustic_profile=str(payload.get("acoustic_profile", "audible")).strip().lower(),
        require_yubikey_touch=bool(payload.get("require_yubikey_touch", True)),
        allow_rooted_unlocked_bootloader=bool(payload.get("allow_rooted_unlocked_bootloader", True)),
    )
    return JSONResponse(res)


@v530_router.get("/api/v2/eval/v530-hardware-signer-attestation/prometheus")
async def api_v530_hardware_signer_attestation_prometheus() -> PlainTextResponse:
    from kdn.router.v530_hardware_signer_attestation import get_last_v530_prometheus_metrics

    return PlainTextResponse(
        content=get_last_v530_prometheus_metrics(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


__all__ = ["v530_router"]
