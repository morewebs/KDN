"""
Project KDN v3.1.0 — FastAPI Routes for Ed25519-Signed Grand Readiness
Attestation & Supply-Chain Anti-Trojan Packager (`kdn.gui.v310_routes`)
=======================================================================

Exposes:
  - `POST /api/v2/eval/v310-attestation-pack`
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse


v310_router = APIRouter()


@v310_router.post("/api/v2/eval/v310-attestation-pack")
async def api_v310_attestation_pack(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.probe.v310_attestation_packager import (
        DEFAULT_OPERATOR_SEED,
        build_and_verify_v310_attestation_bundle_async,
    )

    res = await build_and_verify_v310_attestation_bundle_async(
        profile=str(payload.get("profile", "iran-nin-tiered-failover")).strip(),
        target_os=str(payload.get("target_os", "linux")).strip().lower(),
        operator_seed=str(payload.get("operator_seed", DEFAULT_OPERATOR_SEED)),
        run_tamper_selftest=bool(payload.get("run_tamper_selftest", True)),
    )
    return JSONResponse(res)


__all__ = ["v310_router"]
