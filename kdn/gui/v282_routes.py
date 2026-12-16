"""
Project KDN v2.82.0 — FastAPI Routes for VLESS Native Post-Quantum Encryption
(`mlkem768x25519plus`) & ML-DSA-65 Handshake Verifier (`kdn.gui.v282_routes`)
=============================================================================

Exposes:
  - `POST /api/v2/eval/vless-pq-verify`
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse


v282_router = APIRouter()


@v282_router.post("/api/v2/eval/vless-pq-verify")
async def api_vless_pq_verify(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.carriers.vless_pq_encryption import verify_vless_pq_handshake_async

    res = await verify_vless_pq_handshake_async(
        scenario=str(payload.get("scenario", "cdn-xhttp-e2e-pq")).strip(),
        sni=str(payload.get("sni", "www.microsoft.com")).strip(),
        target_os=str(payload.get("target_os", "linux")).strip().lower(),
    )
    return JSONResponse(res)


__all__ = ["v282_router"]
