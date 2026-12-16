"""
Project KDN v2.77.0 — FastAPI Route for Offline Off-Grid DTN Mesh,
Store-and-Forward Spool & Zero-Fingerprint Crypto Handshake Auditor
(`kdn.gui.v277_routes`)
===================================================================

Exposes:
  - `POST /api/v2/eval/mesh-crypto-audit`
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse


v277_router = APIRouter()


@v277_router.post("/api/v2/eval/mesh-crypto-audit")
async def api_mesh_crypto_audit(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.carriers.mesh_crypto_auditor import audit_mesh_crypto_suite_async

    res = await audit_mesh_crypto_suite_async(
        target_os=str(payload.get("target_os", "linux")).strip().lower(),
        mesh_transport=str(payload.get("mesh_transport", "udp-lan-beacon")).strip().lower(),
        bundle_count=int(payload.get("bundle_count", 3)),
        payload_bytes=int(payload.get("payload_bytes", 512)),
        replay_window_size=int(payload.get("replay_window_size", 64)),
        psk_label=str(payload.get("psk_label", "kdn-audit-ephemeral-psk-v277")).strip(),
    )
    return JSONResponse(res)


__all__ = ["v277_router"]
