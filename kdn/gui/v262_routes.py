"""
Project KDN v2.62.0 — FastAPI Routes for AmneziaWG 2.0/3.1 & QUIC/MASQUE
UDP Packet-Size Entropy & Handshake Fingerprint Auditor (`kdn.gui.v262_routes`)
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from ..probe.udp_fingerprint_auditor import audit_udp_carrier_suite

v262_router = APIRouter(tags=["udp-fingerprint-auditor-v262"])


@v262_router.post("/api/v2/eval/udp-fingerprint-audit")
async def api_udp_fingerprint_audit(body: Optional[Dict[str, Any]] = None) -> JSONResponse:
    req = body or {}
    try:
        res = audit_udp_carrier_suite(
            cps_preset=str(req.get("cps_preset", "quic_initial")).strip().lower(),
            num_data_packets=int(req.get("num_data_packets", 24)),
            seed=int(req.get("seed", 2026)),
            target_os=str(req.get("target_os", "linux")).strip().lower(),
        )
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    return JSONResponse(res, status_code=200)


__all__ = ["v262_router"]
