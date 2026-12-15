"""
Project KDN v2.64.0 — FastAPI Routes for Windows WinDivert Live Desync Profile
Validator & Packet-Split Integrity Auditor (`kdn.gui.v264_routes`)
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from ..evasion.windivert_auditor import audit_windivert_profile_suite

v264_router = APIRouter(tags=["windivert-auditor-v264"])


@v264_router.post("/api/v2/eval/windivert-audit")
async def api_windivert_audit(body: Optional[Dict[str, Any]] = None) -> JSONResponse:
    req = body or {}
    raw_ports = req.get("target_ports", [443, 8443, 2053])
    if isinstance(raw_ports, str):
        ports = tuple(int(p.strip()) for p in raw_ports.split(",") if p.strip())
    else:
        ports = tuple(int(p) for p in raw_ports)
    try:
        res = audit_windivert_profile_suite(
            target_sni=str(req.get("target_sni", "api.github.com")).strip(),
            decoy_sni=str(req.get("decoy_sni", "cdn.aparat.com")).strip(),
            target_ports=ports,
            fake_ttl=int(req.get("fake_ttl", 3)),
            target_os=str(req.get("target_os", "windows")).strip().lower(),
        )
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    return JSONResponse(res, status_code=200)


__all__ = ["v264_router"]
