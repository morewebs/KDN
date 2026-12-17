"""
Project KDN v3.9.0 — FastAPI Routes for Windows WinDivert 2.2 Service Packager,
HVCI Readiness Auditor & Dual-Plane TCP/QUIC DPI Desync Engine
(`kdn.gui.v390_routes`)
===============================================================================

Exposes:
  - `POST /api/v2/eval/v390-windivert-desync-pack`
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse


v390_router = APIRouter()


@v390_router.post("/api/v2/eval/v390-windivert-desync-pack")
async def api_v390_windivert_desync_pack(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.platforms.v390_windivert_desync_packager import (
        run_v390_windivert_desync_pack,
    )

    res = run_v390_windivert_desync_pack(
        profile=str(payload.get("profile", "pq-clienthello-multisplit")).strip(),
        target_os=str(payload.get("target_os", "windows")).strip().lower(),
        decoy_sni=str(payload.get("decoy_sni", "www.microsoft.com")).strip(),
        blocked_sni=str(payload.get("blocked_sni", "discord.com")).strip(),
        host=payload.get("host"),
        run_dpi_simulation=bool(payload.get("run_dpi_simulation", True)),
    )
    return JSONResponse(res)


__all__ = ["v390_router"]
