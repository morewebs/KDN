"""
Project KDN v3.8.0 — FastAPI Routes for Cross-Core Xray-core 26.10+ &
sing-box 1.14+ VLESS REALITY + Hysteria2 Interop Verifier (`kdn.gui.v380_routes`)
=================================================================================

Exposes:
  - `POST /api/v2/eval/v380-crosscore-reality-interop`
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse


v380_router = APIRouter()


@v380_router.post("/api/v2/eval/v380-crosscore-reality-interop")
async def api_v380_crosscore_reality_interop(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.carriers.v380_crosscore_reality_interop import (
        run_v380_crosscore_reality_interop_async,
    )

    res = await run_v380_crosscore_reality_interop_async(
        mode=str(payload.get("mode", "xray-server-to-singbox-client")).strip(),
        target_os=str(payload.get("target_os", "linux")).strip().lower(),
        sni=str(payload.get("sni", "www.microsoft.com")).strip(),
        server_host=str(payload.get("server_host", "203.0.113.10")).strip(),
        server_config=payload.get("server_config"),
        client_config=payload.get("client_config"),
        run_loopback_gate=bool(payload.get("run_loopback_gate", True)),
    )
    return JSONResponse(res)


__all__ = ["v380_router"]
