"""
Project KDN v3.3.0 — FastAPI Routes for BeePass-Style Live Adaptive Port &
Obfuscation-Prefix A/B Censorship Prober (`kdn.gui.v330_routes`)
==========================================================================

Exposes:
  - `POST /api/v2/eval/v330-ab-port-prefix`
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse


v330_router = APIRouter()


@v330_router.post("/api/v2/eval/v330-ab-port-prefix")
async def api_v330_ab_port_prefix(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.probe.v330_ab_port_prefix_prober import (
        run_v330_ab_port_prefix_prober_async,
    )

    raw_ports = payload.get("ports")
    ports = [int(p) for p in raw_ports] if isinstance(raw_ports, list) and raw_ports else None

    res = await run_v330_ab_port_prefix_prober_async(
        regime=str(payload.get("regime", "iran-protocol-whitelist-2026")).strip(),
        target_os=str(payload.get("target_os", "linux")).strip().lower(),
        trials_per_arm=int(payload.get("trials_per_arm", 4)),
        ports=ports,
    )
    return JSONResponse(res)


__all__ = ["v330_router"]
