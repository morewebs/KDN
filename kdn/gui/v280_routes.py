"""
Project KDN v2.80.0 — FastAPI Routes for Adaptive Short-MTU DNS Tunnel &
Multi-Domain Rotation Optimizer (`kdn.gui.v280_routes`)
========================================================================

Exposes:
  - `POST /api/v2/eval/dns-mtu-optimize`
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse


v280_router = APIRouter()


@v280_router.post("/api/v2/eval/dns-mtu-optimize")
async def api_dns_mtu_optimize(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.carriers.dns_mtu_optimizer import optimize_dns_mtu_async

    domains = payload.get("domains")
    res = await optimize_dns_mtu_async(
        scenario=str(payload.get("scenario", "iran-strict-short-mtu-68b")).strip(),
        domains=domains if isinstance(domains, list) else None,
        target_os=str(payload.get("target_os", "linux")).strip().lower(),
        min_qname_bytes=int(payload.get("min_qname_bytes", 36)),
        max_qname_bytes=int(payload.get("max_qname_bytes", 220)),
    )
    return JSONResponse(res)


__all__ = ["v280_router"]
