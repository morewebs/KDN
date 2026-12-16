"""
Project KDN v2.89.0 — FastAPI Routes for DNSTT / VayDNS / Slipstream
NS Delegation, Port-53 DNS Router & Multi-Resolver Auditor (`kdn.gui.v289_routes`)
==================================================================================

Exposes:
  - `POST /api/v2/eval/dns-tunnel-audit`
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse


v289_router = APIRouter()


@v289_router.post("/api/v2/eval/dns-tunnel-audit")
async def api_dns_tunnel_audit(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.carriers.dns_tunnel_auditor import verify_dns_tunnel_audit_async

    res = await verify_dns_tunnel_audit_async(
        scenario=str(payload.get("scenario", "iran-dns-only-blackout-multitunnel")).strip(),
        target_os=str(payload.get("target_os", "linux")).strip().lower(),
        custom_profile=payload.get("custom_profile"),
    )
    return JSONResponse(res)


__all__ = ["v289_router"]
