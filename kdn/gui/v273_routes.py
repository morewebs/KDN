"""
Project KDN v2.73.0 — FastAPI Route for Offline ECH / DoH Type-65 &
Encrypted DNS Racer Anti-Blocking Auditor (`kdn.gui.v273_routes`)
===================================================================

Exposes:
  - `POST /api/v2/eval/ech-dns-audit`
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse


v273_router = APIRouter()


@v273_router.post("/api/v2/eval/ech-dns-audit")
async def api_ech_dns_audit(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.evasion.ech_dns_auditor import audit_ech_dns_pipeline_async

    inner_sni = str(payload.get("inner_sni", "blocked-news.org")).strip()
    public_name = str(payload.get("public_name", "cloudflare-ech.com")).strip()
    ech_scenario = str(payload.get("ech_scenario", "iran-dns-type65-stripped")).strip()
    dns_scenario = str(payload.get("dns_scenario", "russia-aug2026-doh-dot-block")).strip()
    target_os = str(payload.get("target_os", "linux")).strip().lower()
    payload_bytes = int(payload.get("payload_bytes", 512))

    res = await audit_ech_dns_pipeline_async(
        inner_sni=inner_sni,
        public_name=public_name,
        ech_scenario=ech_scenario,
        dns_scenario=dns_scenario,
        target_os=target_os,
        payload_bytes=payload_bytes,
    )
    return JSONResponse(res)


__all__ = ["v273_router"]
