"""
Project KDN v2.68.0 — FastAPI Routes for Offline `FakeIP` / Stub DNS &
Multi-Vector TUN Leak-Matrix Auditor (`kdn.gui.v268_routes`)
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from ..apps.dns_tun_auditor import audit_dns_tun_suite

v268_router = APIRouter(tags=["dns-tun-auditor-v268"])


@v268_router.post("/api/v2/eval/dns-tun-audit")
async def api_dns_tun_audit(body: Optional[Dict[str, Any]] = None) -> JSONResponse:
    req = body or {}
    try:
        res = audit_dns_tun_suite(
            target_os=str(req.get("target_os", "linux")).strip().lower(),
            inet4_range=str(req.get("inet4_range", "198.18.0.0/15")).strip(),
            inet6_range=str(req.get("inet6_range", "fc00::/18")).strip(),
            block_plaintext_dns53=bool(req.get("block_plaintext_dns53", True)),
            block_dot_853=bool(req.get("block_dot_853", True)),
            block_ipv6_leaks=bool(req.get("block_ipv6_leaks", True)),
            block_quic_udp443=bool(req.get("block_quic_udp443", True)),
            block_webrtc_stun=bool(req.get("block_webrtc_stun", True)),
            protect_hotspot=bool(req.get("protect_hotspot", True)),
            hotspot_iface=str(req.get("hotspot_iface", "wlan1")).strip(),
        )
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    return JSONResponse(res, status_code=200)


__all__ = ["v268_router"]
