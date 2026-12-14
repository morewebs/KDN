"""
Project KDN v2.47.0 — FastAPI Telemetry v3 Routes
(`kdn.gui.v247_routes`)
"""

from __future__ import annotations

from dataclasses import asdict
from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse

v247_router = APIRouter(prefix="/api/v2/ecosystem", tags=["ecosystem-v247"])


@v247_router.post("/meta-convert")
async def api_meta_convert(body: Dict[str, Any] = {}) -> JSONResponse:
    from ..router.meta_converter import convert_proxy_bundle, run_live_meta_converter_test

    mode = str(body.get("mode", "live_test"))
    target_os = str(body.get("target_os", "linux"))
    if mode == "convert" and str(body.get("source_text", "")).strip():
        res = convert_proxy_bundle(
            source_text=str(body["source_text"]),
            target_format=str(body.get("target_format", "all")),
            inject_fragment=bool(body.get("inject_fragment", True)),
            target_os=target_os,
        )
    else:
        res = run_live_meta_converter_test(target_os=target_os)
    return JSONResponse(res)


@v247_router.post("/frag-ping")
async def api_frag_ping(body: Dict[str, Any] = {}) -> JSONResponse:
    from ..probe.fragment_ping import IPSecurityAnalyzer, run_live_fragment_ping_and_ip_audit

    mode = str(body.get("mode", "live_test"))
    target_os = str(body.get("target_os", "linux"))
    if mode == "analyze_ip":
        rep = IPSecurityAnalyzer().analyze_ip(
            str(body.get("ip", "104.16.10.5")),
            rtt_ms=float(body.get("rtt_ms", 45.0)),
            packet_loss_pct=float(body.get("packet_loss_pct", 0.0)),
        )
        res: Any = {"ok": True, "report": asdict(rep)}
    elif mode == "worker_js":
        res = {"ok": True, "worker_js": IPSecurityAnalyzer.synthesize_ip_security_worker_js()}
    else:
        res = await run_live_fragment_ping_and_ip_audit(target_os=target_os)
    return JSONResponse(res)


__all__ = ["v247_router"]
