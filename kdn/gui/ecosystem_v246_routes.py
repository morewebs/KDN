"""
Project KDN v2.46.0 — FastAPI Telemetry v3 Routes for Ecosystem Expansion
(`kdn.gui.ecosystem_v246_routes`)
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse

ecosystem_v246_router = APIRouter(prefix="/api/v2/ecosystem", tags=["ecosystem-v246"])


@ecosystem_v246_router.post("/dns-router")
async def api_dns_router(body: Dict[str, Any] = {}) -> JSONResponse:
    from ..carriers.dns_multiplex_router import run_live_dns_router_test, synthesize_slipnet_bundle

    mode = str(body.get("mode", "live_test"))
    target_os = str(body.get("target_os", "linux"))
    if mode == "synth":
        res = synthesize_slipnet_bundle(
            domain=str(body.get("domain", "v.kdn.local")),
            tunnel_type=str(body.get("tunnel_type", "vaydns")),
            target_os=target_os,
        )
    else:
        res = await run_live_dns_router_test(target_os=target_os)
    return JSONResponse(res)


@ecosystem_v246_router.post("/warp-worker")
async def api_warp_worker(body: Dict[str, Any] = {}) -> JSONResponse:
    from ..carriers.warp_worker import run_live_warp_worker_test, synthesize_warp_worker_bundle

    mode = str(body.get("mode", "live_test"))
    target_os = str(body.get("target_os", "linux"))
    if mode == "synth":
        res = synthesize_warp_worker_bundle(
            worker_domain=str(body.get("worker_domain", "edge-relay.workers.dev")),
            clean_ip=str(body.get("clean_ip", "162.159.192.1")),
            cdn_provider=str(body.get("cdn_provider", "cloudflare")),
            target_os=target_os,
        )
    else:
        res = await run_live_warp_worker_test(target_os=target_os)
    return JSONResponse(res)


@ecosystem_v246_router.post("/p2p-bridge")
async def api_p2p_bridge(body: Dict[str, Any] = {}) -> JSONResponse:
    from ..carriers.p2p_nat_and_tg_bridge import (
        build_isolation_and_killswitch_plan,
        run_live_p2p_and_tg_bridge_test,
    )

    mode = str(body.get("mode", "live_test"))
    target_os = str(body.get("target_os", "linux"))
    if mode == "plan":
        res = {
            "ok": True,
            "passed": True,
            "isolation_plan": build_isolation_and_killswitch_plan(
                target_os=target_os,
                namespace=str(body.get("namespace", "kdn_ns")),
            ),
        }
    else:
        res = await run_live_p2p_and_tg_bridge_test(target_os=target_os)
    return JSONResponse(res)


__all__ = ["ecosystem_v246_router"]
