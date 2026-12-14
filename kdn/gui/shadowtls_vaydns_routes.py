"""
Modular Telemetry v3 FastAPI Routes for ShadowTLS v3 and VayDNS v2 / NoizDNS + Soar
(`kdn.gui.shadowtls_vaydns_routes`)
===================================================================================

Exposes 6 REST endpoints wired directly into KDN's live `failover_event_bus` (SSE)
and `telemetry_recorder` without bloating `kdn/gui/telemetry.py`:
  - `POST /api/v2/shadowtls-v3/test`
  - `GET  /api/v2/shadowtls-v3/history`
  - `POST /api/v2/runtime/shadowtls-failover-test`
  - `POST /api/v2/vaydns-noiz/test`
  - `GET  /api/v2/vaydns-noiz/history`
  - `POST /api/v2/runtime/vaydns-failover-test`
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from .telemetry import failover_event_bus, telemetry_recorder

shadowtls_vaydns_router = APIRouter(prefix="/api/v2", tags=["shadowtls-vaydns"])

_recent_shadowtls_v3_runs: List[Dict[str, Any]] = []
_recent_vaydns_noiz_runs: List[Dict[str, Any]] = []


def _normalize_platform(raw_os: str) -> str:
    norm = raw_os.lower().strip()
    return "android" if norm in ("android", "android-root") else norm


@shadowtls_vaydns_router.post("/shadowtls-v3/test")
async def api_v2_shadowtls_v3_test(payload: Optional[Dict[str, Any]] = None) -> JSONResponse:
    """v2.44.0: Run live KDN-ShadowTLS v3 handshake-hijack test or synthesize sing-box 1.12+ bundle."""
    from ..carriers.shadowtls_v3 import (
        run_live_shadowtls_v3_test,
        synthesize_shadowtls_v3_bundle,
    )

    body = payload or {}
    mode = str(body.get("mode", "test")).lower()
    preset = str(body.get("preset", "strict-icloud-tls13"))
    sni = str(body.get("sni", "gateway.icloud.com"))
    strict_mode = bool(body.get("strict_mode", True))
    wildcard_sni = str(body.get("wildcard_sni", "off"))
    raw_os = str(body.get("target_os", "linux")).lower()
    plat = _normalize_platform(raw_os)
    if mode == "synth":
        out = synthesize_shadowtls_v3_bundle(
            preset=preset,
            sni=sni,
            platform=plat,
            wildcard_sni=wildcard_sni,
            strict_mode=strict_mode,
            listen_port=int(body.get("listen_port", 8443)),
        )
    else:
        out = await run_live_shadowtls_v3_test(
            preset=preset,
            sni=sni,
            strict_mode=strict_mode,
            wildcard_sni=wildcard_sni,
            platform=plat,
        )
    ok = bool(out.get("ok", True))
    _recent_shadowtls_v3_runs.append(
        {
            "timestamp": time.time(),
            "mode": mode,
            "preset": preset,
            "sni": sni,
            "target_os": raw_os,
            "ok": ok,
            "stealth_score": out.get("stealth_audit", {}).get("stealth_score"),
        }
    )
    del _recent_shadowtls_v3_runs[:-32]
    telemetry_recorder.record(
        "shadowtls_v3_carrier",
        {
            "mode": mode,
            "preset": preset,
            "ok": ok,
            "elapsed_ms": out.get("elapsed_ms", 0.0),
        },
    )
    return JSONResponse(out)


@shadowtls_vaydns_router.get("/shadowtls-v3/history")
async def api_v2_shadowtls_v3_history(limit: int = 16) -> JSONResponse:
    """v2.44.0: Return recent KDN-ShadowTLS v3 runs."""
    sliced = _recent_shadowtls_v3_runs[-max(1, min(limit, 32)):]
    return JSONResponse({"count": len(sliced), "runs": sliced})


@shadowtls_vaydns_router.post("/runtime/shadowtls-failover-test")
async def run_shadowtls_failover_route(payload: Optional[Dict[str, Any]] = None) -> JSONResponse:
    """v2.44.0: Run autonomous ShadowTLS v3 active-probe/TLS-downgrade failover, daemon drill, or bandit drift drill."""
    body = payload or {}
    mode = str(body.get("mode", "live_test")).lower()
    raw_os = str(body.get("target_os", "linux")).lower()
    plat = _normalize_platform(raw_os)
    if mode == "failover_drill":
        from kdn.router.failover_daemon import run_failover_drill

        out = run_failover_drill(scenario="active-probe-tls-downgrade-escalation")
    elif mode == "bandit_drill":
        from kdn.router.bandit_selector import run_live_bandit_simulation

        out = await run_live_bandit_simulation(
            scenario="active-probe-tls-downgrade-drift",
            target_os=raw_os,
            event_bus=failover_event_bus,
        )
    else:
        from kdn.router.shadowtls_failover import run_live_shadowtls_v3_failover_test

        out = await run_live_shadowtls_v3_failover_test(
            primary_carrier=str(body.get("primary_carrier", "fakehttp")),
            platform=plat,
            preset=str(body.get("preset", "strict-icloud-tls13")),
            sni=str(body.get("sni", "gateway.icloud.com")),
            event_bus=failover_event_bus,
        )
    telemetry_recorder.record(
        "shadowtls_v3_failover",
        {
            "mode": mode,
            "ok": bool(out.get("ok", out.get("passed", True))),
            "switch_count": out.get("switch_count", 0),
            "elapsed_ms": out.get("elapsed_ms", 0.0),
        },
    )
    return JSONResponse(out)


@shadowtls_vaydns_router.post("/vaydns-noiz/test")
async def api_v2_vaydns_noiz_test(payload: Optional[Dict[str, Any]] = None) -> JSONResponse:
    """v2.44.0: Run live KDN-VayDNS v2 / NoizDNS + Soar 9-RR self-test or synthesize OS bundle."""
    from ..carriers.vaydns_noiz import (
        run_live_vaydns_noiz_self_test,
        synthesize_vaydns_noiz_bundle,
    )

    body = payload or {}
    mode = str(body.get("mode", "test")).lower()
    preset = str(body.get("preset", "iran-nin-survival"))
    raw_os = str(body.get("target_os", "linux")).lower()
    plat = _normalize_platform(raw_os)
    if mode == "synth":
        out = synthesize_vaydns_noiz_bundle(
            preset=preset,
            platform=plat,
            tunnel_domain=str(body.get("tunnel_domain", "t.kdn.local")),
            resolver_ip=str(body.get("resolver_ip", "178.22.122.100")),
            port=int(body.get("port", 53)),
        )
    else:
        out = await run_live_vaydns_noiz_self_test(
            preset=preset,
            platform=plat,
        )
    ok = bool(out.get("ok", out.get("passed", True)))
    _recent_vaydns_noiz_runs.append(
        {
            "timestamp": time.time(),
            "mode": mode,
            "preset": preset,
            "target_os": raw_os,
            "ok": ok,
            "stealth_score": out.get("stealth_audit", {}).get("stealth_score"),
        }
    )
    del _recent_vaydns_noiz_runs[:-32]
    telemetry_recorder.record(
        "vaydns_noiz_carrier",
        {
            "mode": mode,
            "preset": preset,
            "ok": ok,
            "elapsed_ms": out.get("elapsed_ms", 0.0),
        },
    )
    return JSONResponse(out)


@shadowtls_vaydns_router.get("/vaydns-noiz/history")
async def api_v2_vaydns_noiz_history(limit: int = 16) -> JSONResponse:
    """v2.44.0: Return recent KDN-VayDNS v2 / NoizDNS + Soar runs."""
    sliced = _recent_vaydns_noiz_runs[-max(1, min(limit, 32)):]
    return JSONResponse({"count": len(sliced), "runs": sliced})


@shadowtls_vaydns_router.post("/runtime/vaydns-failover-test")
async def run_vaydns_failover_route(payload: Optional[Dict[str, Any]] = None) -> JSONResponse:
    """v2.44.0: Run autonomous VayDNS v2 / NoizDNS + Soar DNS-only blackout failover, daemon drill, or bandit drift drill."""
    body = payload or {}
    mode = str(body.get("mode", "live_test")).lower()
    raw_os = str(body.get("target_os", "linux")).lower()
    if mode == "failover_drill":
        from kdn.router.failover_daemon import run_failover_drill

        out = run_failover_drill(scenario="dns-only-rr-block-and-udp53-blackout")
    elif mode == "bandit_drill":
        from kdn.router.bandit_selector import run_live_bandit_simulation

        out = await run_live_bandit_simulation(
            scenario="dns-only-rr-block-udp53-drift",
            target_os=raw_os,
            event_bus=failover_event_bus,
        )
    else:
        from kdn.router.vaydns_failover import run_live_vaydns_noiz_failover_test

        out = await run_live_vaydns_noiz_failover_test(
            primary_carrier=str(body.get("primary_carrier", "fakehttp")),
            platform=raw_os,
            preset=str(body.get("preset", "iran-nin-survival")),
            tunnel_domain=str(body.get("tunnel_domain", "t.kdn.local")),
            inject_udp53_blackout=bool(body.get("inject_udp53_blackout", True)),
            event_bus=failover_event_bus,
        )
    telemetry_recorder.record(
        "vaydns_noiz_failover",
        {
            "mode": mode,
            "ok": bool(out.get("ok", out.get("passed", True))),
            "switch_count": out.get("switch_count", 0),
            "elapsed_ms": out.get("elapsed_ms", 0.0),
        },
    )
    return JSONResponse(out)
