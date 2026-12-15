"""
Project KDN v2.61.0 — FastAPI Routes for Chinvat / VayDNS Adaptive Resolver
Fleet Profiler & Blackout Fallback Selector (`kdn.gui.v261_routes`)
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from ..probe.dns_resolver_profiler import (
    build_sample_blackout_resolver_fleet,
    parse_resolver_samples_payload,
    profile_dns_resolver_fleet,
)

v261_router = APIRouter(tags=["dns-resolver-profiler-v261"])


@v261_router.post("/api/v2/eval/dns-resolver-profile")
async def api_dns_resolver_profile(body: Optional[Dict[str, Any]] = None) -> JSONResponse:
    req = body or {}
    mode = str(req.get("mode", "sample_demo")).strip().lower()
    target_os = str(req.get("target_os", "linux")).strip().lower()
    max_primary_pool = int(req.get("max_primary_pool", 3))

    try:
        if mode == "sample_demo":
            samples = build_sample_blackout_resolver_fleet()
            evidence_type = "loopback_resolver_simulation"
        else:
            raw_samples = req.get("samples")
            if not isinstance(raw_samples, list) or not raw_samples:
                return JSONResponse(
                    {"ok": False, "error": "Provide non-empty 'samples' list or mode='sample_demo'."},
                    status_code=400,
                )
            samples = parse_resolver_samples_payload(raw_samples)
            evidence_type = str(req.get("evidence_type", "live_isp_measurement"))

        res = profile_dns_resolver_fleet(
            samples,
            evidence_type=evidence_type,
            target_os=target_os,
            max_primary_pool=max_primary_pool,
        )
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    return JSONResponse(res, status_code=200 if res.get("ok") else 400)


__all__ = ["v261_router"]
