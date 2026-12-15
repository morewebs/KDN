"""
Project KDN v2.63.0 — FastAPI Routes for Live Telemetry v3 Alert-to-Carrier
Correlation & Incident Bundle Diff Engine (`kdn.gui.v263_routes`)
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from .telemetry_diff import diff_telemetry_snapshots, run_preset_telemetry_diff

v263_router = APIRouter(tags=["telemetry-diff-v263"])


@v263_router.post("/api/v2/eval/telemetry-diff")
async def api_telemetry_diff(body: Optional[Dict[str, Any]] = None) -> JSONResponse:
    req = body or {}
    target_os = str(req.get("target_os", "linux")).strip().lower()
    rtt_regression_pct = float(req.get("rtt_regression_pct", 25.0))
    rtt_severe_pct = float(req.get("rtt_severe_pct", 75.0))
    mode = str(req.get("mode", "preset_demo")).strip().lower()

    try:
        if mode == "live_diff" or ("baseline" in req and "incident" in req):
            if "baseline" not in req or "incident" not in req:
                return JSONResponse(
                    {"ok": False, "error": "Both 'baseline' and 'incident' snapshots are required for live_diff mode."},
                    status_code=400,
                )
            res = diff_telemetry_snapshots(
                req["baseline"],
                req["incident"],
                rtt_regression_pct=rtt_regression_pct,
                rtt_severe_pct=rtt_severe_pct,
                evidence_type="live_telemetry_diff",
                target_os=target_os,
            )
        else:
            preset = str(req.get("preset", "iran-nin-2026-escalation")).strip().lower()
            res = run_preset_telemetry_diff(
                preset=preset,
                rtt_regression_pct=rtt_regression_pct,
                rtt_severe_pct=rtt_severe_pct,
                target_os=target_os,
            )
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    return JSONResponse(res, status_code=200)


__all__ = ["v263_router"]
