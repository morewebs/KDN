"""
Project KDN v2.54.0 — FastAPI Routes for Background Bandit Launcher Self-Test &
Offline Multi-ISP Field Report Comparator (`kdn.gui.v254_routes`)
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Optional

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from ..probe.isp_report_comparator import (
    build_isp_comparator_os_plan,
    build_sample_multi_isp_bundle,
    compare_isp_reports,
    compare_isp_reports_dir,
)
from ..router.supervised_launcher import run_supervised_bandit_background_selftest

v254_router = APIRouter(tags=["isp-comparator-and-bg-bandit-v254"])


@v254_router.post("/api/v2/runtime/supervised-bandit-selftest")
async def api_supervised_bandit_selftest(body: Optional[Dict[str, Any]] = None) -> JSONResponse:
    req = body or {}
    res = await run_supervised_bandit_background_selftest(
        payload_bytes=int(req.get("payload_bytes", 4096)),
        target_os=str(req.get("target_os", "linux")),
        bandit_algorithm=str(req.get("algorithm", "discounted_ucb")),
        bandit_interval_sec=float(req.get("bandit_interval_sec", 0.05)),
    )
    return JSONResponse(res)


@v254_router.post("/api/v2/eval/compare-isp-reports")
async def api_compare_isp_reports(body: Optional[Dict[str, Any]] = None) -> JSONResponse:
    req = body or {}
    mode = str(req.get("mode", "compare"))
    target_os = str(req.get("target_os", "linux"))
    require_live = bool(req.get("require_live_evidence", True))

    if mode == "sample_demo":
        bundle = build_sample_multi_isp_bundle()
        res = compare_isp_reports(bundle, require_live_evidence=False)
        res["demo_notice"] = "Sample bundle tagged evidence_type=loopback_demo (not live_isp_measurement)."
        res["os_plan"] = build_isp_comparator_os_plan(target_os=target_os)
        return JSONResponse(res)

    if req.get("reports_dir"):
        res = compare_isp_reports_dir(Path(str(req["reports_dir"])), require_live_evidence=require_live)
        res["os_plan"] = build_isp_comparator_os_plan(target_os=target_os)
        return JSONResponse(res)

    reports = req.get("reports") or []
    res = compare_isp_reports(reports, require_live_evidence=require_live)
    res["os_plan"] = build_isp_comparator_os_plan(target_os=target_os)
    return JSONResponse(res)


__all__ = ["v254_router"]
