"""
Project KDN v2.60.0 — FastAPI Routes for Cross-Platform Study Collector Fleet
Manifest & Multi-Host Bundle Merger (`kdn.gui.v260_routes`)
"""

from __future__ import annotations

import base64
from typing import Any, Dict, List, Optional, Tuple

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from ..probe.study_fleet_merger import (
    build_fleet_merger_os_plan,
    build_sample_fleet_demo_zips,
    merge_study_fleet_zips,
)

v260_router = APIRouter(tags=["study-fleet-merger-v260"])


@v260_router.post("/api/v2/eval/merge-study-fleet")
async def api_merge_study_fleet(body: Optional[Dict[str, Any]] = None) -> JSONResponse:
    req = body or {}
    mode = str(req.get("mode", "merge")).strip().lower()
    target_os = str(req.get("target_os", "linux")).strip().lower()
    window_minutes = int(req.get("window_minutes", 60))
    anomaly_spread_pct = float(req.get("anomaly_spread_pct", 35.0))
    include_zip_base64 = bool(req.get("include_zip_base64", True))

    zip_items: List[Tuple[str, bytes]] = []
    if mode == "sample_demo":
        zip_items = build_sample_fleet_demo_zips()
        require_live = False
    else:
        require_live = bool(req.get("require_live_evidence", True))
        raw_bundles = req.get("bundles") or []
        if not isinstance(raw_bundles, list) or not raw_bundles:
            return JSONResponse(
                {"ok": False, "error": "Provide non-empty 'bundles' list or mode='sample_demo'."},
                status_code=400,
            )
        for idx, item in enumerate(raw_bundles):
            if not isinstance(item, dict) or not item.get("zip_base64"):
                return JSONResponse(
                    {"ok": False, "error": f"Bundle at index {idx} missing 'zip_base64'."},
                    status_code=400,
                )
            fname = str(item.get("filename") or f"bundle_{idx}.zip")
            try:
                raw_bytes = base64.b64decode(str(item["zip_base64"]))
            except Exception as exc:
                return JSONResponse(
                    {"ok": False, "error": f"Invalid base64 in bundle '{fname}': {exc}"},
                    status_code=400,
                )
            zip_items.append((fname, raw_bytes))

    res = merge_study_fleet_zips(
        zip_items,
        require_live_evidence=require_live,
        window_minutes=window_minutes,
        anomaly_spread_pct=anomaly_spread_pct,
    )
    raw_zip = res.pop("_merged_zip_bytes", None)
    if include_zip_base64 and isinstance(raw_zip, (bytes, bytearray)):
        res["merged_zip_base64"] = base64.b64encode(bytes(raw_zip)).decode("ascii")
    res["os_plan"] = build_fleet_merger_os_plan(target_os=target_os)
    return JSONResponse(res, status_code=200 if res.get("ok") else 400)


__all__ = ["v260_router"]
