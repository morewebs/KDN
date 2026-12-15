"""
Project KDN v2.58.0 — FastAPI Routes for Rooted Android Magisk/KernelSU
Unattended Field-Study Collector Module (`kdn.gui.v258_routes`)
"""

from __future__ import annotations

import base64
from typing import Any, Dict, Optional

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from ..platforms.android_study_module import (
    AndroidStudyModuleConfig,
    build_android_study_module_os_plan,
    build_android_study_module_zip,
)

v258_router = APIRouter(tags=["android-study-module-v258"])


@v258_router.post("/api/v2/platforms/android-study-module")
async def api_android_study_module(body: Optional[Dict[str, Any]] = None) -> JSONResponse:
    req = body or {}
    target_os = str(req.get("target_os", "android-root"))
    include_zip_base64 = bool(req.get("include_zip_base64", True))

    cfg = AndroidStudyModuleConfig(
        isp_label=str(req.get("isp_label", "auto")),
        interval_sec=int(req.get("interval_sec", 3600)),
        min_battery_pct=int(req.get("min_battery_pct", 25)),
        max_bundles_retained=int(req.get("max_bundles_retained", 48)),
        only_on_cellular=bool(req.get("only_on_cellular", False)),
        dry_run_demo=bool(req.get("dry_run_demo", False)),
    )
    res = build_android_study_module_zip(cfg)
    raw_zip = res.pop("_module_zip_bytes", None)
    if include_zip_base64 and isinstance(raw_zip, (bytes, bytearray)):
        res["module_zip_base64"] = base64.b64encode(bytes(raw_zip)).decode("ascii")
    res["os_plan"] = build_android_study_module_os_plan(target_os=target_os)
    return JSONResponse(res, status_code=200 if res.get("ok") else 400)


__all__ = ["v258_router"]
