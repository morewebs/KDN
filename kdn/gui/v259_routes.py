"""
Project KDN v2.59.0 — FastAPI Routes for Windows Task Scheduler & Linux systemd
Unattended Field-Study Collector Packager (`kdn.gui.v259_routes`)
"""

from __future__ import annotations

import base64
from typing import Any, Dict, Optional

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from ..platforms.host_study_service import (
    HostStudyServiceConfig,
    build_host_study_service_bundle,
    build_host_study_service_os_plan,
)

v259_router = APIRouter(tags=["host-study-service-v259"])


@v259_router.post("/api/v2/platforms/host-study-service")
async def api_host_study_service(body: Optional[Dict[str, Any]] = None) -> JSONResponse:
    req = body or {}
    target_os = str(req.get("target_os", "linux")).strip().lower()
    include_zip_base64 = bool(req.get("include_zip_base64", True))

    try:
        cfg = HostStudyServiceConfig(
            target_os=target_os,
            isp_label=str(req.get("isp_label", "isp-field")),
            interval_sec=int(req.get("interval_sec", 3600)),
            randomized_delay_sec=int(req.get("randomized_delay_sec", 180)),
            max_bundles_retained=int(req.get("max_bundles_retained", 48)),
            output_dir=str(req.get("output_dir", "")),
            kdn_python_bin=str(req.get("kdn_python_bin", "")),
            service_name=str(req.get("service_name", "kdn-field-study")),
            require_default_route=bool(req.get("require_default_route", True)),
            disallow_on_battery=bool(req.get("disallow_on_battery", False)),
            dry_run_demo=bool(req.get("dry_run_demo", False)),
        )
        res = build_host_study_service_bundle(cfg)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    raw_zip = res.pop("_bundle_zip_bytes", None)
    if include_zip_base64 and isinstance(raw_zip, (bytes, bytearray)):
        res["bundle_zip_base64"] = base64.b64encode(bytes(raw_zip)).decode("ascii")
    res["os_plan"] = build_host_study_service_os_plan(
        target_os=res["target_os"],
        service_name=res["service_name"],
    )
    return JSONResponse(res, status_code=200 if res.get("ok") else 400)


__all__ = ["v259_router"]
