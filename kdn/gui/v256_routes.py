"""
Project KDN v2.56.0 — FastAPI Routes for Study ZIP Bundle Importer &
Longitudinal Censorship Drift Timeline (`kdn.gui.v256_routes`)
"""

from __future__ import annotations

import base64
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from ..probe.study_bundle_importer import (
    build_sample_longitudinal_zip_bytes,
    build_study_importer_os_plan,
    import_study_zip_paths,
    merge_study_zip_bundles,
)

v256_router = APIRouter(tags=["study-bundle-importer-v256"])


@v256_router.post("/api/v2/eval/import-study-zip")
async def api_import_study_zip(body: Optional[Dict[str, Any]] = None) -> JSONResponse:
    req = body or {}
    mode = str(req.get("mode", "import"))
    target_os = str(req.get("target_os", "linux"))
    require_live = bool(req.get("require_live_evidence", True))

    if mode == "sample_demo":
        zbytes, _ = build_sample_longitudinal_zip_bytes()
        res = merge_study_zip_bundles(
            [("kdn_demo_longitudinal_bundle.zip", zbytes)],
            require_live_evidence=False,
        )
        res["demo_notice"] = "Sample longitudinal bundle tagged evidence_type=loopback_demo (not live_isp_measurement)."
        res["os_plan"] = build_study_importer_os_plan(target_os=target_os)
        return JSONResponse(res)

    if req.get("zip_base64"):
        try:
            raw = base64.b64decode(str(req["zip_base64"]))
        except Exception as exc:
            return JSONResponse({"ok": False, "error": f"invalid_base64({exc})"}, status_code=400)
        name = str(req.get("filename", "uploaded_study_bundle.zip"))
        res = merge_study_zip_bundles([(name, raw)], require_live_evidence=require_live)
        res["os_plan"] = build_study_importer_os_plan(target_os=target_os)
        return JSONResponse(res)

    paths_raw: List[str] = list(req.get("zip_paths") or [])
    if paths_raw:
        res = import_study_zip_paths([Path(p) for p in paths_raw], require_live_evidence=require_live)
        res["os_plan"] = build_study_importer_os_plan(target_os=target_os)
        return JSONResponse(res)

    return JSONResponse(
        {
            "ok": False,
            "error": "provide mode=sample_demo, zip_base64, or zip_paths",
            "os_plan": build_study_importer_os_plan(target_os=target_os),
        },
        status_code=400,
    )


__all__ = ["v256_router"]
