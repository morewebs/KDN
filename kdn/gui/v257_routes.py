"""
Project KDN v2.57.0 — FastAPI Routes for Automated Paper Artifact Compiler
(`kdn.gui.v257_routes`)
"""

from __future__ import annotations

import base64
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from ..probe.paper_artifact_compiler import (
    build_paper_compiler_os_plan,
    compile_paper_artifacts,
)

v257_router = APIRouter(tags=["paper-artifact-compiler-v257"])


@v257_router.post("/api/v2/eval/compile-paper")
async def api_compile_paper(body: Optional[Dict[str, Any]] = None) -> JSONResponse:
    req = body or {}
    mode = str(req.get("mode", "sample_demo"))
    target_os = str(req.get("target_os", "linux"))
    require_live = bool(req.get("require_live_evidence", True))
    paper_venue = str(req.get("paper_venue", "foci"))
    steps_per_phase = int(req.get("steps_per_phase", 50))
    seed = int(req.get("seed", 2026))
    gamma = float(req.get("gamma", 0.92))
    include_zip_base64 = bool(req.get("include_zip_base64", True))

    zip_blobs = None
    zip_paths = None

    if req.get("zip_base64"):
        try:
            raw = base64.b64decode(str(req["zip_base64"]))
        except Exception as exc:
            return JSONResponse({"ok": False, "error": f"invalid_base64({exc})"}, status_code=400)
        fname = str(req.get("filename", "uploaded_study_bundle.zip"))
        zip_blobs = [(fname, raw)]
        mode = "compile"
    elif req.get("zip_paths"):
        zip_paths = [Path(str(p)) for p in list(req["zip_paths"])]
        mode = "compile"

    res = compile_paper_artifacts(
        mode=mode,
        zip_paths=zip_paths,
        zip_blobs=zip_blobs,
        require_live_evidence=require_live,
        steps_per_phase=steps_per_phase,
        seed=seed,
        gamma=gamma,
        paper_venue=paper_venue,
    )
    raw_zip = res.pop("_paper_zip_bytes", None)
    if include_zip_base64 and isinstance(raw_zip, (bytes, bytearray)):
        res["paper_zip_base64"] = base64.b64encode(bytes(raw_zip)).decode("ascii")
    res["os_plan"] = build_paper_compiler_os_plan(target_os=target_os)
    status = 200 if res.get("ok") else 400
    return JSONResponse(res, status_code=status)


__all__ = ["v257_router"]
