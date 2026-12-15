"""
Project KDN v2.55.0 — FastAPI Routes for Multi-ISP Field-Study Runner Bridge
& Sanitized ZIP Study Bundle Exporter (`kdn.gui.v255_routes`)
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter
from fastapi.responses import JSONResponse, Response

from ..probe.field_study_orchestrator import (
    audit_report_pii,
    build_field_study_os_plan,
    export_sanitized_study_zip,
    load_reports_from_dir,
    run_field_study_selftest,
)
from ..probe.isp_report_comparator import build_sample_multi_isp_bundle

v255_router = APIRouter(tags=["field-study-runner-and-zip-v255"])


@v255_router.post("/api/v2/eval/field-study-run")
async def api_field_study_run(body: Optional[Dict[str, Any]] = None) -> JSONResponse:
    req = body or {}
    mode = str(req.get("mode", "selftest"))
    target_os = str(req.get("target_os", "linux"))
    isp_label = str(req.get("isp_label", "loopback-lab"))
    run_tag = str(req.get("run_tag", "workbench-selftest"))

    if mode == "plan":
        return JSONResponse(
            {
                "ok": True,
                "mode": "plan",
                "os_plan": build_field_study_os_plan(
                    target_os=target_os,
                    isp_label=isp_label,
                    run_tag=run_tag,
                    out_dir=str(req.get("out_dir", "kdn_field_reports")),
                    rounds=int(req.get("rounds", 3)),
                ),
            }
        )

    if mode == "pii_audit":
        report = req.get("report") or {}
        return JSONResponse({"ok": True, "mode": "pii_audit", "pii_audit": audit_report_pii(report)})

    out_dir = Path(str(req["out_dir"])) if req.get("out_dir") else None
    res = await run_field_study_selftest(
        isp_label=isp_label,
        run_tag=run_tag,
        out_dir=out_dir,
        target_os=target_os,
    )
    return JSONResponse(res)


@v255_router.post("/api/v2/eval/export-study-bundle")
async def api_export_study_bundle(body: Optional[Dict[str, Any]] = None) -> Response:
    req = body or {}
    mode = str(req.get("mode", "inline"))
    fmt = str(req.get("format", "json"))
    require_live = bool(req.get("require_live_evidence", True))
    reports: List[Dict[str, Any]] = []

    if mode == "sample_demo":
        reports = build_sample_multi_isp_bundle()
        require_live = False
    elif req.get("reports_dir"):
        reports, _ = load_reports_from_dir(Path(str(req["reports_dir"])))
    else:
        reports = list(req.get("reports") or [])

    zip_bytes, summary = export_sanitized_study_zip(
        reports=reports,
        require_live_evidence=require_live,
    )

    if fmt == "zip":
        return Response(
            content=zip_bytes,
            media_type="application/zip",
            headers={
                "Content-Disposition": 'attachment; filename="kdn_multi_isp_study_bundle.zip"',
                "X-KDN-Bundle-SHA256": summary["bundle_sha256"],
                "X-KDN-Verified-Count": str(summary["verified_count"]),
            },
        )

    return JSONResponse(summary)


__all__ = ["v255_router"]
