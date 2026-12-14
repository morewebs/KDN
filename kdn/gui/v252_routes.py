"""
Project KDN v2.52.0 — FastAPI Routes for Supervised Runtime Launcher & Workbench UI
(`kdn.gui.v252_routes`)
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Optional

from fastapi import APIRouter
from fastapi.responses import HTMLResponse, JSONResponse

from kdn import __version__
from ..router.supervised_launcher import (
    SupervisedRuntimeProfile,
    audit_profile_readiness,
    build_supervised_launcher_os_plan,
    run_supervised_launch_selftest,
)
from ..router.supervised_proxy_daemon import RealBinaryInteropHarness

v252_router = APIRouter(tags=["supervised-workbench-v252"])

SUPERVISED_HTML = Path(__file__).parent / "static" / "supervised_workbench.html"


@v252_router.get("/supervised", response_class=HTMLResponse)
async def supervised_workbench_page() -> HTMLResponse:
    if SUPERVISED_HTML.exists():
        return HTMLResponse(SUPERVISED_HTML.read_text(encoding="utf-8"))
    return HTMLResponse("<h1>Supervised Runtime Workbench</h1><p>UI file missing.</p>")


@v252_router.get("/api/v2/runtime/workbench-state")
async def api_workbench_state(
    target_os: str = "linux",
    listen_port: int = 1080,
) -> JSONResponse:
    profile = SupervisedRuntimeProfile.default_profile(target_os=target_os, listen_port=listen_port)
    return JSONResponse(
        {
            "ok": True,
            "version": __version__,
            "profile": profile.to_dict(),
            "readiness": audit_profile_readiness(profile),
            "interop": RealBinaryInteropHarness().run(),
            "os_plan": build_supervised_launcher_os_plan(target_os=target_os, listen_port=listen_port),
        }
    )


@v252_router.post("/api/v2/runtime/launch-supervised")
async def api_launch_supervised(body: Optional[Dict[str, Any]] = None) -> JSONResponse:
    req = body or {}
    mode = str(req.get("mode", "selftest"))
    target_os = str(req.get("target_os", "linux"))
    listen_port = int(req.get("listen_port", 1080))
    if mode == "plan":
        profile = SupervisedRuntimeProfile.default_profile(target_os=target_os, listen_port=listen_port)
        return JSONResponse(
            {
                "ok": True,
                "profile": profile.to_dict(),
                "readiness": audit_profile_readiness(profile),
                "os_plan": build_supervised_launcher_os_plan(target_os=target_os, listen_port=listen_port),
            }
        )
    res = await run_supervised_launch_selftest(
        payload_bytes=int(req.get("payload_bytes", 8192)),
        target_os=target_os,
        asn=str(req.get("asn", "AS197207")),
        isp_label=str(req.get("isp_label", "loopback-lab")),
    )
    return JSONResponse(res)


__all__ = ["v252_router"]
