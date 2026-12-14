"""
Project KDN v2.50.0 — FastAPI Routes for Supervised Proxy Daemon, SQLite Outcomes & Interop
(`kdn.gui.v250_routes`)
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from ..router.persistent_runtime import get_runtime_owner
from ..router.supervised_proxy_daemon import (
    RealBinaryInteropHarness,
    build_supervised_daemon_os_plan,
    run_supervised_proxy_daemon_test,
)

v250_router = APIRouter(prefix="/api/v2", tags=["supervised-proxy-v250"])


@v250_router.post("/runtime/supervised-proxy")
async def api_supervised_proxy(body: Optional[Dict[str, Any]] = None) -> JSONResponse:
    req = body or {}
    mode = str(req.get("mode", "live_test"))
    target_os = str(req.get("target_os", "linux"))
    if mode == "plan":
        return JSONResponse(
            {
                "ok": True,
                "os_plan": build_supervised_daemon_os_plan(
                    target_os=target_os,
                    listen_port=int(req.get("listen_port", 1080)),
                ),
            }
        )
    res = await run_supervised_proxy_daemon_test(
        payload_bytes=int(req.get("payload_bytes", 8192)),
        target_os=target_os,
    )
    return JSONResponse(res)


@v250_router.get("/runtime/interop-check")
async def api_interop_check() -> JSONResponse:
    return JSONResponse(RealBinaryInteropHarness().run())


@v250_router.get("/runtime/sqlite-outcomes")
async def api_sqlite_outcomes() -> JSONResponse:
    owner = get_runtime_owner()
    return JSONResponse({"ok": True, **owner.status_snapshot()})


__all__ = ["v250_router"]
