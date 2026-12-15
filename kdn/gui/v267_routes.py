"""
Project KDN v2.67.0 — FastAPI Routes for Rooted Android Magisk/KernelSU
Module Integrity & `netd`/TPROXY Policy Auditor (`kdn.gui.v267_routes`)
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from ..platforms.android_module_auditor import audit_android_module_suite

v267_router = APIRouter(tags=["android-module-auditor-v267"])


@v267_router.post("/api/v2/eval/android-module-audit")
async def api_android_module_audit(body: Optional[Dict[str, Any]] = None) -> JSONResponse:
    req = body or {}
    try:
        res = audit_android_module_suite(
            kdn_uid=int(req.get("kdn_uid", 10250)),
            tproxy_port=int(req.get("tproxy_port", 12345)),
            dns_port=int(req.get("dns_port", 5353)),
            fwmark=str(req.get("fwmark", "0x2000")).strip(),
            route_table=int(req.get("route_table", 200)),
            enable_hotspot_gateway=bool(req.get("enable_hotspot_gateway", True)),
            hotspot_iface=str(req.get("hotspot_iface", "wlan1")).strip(),
            normalize_ttl=int(req.get("normalize_ttl", 64)),
            target_os=str(req.get("target_os", "android-root")).strip().lower(),
        )
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    return JSONResponse(res, status_code=200)


__all__ = ["v267_router"]
