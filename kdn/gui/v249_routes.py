"""
Project KDN v2.49.0 — FastAPI Routes for Persistent Runtime Owner & Validated Adapters
(`kdn.gui.v249_routes`)
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from ..carriers.validated_adapters import inspect_host_adapter_capabilities
from ..router.persistent_runtime import OutcomeRecord, get_runtime_owner

v249_router = APIRouter(prefix="/api/v2", tags=["runtime-owner-v249"])


@v249_router.get("/runtime/owner/status")
async def api_runtime_owner_status() -> JSONResponse:
    return JSONResponse({"ok": True, **get_runtime_owner().status_snapshot()})


@v249_router.post("/runtime/owner/outcome")
async def api_runtime_owner_outcome(body: Dict[str, Any]) -> JSONResponse:
    owner = get_runtime_owner()
    try:
        rec = OutcomeRecord(
            endpoint_id=str(body["endpoint_id"]),
            protocol=str(body.get("protocol", "xray")),
            evidence_type=str(body.get("evidence_type", "loopback")),
            authenticated_handshake=bool(body.get("authenticated_handshake", True)),
            transfer_completed=bool(body.get("transfer_completed", True)),
            goodput_mbps=float(body.get("goodput_mbps", 0.0)),
            ttfb_ms=float(body.get("ttfb_ms", 0.0)),
            stalled=bool(body.get("stalled", False)),
            reconnected=bool(body.get("reconnected", False)),
            network_context=str(body.get("network_context", owner.network_context)),
        )
        res = owner.record_outcome(rec)
        return JSONResponse(res)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    except KeyError as exc:
        return JSONResponse({"ok": False, "error": f"Missing required field: {exc}"}, status_code=400)


@v249_router.get("/adapters/capabilities")
async def api_adapters_capabilities() -> JSONResponse:
    return JSONResponse({"ok": True, **inspect_host_adapter_capabilities()})


__all__ = ["v249_router"]
