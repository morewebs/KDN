"""
Project KDN v3.4.0 — FastAPI Routes for Multi-Peer Ceno/LAN-Mesh Air-Gap
Relay & Bundle Propagation Simulator (`kdn.gui.v340_routes`)
========================================================================

Exposes:
  - `POST /api/v2/eval/v340-mesh-propagation`
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse


v340_router = APIRouter()


@v340_router.post("/api/v2/eval/v340-mesh-propagation")
async def api_v340_mesh_propagation(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.probe.v310_attestation_packager import DEFAULT_OPERATOR_SEED
    from kdn.probe.v340_mesh_propagation_sim import (
        run_v340_mesh_propagation_sim_async,
    )

    res = await run_v340_mesh_propagation_sim_async(
        topology=str(payload.get("topology", "iran-nin-campus-lan-mesh")).strip(),
        target_os=str(payload.get("target_os", "linux")).strip().lower(),
        profile=str(payload.get("profile", "iran-nin-tiered-failover")).strip(),
        operator_seed=str(payload.get("operator_seed", DEFAULT_OPERATOR_SEED)),
    )
    return JSONResponse(res)


__all__ = ["v340_router"]
