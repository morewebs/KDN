"""
Project KDN v2.51.0 — FastAPI Routes for Core Process Bridge & Bandit Drift Eval
(`kdn.gui.v251_routes`)
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from ..probe.bandit_drift_eval import run_bandit_drift_eval
from ..router.core_process_bridge import (
    build_core_bridge_os_plan,
    run_core_process_bridge_test,
)

v251_router = APIRouter(prefix="/api/v2", tags=["core-bridge-and-drift-v251"])


@v251_router.post("/runtime/core-bridge")
async def api_core_bridge(body: Optional[Dict[str, Any]] = None) -> JSONResponse:
    req = body or {}
    mode = str(req.get("mode", "live_test"))
    target_os = str(req.get("target_os", "linux"))
    if mode == "plan":
        return JSONResponse(
            {
                "ok": True,
                "os_plan": build_core_bridge_os_plan(
                    target_os=target_os,
                    listen_port=int(req.get("listen_port", 1080)),
                ),
            }
        )
    res = await run_core_process_bridge_test(
        payload_bytes=int(req.get("payload_bytes", 8192)),
        target_os=target_os,
    )
    return JSONResponse(res)


@v251_router.get("/eval/bandit-drift")
async def api_bandit_drift_get(
    steps_per_phase: int = 50,
    gamma: float = 0.92,
    epsilon: float = 0.10,
    seed: int = 2026,
) -> JSONResponse:
    return JSONResponse(
        run_bandit_drift_eval(
            steps_per_phase=steps_per_phase,
            gamma=gamma,
            epsilon=epsilon,
            seed=seed,
        )
    )


@v251_router.post("/eval/bandit-drift")
async def api_bandit_drift_post(body: Optional[Dict[str, Any]] = None) -> JSONResponse:
    req = body or {}
    return JSONResponse(
        run_bandit_drift_eval(
            steps_per_phase=int(req.get("steps_per_phase", 50)),
            gamma=float(req.get("gamma", 0.92)),
            epsilon=float(req.get("epsilon", 0.10)),
            seed=int(req.get("seed", 2026)),
        )
    )


__all__ = ["v251_router"]
