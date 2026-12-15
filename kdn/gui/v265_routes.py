"""
Project KDN v2.65.0 — FastAPI Routes for Offline Local AI Agent Triage &
MCP Tool-Call Benchmark Harness (`kdn.gui.v265_routes`)
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from ..mcp.agent_bench import run_agent_triage_benchmark

v265_router = APIRouter(tags=["agent-bench-v265"])


@v265_router.post("/api/v2/eval/agent-bench")
async def api_agent_bench(body: Optional[Dict[str, Any]] = None) -> JSONResponse:
    req = body or {}
    raw_scenarios = req.get("scenario_ids")
    scenario_ids = None
    if isinstance(raw_scenarios, str) and raw_scenarios.strip():
        scenario_ids = [s.strip() for s in raw_scenarios.split(",") if s.strip()]
    elif isinstance(raw_scenarios, list) and raw_scenarios:
        scenario_ids = [str(s).strip() for s in raw_scenarios if str(s).strip()]

    try:
        res = await run_agent_triage_benchmark(
            protocol_format=str(req.get("protocol_format", "both")).strip().lower(),
            scenario_ids=scenario_ids,
            target_os=str(req.get("target_os", "linux")).strip().lower(),
        )
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    return JSONResponse(res, status_code=200)


__all__ = ["v265_router"]
