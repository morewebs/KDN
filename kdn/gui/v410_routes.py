"""
Project KDN v4.1.0 — FastAPI Routes for Live `/.well-known/mcp.json` &
SEP-2127 AI-Catalog Discovery, Local-LLM Tool-Call Loopback Harness &
Signed Drill-History Diff (`kdn.gui.v410_routes`)
======================================================================

Exposes:
  - `GET /.well-known/mcp.json`
  - `GET /.well-known/mcp/server-card.json`
  - `GET /.well-known/ai-catalog.json`
  - `POST /api/v2/eval/v410-discovery-llm-eval`
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse


v410_router = APIRouter()


@v410_router.get("/.well-known/mcp.json")
async def well_known_mcp_json(request: Request) -> JSONResponse:
    from kdn.mcp.v410_discovery_llm_eval import build_mcp_well_known_manifest

    base_url = str(request.base_url).rstrip("/")
    return JSONResponse(build_mcp_well_known_manifest(base_url=base_url))


@v410_router.get("/.well-known/mcp/server-card.json")
async def well_known_mcp_server_card(request: Request) -> JSONResponse:
    from kdn.mcp.v410_discovery_llm_eval import build_sep2127_server_card

    base_url = str(request.base_url).rstrip("/")
    return JSONResponse(
        build_sep2127_server_card(base_url=base_url),
        media_type="application/mcp-server-card+json",
    )


@v410_router.get("/.well-known/ai-catalog.json")
async def well_known_ai_catalog(request: Request) -> JSONResponse:
    from kdn.mcp.v410_discovery_llm_eval import build_sep2127_ai_catalog

    base_url = str(request.base_url).rstrip("/")
    return JSONResponse(
        build_sep2127_ai_catalog(base_url=base_url),
        media_type="application/ai-catalog+json",
    )


@v410_router.post("/api/v2/eval/v410-discovery-llm-eval")
async def api_v410_discovery_llm_eval(payload: Dict[str, Any], request: Request) -> JSONResponse:
    from kdn.mcp.v410_discovery_llm_eval import run_v410_discovery_llm_eval_async

    base_url = payload.get("base_url") or str(request.base_url).rstrip("/")
    res = await run_v410_discovery_llm_eval_async(
        backend=str(payload.get("backend", "ollama")).strip().lower(),
        scenario=str(payload.get("scenario", "iran-phased-nin-blackout-drill")).strip(),
        target_os=str(payload.get("target_os", "linux")).strip().lower(),
        base_url=str(base_url),
        baseline_jsonl=payload.get("baseline_jsonl"),
        baseline_hmac=payload.get("baseline_hmac"),
        current_jsonl=payload.get("current_jsonl"),
        current_hmac=payload.get("current_hmac"),
    )
    return JSONResponse(res)


__all__ = ["v410_router"]
