"""
Project KDN v2.72.0 — FastAPI Route for Offline Censorship Chaos &
Multi-Fault Resilience SLA Auditor (`kdn.gui.v272_routes`)
==================================================================

Exposes:
  - `POST /api/v2/eval/chaos-sla-audit`
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter
from fastapi.responses import JSONResponse


v272_router = APIRouter()


@v272_router.post("/api/v2/eval/chaos-sla-audit")
async def api_chaos_sla_audit(payload: Dict[str, Any]) -> JSONResponse:
    from kdn.probe.chaos_sla_auditor import audit_chaos_sla_suite_async

    suite = str(payload.get("suite", "iran-2026-stealth-blackout")).strip()
    triage_preset = str(payload.get("triage_preset", "iran-nin-2026-escalation")).strip()
    target_os = str(payload.get("target_os", "linux")).strip().lower()
    sla_min_score = float(payload.get("sla_min_score", 90.0))
    max_mttr_ms = float(payload.get("max_mttr_ms", 15000.0))
    res = await audit_chaos_sla_suite_async(
        suite=suite,
        triage_preset=triage_preset,
        target_os=target_os,
        sla_min_score=sla_min_score,
        max_mttr_ms=max_mttr_ms,
    )
    return JSONResponse(res)


__all__ = ["v272_router"]
