"""
KDN Local Experimentation GUI Backend (`kdn.gui.app`)
=====================================================

FastAPI backend serving the interactive KDN Dark-Ops Experimentation Workbench
for packet crafting, Blackout Autopsy probing, multi-resolver DNS striping,
TLS ClientHello SNI fragmentation visualization, Rooted Android / Linux / Windows
kernel hook generation, live Supervised Runtime & Bandit Drift evaluation, and
direct MCP JSON-RPC console testing.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict

from fastapi import FastAPI
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

from kdn import __version__
from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA


app = FastAPI(title="Project KDN Workbench", version=__version__)
_mcp = KDNMCPServer()

STATIC_HTML = Path(__file__).parent / "static" / "index.html"
_TITLE_VERSION_RE = re.compile(r"(<title>[^<]*?)\bv\d+\.\d+\.\d+\b")
_BADGE_VERSION_RE = re.compile(r"(KDN\s+(?:Workbench|Dark-Ops)[^<]*?)\bv\d+\.\d+\.\d+\b")
_SUPERVISED_BANNER = (
    '<div style="background:#0b1326;border-bottom:1px solid #1e293b;padding:8px 18px;'
    'display:flex;justify-content:space-between;align-items:center;font-family:system-ui,sans-serif;font-size:13px;">'
    '<span style="color:#94a3b8;">New in v2.60.0: Cross-Platform Study Fleet Merger & Fault-vs-Censorship Correlator (kdn study-fleet-merge)</span>'
    '<a href="/supervised" style="color:#06b6d4;font-weight:700;text-decoration:none;border:1px solid #06b6d4;'
    'padding:4px 10px;border-radius:6px;">Open /supervised Workbench &rarr;</a></div>'
)


def _render_index_html() -> str:
    html = STATIC_HTML.read_text(encoding="utf-8")
    target = f"v{__version__}"
    if target not in html:
        html = _TITLE_VERSION_RE.sub(rf"\1{target}", html, count=1)
        html = _BADGE_VERSION_RE.sub(rf"\1{target}", html, count=1)
        if target not in html:
            html = re.sub(r"\bv2\.39\.0\b", target, html)
    if 'href="/supervised"' not in html:
        html = re.sub(r"(<body[^>]*>)", rf"\1\n{_SUPERVISED_BANNER}", html, count=1)
    return html


@app.get("/", response_class=HTMLResponse)
async def index() -> HTMLResponse:
    if STATIC_HTML.exists():
        return HTMLResponse(_render_index_html())
    return HTMLResponse("<h1>Project KDN Workbench</h1><p>Static UI not found.</p>")


@app.get("/api/tools")
async def list_tools() -> JSONResponse:
    return JSONResponse({"version": __version__, "tools": TOOLS_SCHEMA})


@app.post("/api/mcp/rpc")
async def mcp_rpc(payload: Dict[str, Any]) -> JSONResponse:
    resp = await _mcp.handle_jsonrpc(payload)
    return JSONResponse(resp or {"status": "accepted"})


@app.post("/api/tool/{tool_name}")
async def run_tool(tool_name: str, args: Dict[str, Any]) -> JSONResponse:
    try:
        res = await _mcp.dispatch_tool(tool_name, args)
        return JSONResponse({"ok": True, "result": res})
    except Exception as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)


from kdn.gui.telemetry import render_prometheus_metrics_text, telemetry_router
from kdn.gui.shadowtls_vaydns_routes import shadowtls_vaydns_router
from kdn.gui.ecosystem_v246_routes import ecosystem_v246_router
from kdn.gui.v247_routes import v247_router
from kdn.gui.v249_routes import v249_router
from kdn.gui.v250_routes import v250_router
from kdn.gui.v251_routes import v251_router
from kdn.gui.v252_routes import v252_router
from kdn.gui.v253_routes import v253_router
from kdn.gui.v254_routes import v254_router
from kdn.gui.v255_routes import v255_router
from kdn.gui.v256_routes import v256_router
from kdn.gui.v257_routes import v257_router
from kdn.gui.v258_routes import v258_router
from kdn.gui.v259_routes import v259_router
from kdn.gui.v260_routes import v260_router
from kdn.gui.v261_routes import v261_router
from kdn.gui.v262_routes import v262_router
from kdn.gui.v263_routes import v263_router
from kdn.gui.v264_routes import v264_router
from kdn.gui.v265_routes import v265_router
from kdn.gui.v266_routes import v266_router
from kdn.gui.v267_routes import v267_router
from kdn.gui.v268_routes import v268_router
from kdn.gui.v269_routes import v269_router
from kdn.gui.v270_routes import v270_router
from kdn.gui.v271_routes import v271_router
from kdn.gui.v272_routes import v272_router
from kdn.gui.v273_routes import v273_router
from kdn.gui.v274_routes import v274_router
from kdn.gui.v275_routes import v275_router
from kdn.gui.v276_routes import v276_router
from kdn.gui.v277_routes import v277_router
from kdn.gui.v278_routes import v278_router
from kdn.gui.v279_routes import v279_router
from kdn.gui.v280_routes import v280_router
from kdn.gui.v281_routes import v281_router
from kdn.gui.v282_routes import v282_router
from kdn.gui.v283_routes import v283_router
from kdn.gui.v284_routes import v284_router
from kdn.gui.v285_routes import v285_router
from kdn.gui.v286_routes import v286_router
from kdn.gui.v287_routes import v287_router
from kdn.gui.v288_routes import v288_router
from kdn.gui.v289_routes import v289_router
from kdn.gui.v290_routes import v290_router
from kdn.gui.v291_routes import v291_router
from kdn.gui.v292_routes import v292_router
from kdn.gui.v293_routes import v293_router
from kdn.gui.v294_routes import v294_router
from kdn.gui.v295_routes import v295_router
from kdn.gui.v296_routes import v296_router
from kdn.gui.v297_routes import v297_router
from kdn.gui.v298_routes import v298_router
from kdn.gui.v299_routes import v299_router
from kdn.gui.v300_routes import v300_router
from kdn.gui.v310_routes import v310_router
from kdn.gui.v320_routes import v320_router
from kdn.gui.v330_routes import v330_router
from kdn.gui.v340_routes import v340_router
from kdn.gui.v350_routes import v350_router
from kdn.gui.v360_routes import v360_router
from kdn.gui.v370_routes import v370_router
from kdn.gui.v380_routes import v380_router
from kdn.gui.v390_routes import v390_router
from kdn.gui.v400_routes import v400_router
from kdn.gui.v410_routes import v410_router
from kdn.gui.v420_routes import v420_router
from kdn.gui.v430_routes import v430_router
from kdn.gui.v440_routes import v440_router
from kdn.gui.v450_routes import v450_router
from kdn.gui.v460_routes import v460_router
from kdn.gui.v470_routes import v470_router
from kdn.gui.v480_routes import v480_router
from kdn.gui.v490_routes import v490_router
from kdn.gui.v500_routes import v500_router
from kdn.gui.v510_routes import v510_router
from kdn.gui.v520_routes import v520_router
from kdn.gui.v530_routes import v530_router
from kdn.gui.v540_routes import v540_router
from kdn.gui.v550_routes import v550_router
from kdn.gui.v560_routes import v560_router
from kdn.gui.v570_routes import v570_router
from kdn.gui.v580_routes import v580_router
from kdn.gui.v590_routes import v590_router
from kdn.gui.v600_routes import v600_router
from kdn.gui.v610_routes import v610_router
from kdn.gui.v620_routes import v620_router
from kdn.gui.v630_routes import v630_router
from kdn.gui.v640_routes import v640_router
from kdn.gui.v650_routes import v650_router
from kdn.gui.v660_routes import v660_router

app.include_router(telemetry_router)
app.include_router(shadowtls_vaydns_router)
app.include_router(ecosystem_v246_router)
app.include_router(v247_router)
app.include_router(v249_router)
app.include_router(v250_router)
app.include_router(v251_router)
app.include_router(v252_router)
app.include_router(v253_router)
app.include_router(v254_router)
app.include_router(v255_router)
app.include_router(v256_router)
app.include_router(v257_router)
app.include_router(v258_router)
app.include_router(v259_router)
app.include_router(v260_router)
app.include_router(v261_router)
app.include_router(v262_router)
app.include_router(v263_router)
app.include_router(v264_router)
app.include_router(v265_router)
app.include_router(v266_router)
app.include_router(v267_router)
app.include_router(v268_router)
app.include_router(v269_router)
app.include_router(v270_router)
app.include_router(v271_router)
app.include_router(v272_router)
app.include_router(v273_router)
app.include_router(v274_router)
app.include_router(v275_router)
app.include_router(v276_router)
app.include_router(v277_router)
app.include_router(v278_router)
app.include_router(v279_router)
app.include_router(v280_router)
app.include_router(v281_router)
app.include_router(v282_router)
app.include_router(v283_router)
app.include_router(v284_router)
app.include_router(v285_router)
app.include_router(v286_router)
app.include_router(v287_router)
app.include_router(v288_router)
app.include_router(v289_router)
app.include_router(v290_router)
app.include_router(v291_router)
app.include_router(v292_router)
app.include_router(v293_router)
app.include_router(v294_router)
app.include_router(v295_router)
app.include_router(v296_router)
app.include_router(v297_router)
app.include_router(v298_router)
app.include_router(v299_router)
app.include_router(v300_router)
app.include_router(v310_router)
app.include_router(v320_router)
app.include_router(v330_router)
app.include_router(v340_router)
app.include_router(v350_router)
app.include_router(v360_router)
app.include_router(v370_router)
app.include_router(v380_router)
app.include_router(v390_router)
app.include_router(v400_router)
app.include_router(v410_router)
app.include_router(v420_router)
app.include_router(v430_router)
app.include_router(v440_router)
app.include_router(v450_router)
app.include_router(v460_router)
app.include_router(v470_router)
app.include_router(v480_router)
app.include_router(v490_router)
app.include_router(v500_router)
app.include_router(v510_router)
app.include_router(v520_router)
app.include_router(v530_router)
app.include_router(v540_router)
app.include_router(v550_router)
app.include_router(v560_router)
app.include_router(v570_router)
app.include_router(v580_router)
app.include_router(v590_router)
app.include_router(v600_router)
app.include_router(v610_router)
app.include_router(v620_router)
app.include_router(v630_router)
app.include_router(v640_router)
app.include_router(v650_router)
app.include_router(v660_router)


@app.get("/metrics")
async def prometheus_metrics() -> PlainTextResponse:
    """v2.32.0: Standard Prometheus 0.0.4 text exposition scrape endpoint."""
    return PlainTextResponse(
        content=render_prometheus_metrics_text(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )
