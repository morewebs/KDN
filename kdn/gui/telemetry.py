"""
KDN Live GUI Telemetry & API v3 Router (`kdn.gui.telemetry`)
============================================================

FastAPI `APIRouter(prefix="/api/v2", tags=["telemetry"])` providing:
- Live JSON-RPC 2.0 MCP bridging (`/api/v2/mcp`)
- Real-time 7-carrier encrypted loopback benchmarking (`/api/v2/bench`)
- Adaptive Domestic DNS Resolver Benchmarker & Chinvat/VayDNS Optimizer (`/api/v2/dns/bench`)
- 6-Strategy DPI Evasion Matrix runner (`/api/v2/evasion/matrix`)
- QUIC v1/v2 + RFC 9298 MASQUE CONNECT-UDP packet crafter (`/api/v2/masque/craft`)
- Autonomous Local AI Blackout Playbook executor (`/api/v2/playbook`)
- Rooted Android Magisk/KernelSU module generation (`/api/v2/magisk`)
- Bounded in-memory telemetry ring buffer (`/api/v2/telemetry/history`)
- Live host status & Server-Sent Events (SSE) telemetry stream (`/api/v2/status`, `/api/v2/telemetry/stream`)
"""

from __future__ import annotations

import asyncio
import json
import time
from collections import deque
from dataclasses import asdict
from typing import Any, AsyncIterator, Deque, Dict, List, Optional

from fastapi import APIRouter, Query
from fastapi.responses import JSONResponse, PlainTextResponse, StreamingResponse
from pydantic import BaseModel, Field

from kdn import __engine_name__, __version__
from kdn.mcp.agent_sdk import AutonomousBlackoutAgent
from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA
from kdn.platforms import MagiskModuleConfig, build_magisk_module_files, detect_host_environment
from kdn.carriers.hysteria2 import (
    Hysteria2Config,
    run_live_hysteria2_test,
    synthesize_hysteria2_bundle,
    validate_hysteria2_config,
)
from kdn.carriers.amneziawg_v2 import (
    run_live_amneziawg_v2_test,
    synthesize_awg_v2_bundle,
)
from kdn.carriers.dtn_spool import run_live_dtn_mesh_sync_test
from kdn.carriers.mesh_discovery import run_live_mesh_discovery_test
from kdn.crypto.bootstrap import run_bootstrap_roundtrip_test
from kdn.router.bonder import run_live_bonded_striping_test
from kdn.evasion.traffic_mimicry import run_live_traffic_mimicry_test
from kdn.probe.diagnostic_bundle import run_diagnostic_bundle_selftest
from kdn.probe.ooni_bridge import run_ooni_bridge_selftest
from kdn.probe.blockcheck import (
    run_blockcheck_scenario_async,
    run_live_blockcheck_async,
)
from kdn.probe.cdn_scanner import (
    run_cdn_scan_scenario_async,
    run_live_cdn_scan_async,
)
from kdn.probe.dpi_classifier import (
    run_dpi_classifier_scenario_async,
    run_live_dpi_probe_async,
)
from kdn.router.live_runtime import (
    FailoverEventBus,
    run_live_dns_striping_failover_test,
    run_live_failover_loopback_test,
)
from kdn.carriers.sidecar_supervisor import (
    run_live_sidecar_supervisor_test,
    run_sidecar_supervisor_scenario_async,
)
from kdn.carriers.chinvat_relay import (
    run_chinvat_scenario_async,
    run_live_chinvat_chain_test,
)
from kdn.platforms.android_adb_bridge import (
    run_android_adb_bridge_verification,
    run_live_android_adb_inspect,
)
from kdn.router.policy_controller import (
    run_live_policy_autotuner_test,
    run_policy_autotuner_scenario,
)
from kdn.probe import (
    ALL_BENCH_CARRIERS,
    AdaptiveDNSBenchmarker,
    CarrierBenchmarkHarness,
    EvasionMatrixRunner,
)


class TelemetryRecorder:
    """Thread/async-safe bounded in-memory telemetry ring buffer for the KDN GUI Workbench."""

    def __init__(self, maxlen: int = 50) -> None:
        self._started_at: float = time.monotonic()
        self._events: Deque[Dict[str, Any]] = deque(maxlen=maxlen)
        self.total_runs: int = 0
        self.last_fastest_carrier: Optional[str] = None
        self.last_winning_evasion: Optional[str] = None
        self.last_dns_working_count: Optional[int] = None
        self.last_playbook_regime: Optional[str] = None

    def record(self, kind: str, summary: Dict[str, Any]) -> Dict[str, Any]:
        self.total_runs += 1
        entry = {
            "id": self.total_runs,
            "kind": kind,
            "timestamp": int(time.time()),
            "summary": summary,
        }
        self._events.append(entry)
        return entry

    def summary(self) -> Dict[str, Any]:
        return {
            "uptime_sec": round(time.monotonic() - self._started_at, 2),
            "total_runs": self.total_runs,
            "recent_events_count": len(self._events),
            "last_fastest_carrier": self.last_fastest_carrier,
            "last_winning_evasion": self.last_winning_evasion,
            "last_dns_working_count": self.last_dns_working_count,
            "last_playbook_regime": self.last_playbook_regime,
        }

    def history(self) -> Dict[str, Any]:
        return {
            "summary": self.summary(),
            "events": list(self._events),
        }

    def clear(self) -> None:
        self._events.clear()
        self.total_runs = 0
        self.last_fastest_carrier = None
        self.last_winning_evasion = None
        self.last_dns_working_count = None
        self.last_playbook_regime = None


telemetry_router = APIRouter(prefix="/api/v2", tags=["telemetry"])
_mcp_server = KDNMCPServer()
telemetry_recorder = TelemetryRecorder(maxlen=50)
failover_event_bus = FailoverEventBus(maxlen=100)


class BenchRequest(BaseModel):
    carriers: Optional[List[str]] = Field(
        default=None,
        description="Subset of carriers to benchmark; defaults to all carriers.",
    )
    payload_bytes: int = Field(
        default=4096,
        ge=64,
        le=1048576,
        description="Encrypted echo payload size in bytes.",
    )


class MagiskRequest(BaseModel):
    module_id: str = "kdn_blackout_engine"
    module_name: str = "Project KDN Blackout Bypass Engine"
    version: str = "v2.0.0"
    version_code: int = 200
    kdn_uid: int = 10250
    tproxy_port: int = 12345
    dns_port: int = 5353
    fwmark: str = "0x2000"
    route_table: int = 200
    enable_hotspot_gateway: bool = True
    hotspot_iface: str = "wlan1"
    normalize_ttl: int = 64


class DNSBenchRequest(BaseModel):
    tunnel_domain: str = "t.kdn.local"
    resolvers: Optional[List[str]] = None
    burst_count: int = Field(default=6, ge=1, le=32)
    timeout: float = Field(default=1.5, ge=0.2, le=10.0)


class EvasionMatrixRequest(BaseModel):
    target: str = "simulation://iran-filternet"


class MasqueCraftRequest(BaseModel):
    quic_version: str = "v2"
    authority: str = "cloudflare-dns.com"
    target_host: str = "1.1.1.1"
    target_port: int = Field(default=443, ge=1, le=65535)
    payload_text: str = "KDN-MASQUE-PROBE"
    min_initial_bytes: int = Field(default=1200, ge=1200, le=1452)
    grease_capsules: bool = True




class SidecarSynthRequest(BaseModel):
    server_host: str = Field(default="203.0.113.10")
    server_port: int = Field(default=443, ge=1, le=65535)
    sni: str = Field(default="www.microsoft.com")
    mode: str = Field(default="reality-xhttp")
    fingerprint: str = Field(default="chrome")
    xhttp_mode: str = Field(default="packet-up")
    enable_tls_fragment: bool = Field(default=True)
    enable_tun: bool = Field(default=False)
    seed: Optional[str] = Field(default=None)


class PlaybookRequest(BaseModel):
    offline_simulation: Optional[str] = "nin-blackout"
    run_benchmark: bool = True
    benchmark_payload_bytes: int = Field(default=1024, ge=64, le=65536)
    target_os_override: Optional[str] = None


def _build_status_payload() -> Dict[str, Any]:
    return {
        "engine": __engine_name__,
        "version": __version__,
        "timestamp": int(time.time()),
        "host_environment": detect_host_environment(),
        "mcp_tool_count": len(TOOLS_SCHEMA),
        "mcp_tools": [t["name"] for t in TOOLS_SCHEMA],
        "carriers": list(ALL_BENCH_CARRIERS),
        "telemetry_summary": telemetry_recorder.summary(),
        "failover_events_count": failover_event_bus.published_count,
        "last_failover_event": failover_event_bus.last_event(),
    }


@telemetry_router.get("/status")
async def get_status() -> JSONResponse:
    """Return live host environment, KDN version, MCP tool count, carrier catalog, and telemetry summary."""
    return JSONResponse(_build_status_payload())


@telemetry_router.post("/mcp")
async def mcp_bridge(payload: Dict[str, Any]) -> JSONResponse:
    """Direct JSON-RPC 2.0 bridge forwarding requests to `KDNMCPServer().handle_jsonrpc(...)`."""
    resp = await _mcp_server.handle_jsonrpc(payload)
    if resp is None:
        return JSONResponse({"status": "accepted"})
    return JSONResponse(resp)


@telemetry_router.post("/bench")
async def run_benchmark(req: Optional[BenchRequest] = None) -> JSONResponse:
    """Run live encrypted loopback benchmarks across selected KDN carriers."""
    params = req or BenchRequest()
    report = await CarrierBenchmarkHarness.run(
        carriers=params.carriers,
        payload_bytes=params.payload_bytes,
    )
    telemetry_recorder.last_fastest_carrier = report.get("fastest_carrier")
    telemetry_recorder.record(
        "carrier_bench",
        {
            "carriers_tested": report.get("carriers_tested"),
            "all_passed": report.get("all_passed"),
            "fastest_carrier": report.get("fastest_carrier"),
        },
    )
    return JSONResponse(report)


@telemetry_router.post("/dns/bench")
async def run_dns_benchmark(req: Optional[DNSBenchRequest] = None) -> JSONResponse:
    """Run the Adaptive Domestic DNS Resolver Benchmarker & Chinvat/VayDNS Optimizer."""
    params = req or DNSBenchRequest()
    cands = None
    if params.resolvers:
        cands = [
            (r.rsplit(":", 1)[0], int(r.rsplit(":", 1)[1])) if ":" in r else (r, 53)
            for r in params.resolvers
        ]
    plan = await AdaptiveDNSBenchmarker.benchmark_pool(
        candidates=cands,
        tunnel_domain=params.tunnel_domain,
        timeout=params.timeout,
        burst_count=params.burst_count,
    )
    out = plan.to_dict()
    telemetry_recorder.last_dns_working_count = out["working_count"]
    telemetry_recorder.record(
        "dns_bench",
        {
            "tunnel_domain": out["tunnel_domain"],
            "tested_count": out["tested_count"],
            "working_count": out["working_count"],
            "recommended_record_type": out["recommended_record_type"],
            "recommended_mtu_payload": out["recommended_mtu_payload"],
            "chinvat_fallback_needed": out["chinvat_fallback_needed"],
        },
    )
    return JSONResponse(out)


@telemetry_router.post("/evasion/matrix")
async def run_evasion_matrix(req: Optional[EvasionMatrixRequest] = None) -> JSONResponse:
    """Run KDN's 6-strategy DPI Evasion Matrix and rank the fastest winning bypass."""
    params = req or EvasionMatrixRequest()
    report = await EvasionMatrixRunner().run(target=params.target)
    out = report.to_dict()
    telemetry_recorder.last_winning_evasion = out.get("recommended_strategy")
    telemetry_recorder.record(
        "evasion_matrix",
        {
            "target": out.get("target"),
            "passed_count": out.get("passed_count"),
            "recommended_strategy": out.get("recommended_strategy"),
        },
    )
    return JSONResponse(out)


@telemetry_router.post("/masque/craft")
async def craft_quic_masque(req: Optional[MasqueCraftRequest] = None) -> JSONResponse:
    """Craft and inspect a QUIC v1/v2 Initial datagram + RFC 9298 MASQUE CONNECT-UDP capsule."""
    params = req or MasqueCraftRequest()
    out = await _mcp_server.dispatch_tool(
        "kdn_craft_quic_masque",
        params.model_dump(),
    )
    telemetry_recorder.record(
        "masque_craft",
        {
            "quic_version": out.get("quic_version"),
            "h3_datagram_bytes": out.get("h3_datagram_bytes"),
            "meets_rfc9000_initial_min": (out.get("initial_inspection") or {}).get(
                "meets_rfc9000_initial_min"
            ),
        },
    )
    return JSONResponse(out)


@telemetry_router.post("/playbook")
async def run_autonomous_playbook(req: Optional[PlaybookRequest] = None) -> JSONResponse:
    """Execute the AutonomousBlackoutAgent playbook and return the full decision trace."""
    params = req or PlaybookRequest()
    agent = AutonomousBlackoutAgent(mcp_server=_mcp_server)
    trace = await agent.run_playbook(
        offline_simulation=params.offline_simulation,
        run_benchmark=params.run_benchmark,
        benchmark_payload_bytes=params.benchmark_payload_bytes,
        target_os_override=params.target_os_override,
    )
    telemetry_recorder.last_playbook_regime = trace.get("regime")
    if trace.get("benchmark"):
        telemetry_recorder.last_fastest_carrier = trace["benchmark"].get("fastest_carrier")
    telemetry_recorder.record(
        "autonomous_playbook",
        {
            "regime": trace.get("regime"),
            "target_os": trace.get("target_os"),
            "steps_executed": len(trace.get("steps") or []),
            "primary_carrier": (trace.get("recommended_plan") or {}).get("primary_carrier"),
        },
    )
    return JSONResponse(trace)


@telemetry_router.post("/magisk")
async def generate_magisk_module(req: Optional[MagiskRequest] = None) -> JSONResponse:
    """Generate Rooted Android Magisk / KernelSU module scripts as JSON."""
    params = req or MagiskRequest()
    cfg = MagiskModuleConfig(
        module_id=params.module_id,
        module_name=params.module_name,
        version=params.version,
        version_code=params.version_code,
        kdn_uid=params.kdn_uid,
        tproxy_port=params.tproxy_port,
        dns_port=params.dns_port,
        fwmark=params.fwmark,
        route_table=params.route_table,
        enable_hotspot_gateway=params.enable_hotspot_gateway,
        hotspot_iface=params.hotspot_iface,
        normalize_ttl=params.normalize_ttl,
    )
    files = build_magisk_module_files(cfg)
    telemetry_recorder.record(
        "magisk_build",
        {
            "kdn_uid": cfg.kdn_uid,
            "hotspot_iface": cfg.hotspot_iface,
            "file_count": len(files),
        },
    )
    return JSONResponse(
        {
            "config": asdict(cfg),
            "file_count": len(files),
            "files": files,
        }
    )


@telemetry_router.get("/telemetry/history")
async def get_telemetry_history() -> JSONResponse:
    """Return bounded telemetry event history and aggregate counters."""
    return JSONResponse(telemetry_recorder.history())


@telemetry_router.get("/telemetry/stream")
async def telemetry_sse_stream(
    interval_ms: int = Query(default=1000, ge=50, le=60000),
    max_events: int = Query(default=1, ge=1, le=100),
) -> StreamingResponse:
    """Server-Sent Events (SSE) stream emitting live KDN telemetry status snapshots."""

    async def event_generator() -> AsyncIterator[str]:
        for seq in range(1, max_events + 1):
            payload = _build_status_payload()
            payload["seq"] = seq
            yield f"event: status\ndata: {json.dumps(payload)}\n\n"
            if seq < max_events:
                await asyncio.sleep(interval_ms / 1000.0)

    return StreamingResponse(event_generator(), media_type="text/event-stream")


@telemetry_router.post("/sidecar/synth")
async def synthesize_sidecar(req: Optional[SidecarSynthRequest] = None) -> JSONResponse:
    """Synthesize Xray-core (REALITY + XHTTP/Vision) & sing-box sidecar configs via MCP."""
    params = req or SidecarSynthRequest()
    payload = params.model_dump(exclude_none=True)
    out = await _mcp_server.dispatch_tool("kdn_synthesize_sidecar", payload)
    telemetry_recorder.record(
        "sidecar_synth",
        {
            "mode": out.get("mode"),
            "sni": params.sni,
            "server_host": params.server_host,
            "valid": out.get("validation", {}).get("valid", False),
        },
    )
    return JSONResponse(out)


class WinDivertSimRequest(BaseModel):
    mode: str = "wrong-seq"
    target_ports: List[int] = Field(default_factory=lambda: [443, 8443, 2053])
    fake_sni: str = "cdn.aparat.com"
    fake_ttl: int = Field(default=3, ge=1, le=64)
    profile: str = "firefox"


class MagiskPackageRequest(BaseModel):
    kdn_uid: int = 10250
    tproxy_port: int = 12345
    dns_port: int = 5353
    hotspot_iface: str = "wlan1"
    enable_hotspot_gateway: bool = True


@telemetry_router.post("/windivert/simulate")
async def simulate_windivert_live(req: Optional[WinDivertSimRequest] = None) -> JSONResponse:
    """Run Windows WinDivert live packet-splitting & wrong-SEQ simulation via MCP."""
    params = req or WinDivertSimRequest()
    out = await _mcp_server.dispatch_tool("kdn_windivert_live_plan", params.model_dump())
    stats = out.get("stats") or {}
    telemetry_recorder.record(
        "windivert_sim",
        {
            "mode": params.mode,
            "tls_hellos_intercepted": stats.get("tls_hellos_intercepted", 0),
            "packets_injected": stats.get("packets_injected", 0),
            "sni_bypassed_whitelist": stats.get("sni_bypassed_whitelist", 0),
        },
    )
    return JSONResponse(out)


@telemetry_router.post("/magisk/package")
async def package_magisk_module_zip(req: Optional[MagiskPackageRequest] = None) -> JSONResponse:
    """Package and auto-verify a flashable Rooted Android Magisk/KernelSU .zip archive."""
    params = req or MagiskPackageRequest()
    out = await _mcp_server.dispatch_tool("kdn_package_magisk_zip", params.model_dump())
    ver = out.get("verification") or {}
    telemetry_recorder.record(
        "magisk_zip",
        {
            "file_count": out.get("file_count", 0),
            "valid": ver.get("valid", False),
            "sha256_prefix": (out.get("sha256") or "")[:12],
        },
    )
    return JSONResponse(out)


class FailoverDrillRequest(BaseModel):
    scenario: str = "iran-nin-escalation"
    policy: str = "failover"
    failure_threshold: int = Field(default=2, ge=1, le=10)
    cooldown_sec: float = Field(default=30.0, ge=1.0, le=600.0)


_last_daemon_state: Dict[str, Any] = {
    "last_drill_scenario": None,
    "last_final_carrier": None,
    "last_switch_count": 0,
    "last_evasion_escalations": 0,
    "last_recovery_events": 0,
}


@telemetry_router.post("/daemon/drill")
async def run_daemon_failover_drill(req: Optional[FailoverDrillRequest] = None) -> JSONResponse:
    """Run KDN's Self-Healing Multi-Route Failover Daemon drill via MCP."""
    params = req or FailoverDrillRequest()
    out = await _mcp_server.dispatch_tool("kdn_failover_drill", params.model_dump())
    _last_daemon_state.update(
        {
            "last_drill_scenario": out.get("scenario"),
            "last_final_carrier": out.get("final_carrier"),
            "last_switch_count": out.get("switch_count", 0),
            "last_evasion_escalations": out.get("evasion_escalations", 0),
            "last_recovery_events": out.get("recovery_events", 0),
            "circuits": out.get("circuits"),
        }
    )
    for ev in out.get("events") or []:
        failover_event_bus.publish(ev)
    telemetry_recorder.record(
        "failover_drill",
        {
            "scenario": out.get("scenario"),
            "final_carrier": out.get("final_carrier"),
            "switch_count": out.get("switch_count", 0),
            "recovery_events": out.get("recovery_events", 0),
        },
    )
    return JSONResponse(out)


@telemetry_router.get("/daemon/state")
async def get_daemon_state() -> JSONResponse:
    """Return latest Self-Healing Failover Daemon circuit-breaker state."""
    return JSONResponse(_last_daemon_state)


class TorBridgeSynthRequest(BaseModel):
    transport: str = "webtunnel"
    server_ip: str = "198.51.100.42"
    server_port: int = 443
    domain: str = "cdn.example-mirror.org"
    sni_override: Optional[str] = None
    iat_mode: int = Field(default=1, ge=0, le=2)
    socks_port: int = 9050
    kdn_socks_port: int = 1080
    seed: Optional[str] = None


class TorBridgeValidateRequest(BaseModel):
    bridge_line: str


@telemetry_router.post("/tor/synth")
async def synthesize_tor_bridge_route(req: Optional[TorBridgeSynthRequest] = None) -> JSONResponse:
    """Synthesize a Tor Pluggable Transport (WebTunnel/obfs4/Snowflake/kdn-chain) bundle via MCP."""
    params = req or TorBridgeSynthRequest()
    out = await _mcp_server.dispatch_tool("kdn_synthesize_tor_bridge", params.model_dump(exclude_none=True))
    telemetry_recorder.record(
        "tor_synth",
        {
            "transport": out.get("transport"),
            "valid": (out.get("validation") or {}).get("valid", False),
            "score": (out.get("validation") or {}).get("censorship_resilience_score", 0),
        },
    )
    return JSONResponse(out)


@telemetry_router.post("/tor/validate")
async def validate_tor_bridge_route(req: TorBridgeValidateRequest) -> JSONResponse:
    """Validate a Tor Pluggable Transport bridge line via MCP."""
    out = await _mcp_server.dispatch_tool("kdn_synthesize_tor_bridge", {"bridge_line": req.bridge_line})
    telemetry_recorder.record(
        "tor_validate",
        {
            "transport": out.get("transport"),
            "valid": out.get("valid", False),
            "score": out.get("censorship_resilience_score", 0),
        },
    )
    return JSONResponse(out)


class LiveFailoverTestRequest(BaseModel):
    payload_bytes: int = Field(default=512, ge=64, le=65536)


@telemetry_router.post("/runtime/failover-test")
async def run_live_failover_test_route(req: Optional[LiveFailoverTestRequest] = None) -> JSONResponse:
    """Execute live dual-carrier encrypted loopback failover test and stream events to FailoverEventBus."""
    params = req or LiveFailoverTestRequest()
    out = await run_live_failover_loopback_test(
        payload_bytes=params.payload_bytes,
        event_bus=failover_event_bus,
    )
    telemetry_recorder.record(
        "live_failover_test",
        {
            "passed": out.get("passed", False),
            "initial_carrier": out.get("initial_carrier"),
            "failover_carrier": out.get("failover_carrier"),
            "switch_count": out.get("switch_count", 0),
            "elapsed_ms": out.get("elapsed_ms", 0.0),
        },
    )
    return JSONResponse(out)


@telemetry_router.post("/runtime/dns-failover-test")
async def run_live_dns_failover_test_route(req: Optional[LiveFailoverTestRequest] = None) -> JSONResponse:
    """Execute 3-tier FakeHTTP -> Striped Multi-Resolver DNS (TXT) -> AAAA + Chinvat failover test."""
    params = req or LiveFailoverTestRequest(payload_bytes=256)
    out = await run_live_dns_striping_failover_test(
        payload_bytes=params.payload_bytes,
        event_bus=failover_event_bus,
    )
    telemetry_recorder.record(
        "live_dns_striping_failover",
        {
            "passed": out.get("passed", False),
            "striped_resolvers_used": out.get("striped_resolvers_used", 0),
            "active_dns_record_type": out.get("active_dns_record_type"),
            "switch_count": out.get("switch_count", 0),
            "elapsed_ms": out.get("elapsed_ms", 0.0),
        },
    )
    return JSONResponse(out)


class DTNSyncTestRequest(BaseModel):
    bundle_count: int = Field(default=2, ge=1, le=10)
    payload_bytes: int = Field(default=192, ge=32, le=4096)


@telemetry_router.post("/runtime/dtn-sync-test")
async def run_live_dtn_sync_test_route(req: Optional[DTNSyncTestRequest] = None) -> JSONResponse:
    """Execute live 3-node offline DTN spool gossip sync + FakeHTTP egress drain test."""
    params = req or DTNSyncTestRequest()
    out = await run_live_dtn_mesh_sync_test(
        bundle_count=params.bundle_count,
        payload_bytes=params.payload_bytes,
        event_bus=failover_event_bus,
    )
    telemetry_recorder.record(
        "live_dtn_mesh_sync",
        {
            "passed": out.get("passed", False),
            "bundle_count": out.get("bundle_count", 0),
            "drained_count": (out.get("drain_result") or {}).get("drained_count", 0),
            "tombstone_purged_on_mule": out.get("tombstone_purged_on_mule", False),
            "elapsed_ms": out.get("elapsed_ms", 0.0),
        },
    )
    return JSONResponse(out)



class MeshDiscoveryTestRequest(BaseModel):
    bundle_count: int = Field(default=2, ge=1, le=8)
    payload_bytes: int = Field(default=160, ge=32, le=2048)


@telemetry_router.post("/runtime/mesh-discovery-test")
async def run_live_mesh_discovery_route(req: Optional[MeshDiscoveryTestRequest] = None) -> JSONResponse:
    """Execute live 3-node zero-config UDP signed beacon peer discovery + auto-DTN gossip test."""
    params = req or MeshDiscoveryTestRequest()
    out = await run_live_mesh_discovery_test(
        bundle_count=params.bundle_count,
        payload_bytes=params.payload_bytes,
        event_bus=failover_event_bus,
    )
    telemetry_recorder.record(
        "live_mesh_discovery",
        {
            "passed": out.get("passed", False),
            "rogue_beacon_rejected": out.get("rogue_beacon_rejected", False),
            "replay_beacon_rejected": out.get("replay_beacon_rejected", False),
            "multi_hop_exit_learned": out.get("multi_hop_exit_learned", False),
            "decrypted_on_exit_count": out.get("decrypted_on_exit_count", 0),
            "elapsed_ms": out.get("elapsed_ms", 0.0),
        },
    )
    return JSONResponse(out)



class BootstrapTestRequest(BaseModel):
    cluster_name: str = "tehran-nin-survival"
    passphrase: str = "kdn-airgap-passphrase-v26"


@telemetry_router.post("/runtime/bootstrap-test")
async def run_bootstrap_bundle_test_route(req: Optional[BootstrapTestRequest] = None) -> JSONResponse:
    """Execute offline encrypted kdn://boot/v1/ bootstrap bundle roundtrip + security check."""
    params = req or BootstrapTestRequest()
    out = run_bootstrap_roundtrip_test(
        cluster_name=params.cluster_name,
        passphrase=params.passphrase,
        event_bus=failover_event_bus,
    )
    telemetry_recorder.record(
        "bootstrap_bundle",
        {
            "passed": out.get("passed", False),
            "uri_chars": (out.get("inspection") or {}).get("uri_chars", 0),
            "sms_chunks_count": out.get("sms_chunks_count", 0),
            "elapsed_ms": out.get("elapsed_ms", 0.0),
        },
    )
    return JSONResponse(out)


class BondTestRequest(BaseModel):
    payload_bytes: int = Field(default=4096, ge=256, le=65536)
    chunk_size: int = Field(default=512, ge=64, le=8192)
    max_concurrency: int = Field(default=6, ge=1, le=32)


@telemetry_router.post("/runtime/bond-test")
async def run_bonded_striping_test_route(req: Optional[BondTestRequest] = None) -> JSONResponse:
    """Execute live 3-carrier weighted bandwidth striping & mid-session carrier-cut redistribution test."""
    params = req or BondTestRequest()
    out = await run_live_bonded_striping_test(
        payload_bytes=params.payload_bytes,
        chunk_size=params.chunk_size,
        max_concurrency=params.max_concurrency,
        event_bus=failover_event_bus,
    )
    p1 = out.get("phase1_three_carrier_stripe") or {}
    telemetry_recorder.record(
        "bonded_striping",
        {
            "passed": out.get("passed", False),
            "carriers_used": len(p1.get("carriers_used") or []),
            "aggregate_kbps": p1.get("aggregate_kbps", 0.0),
            "elapsed_ms": out.get("elapsed_ms", 0.0),
        },
    )
    return JSONResponse(out)


class MimicryTestRequest(BaseModel):
    profile: str = "aparat_hls_video"
    payload_bytes: int = Field(default=24576, ge=1024, le=131072)
    chaff_ratio: Optional[float] = Field(default=None, ge=0.0, le=0.5)
    sni: str = "cdn.aparat.com"


@telemetry_router.post("/runtime/mimicry-test")
async def run_traffic_mimicry_test_route(req: Optional[MimicryTestRequest] = None) -> JSONResponse:
    """Execute v2.8.0 JA4 fingerprint audit & live FakeHTTP adaptive traffic mimicry test."""
    params = req or MimicryTestRequest()
    out = await run_live_traffic_mimicry_test(
        profile_name=params.profile,
        payload_bytes=params.payload_bytes,
        chaff_ratio=params.chaff_ratio,
        sni=params.sni,
        event_bus=failover_event_bus,
    )
    metrics = out.get("mimicry_metrics") or {}
    telemetry_recorder.record(
        "traffic_mimicry",
        {
            "passed": out.get("passed", False),
            "profile": out.get("profile"),
            "mimicry_score": metrics.get("mimicry_score", 0.0),
            "ml_evasion_improvement_pct": metrics.get("ml_evasion_improvement_pct", 0.0),
            "elapsed_ms": out.get("elapsed_ms", 0.0),
        },
    )
    return JSONResponse(out)


class DiagnosticBundleRequest(BaseModel):
    simulate_regime: str = "NIN_INTRANET_ONLY"
    profile: str = "aparat_hls_video"
    sni: str = "cdn.aparat.com"


@telemetry_router.post("/runtime/diagnostic-bundle")
async def run_diagnostic_bundle_route(req: Optional[DiagnosticBundleRequest] = None) -> JSONResponse:
    """Execute v2.9.0 secret-redacted censorship diagnostic bundle export & HMAC tamper self-test."""
    params = req or DiagnosticBundleRequest()
    out = await run_diagnostic_bundle_selftest(
        simulate_regime=params.simulate_regime,
        mimicry_profile=params.profile,
        sni=params.sni,
        event_bus=failover_event_bus,
    )
    telemetry_recorder.record(
        "diagnostic_bundle",
        {
            "passed": out.get("passed", False),
            "bundle_id": out.get("bundle_id"),
            "regime": out.get("regime"),
            "sections_count": out.get("sections_count", 0),
            "archive_size_bytes": out.get("archive_size_bytes", 0),
            "elapsed_ms": out.get("elapsed_ms", 0.0),
        },
    )
    return JSONResponse(out)


class OONIIngestRequest(BaseModel):
    scenario: str = "iran-multi-asn"


@telemetry_router.post("/runtime/ooni-ingest")
async def run_ooni_ingest_route(req: Optional[OONIIngestRequest] = None) -> JSONResponse:
    """Execute v2.10.0 OONI/CSV/KDN bundle correlation & per-ASN bypass profile synthesis."""
    params = req or OONIIngestRequest()
    out = await run_ooni_bridge_selftest(
        scenario=params.scenario,
        event_bus=failover_event_bus,
    )
    telemetry_recorder.record(
        "ooni_ingest",
        {
            "passed": out.get("passed", False),
            "scenario": out.get("scenario"),
            "asns_analyzed": out.get("asns_analyzed", 0),
            "escalating_asns": out.get("escalating_asns", []),
            "elapsed_ms": out.get("elapsed_ms", 0.0),
        },
    )
    return JSONResponse(out)



class PolicyAutotuneRequest(BaseModel):
    mode: str = "live_test"  # "live_test" | "scenario"
    scenario: str = "irancell-nov2026-escalation"
    target_os: str = "linux"
    payload_bytes: int = Field(default=512, ge=64, le=8192)


@telemetry_router.post("/runtime/policy-autotune")
async def run_policy_autotune_route(req: Optional[PolicyAutotuneRequest] = None) -> JSONResponse:
    """Execute v2.11.0 Autonomous Live Evasion Auto-Tuner & Continuous Carrier Policy Controller."""
    params = req or PolicyAutotuneRequest()
    if params.mode == "scenario":
        out = run_policy_autotuner_scenario(
            scenario=params.scenario,
            target_os=params.target_os,
            event_bus=failover_event_bus,
        )
    else:
        out = await run_live_policy_autotuner_test(
            payload_bytes=params.payload_bytes,
            event_bus=failover_event_bus,
        )
    telemetry_recorder.record(
        "policy_autotune",
        {
            "passed": out.get("passed", False),
            "mode": params.mode,
            "final_carrier": out.get("final_carrier") or (out.get("snapshot", {}).get("state", {}).get("primary_carrier")),
            "transitions_count": len(out.get("transitions") or []),
            "elapsed_ms": out.get("elapsed_ms", 0.0),
        },
    )
    return JSONResponse(out)


@telemetry_router.get("/telemetry/failover-stream")
async def telemetry_failover_sse_stream(
    replay: int = Query(default=10, ge=0, le=100),
    max_events: int = Query(default=20, ge=1, le=200),
    timeout_sec: float = Query(default=5.0, ge=0.1, le=120.0),
) -> StreamingResponse:
    """Real-time Server-Sent Events (SSE) stream emitting live `failover` circuit-breaker events."""

    async def event_generator() -> AsyncIterator[str]:
        emitted = 0
        async for ev in failover_event_bus.subscribe(
            replay=replay,
            max_events=max_events,
            timeout_sec=timeout_sec,
        ):
            emitted += 1
            yield f"event: failover\ndata: {json.dumps(ev)}\n\n"
        if emitted == 0:
            hb = {
                "event_type": "heartbeat",
                "published_count": failover_event_bus.published_count,
                "timestamp": round(time.time(), 3),
            }
            yield f"event: heartbeat\ndata: {json.dumps(hb)}\n\n"

    return StreamingResponse(event_generator(), media_type="text/event-stream")

class SidecarSuperviseRequest(BaseModel):
    mode: str = "live_test"  # "live_test" | "scenario"
    scenario: str = "dpi-xhttp-rotation-and-failover"
    engine: str = "xray"
    platform_target: str = "linux"
    fallback_carrier: str = "fakehttp"
    payload_bytes: int = Field(default=512, ge=64, le=4096)


@telemetry_router.post("/runtime/sidecar-supervise")
async def run_sidecar_supervise_route(req: Optional[SidecarSuperviseRequest] = None) -> JSONResponse:
    """Execute v2.12.0 Live Xray-core / sing-box Process Supervisor & Sidecar Failover Bridge."""
    params = req or SidecarSuperviseRequest()
    if params.mode == "scenario":
        out = await run_sidecar_supervisor_scenario_async(
            scenario=params.scenario,
            engine=params.engine,
            platform_target=params.platform_target,
            fallback_carrier=params.fallback_carrier,
            event_bus=failover_event_bus,
        )
    else:
        out = await run_live_sidecar_supervisor_test(
            payload_bytes=params.payload_bytes,
            platform_target=params.platform_target,
            event_bus=failover_event_bus,
        )
    snap = out.get("final_snapshot") or {}
    telemetry_recorder.record(
        "sidecar_supervisor",
        {
            "passed": out.get("passed", False),
            "mode": params.mode,
            "engine": snap.get("engine", params.engine),
            "state": snap.get("state"),
            "rotations": snap.get("rotations", 0),
            "fallback_active": snap.get("fallback_active", False),
            "elapsed_ms": out.get("elapsed_ms", 0.0),
        },
    )
    return JSONResponse(out)



class ChinvatRelayRequest(BaseModel):
    mode: str = "live_test"  # "live_test" | "scenario"
    scenario: str = "dc-dns-sinkhole-failover"
    platform_target: str = "linux"
    payload_bytes: int = Field(default=512, ge=64, le=4096)


@telemetry_router.post("/runtime/chinvat-relay")
async def run_chinvat_relay_route(req: Optional[ChinvatRelayRequest] = None) -> JSONResponse:
    """Execute v2.13.0 Live Chinvat Domestic Relay Orchestrator & Multi-Hop Chain Health Monitor."""
    params = req or ChinvatRelayRequest()
    if params.mode == "scenario":
        out = await run_chinvat_scenario_async(
            scenario=params.scenario,
            platform_target=params.platform_target,
            event_bus=failover_event_bus,
        )
    else:
        out = await run_live_chinvat_chain_test(
            payload_bytes=params.payload_bytes,
            platform_target=params.platform_target,
            event_bus=failover_event_bus,
        )
    snap = out.get("snapshot") or {}
    telemetry_recorder.record(
        "chinvat_relay",
        {
            "passed": out.get("passed", False),
            "mode": params.mode,
            "active_node_id": snap.get("active_node_id"),
            "port_hops": snap.get("port_hops", 0),
            "failover_switches": snap.get("failover_switches", 0),
            "sinkholes_detected": snap.get("sinkholes_detected", 0),
            "elapsed_ms": out.get("elapsed_ms", 0.0),
        },
    )
    return JSONResponse(out)


class AndroidAdbBridgeRequest(BaseModel):
    mode: str = "verify"  # "verify" | "live_adb"
    scenario: str = "netd-drift-private-dns-leak"
    auto_heal: bool = True
    deploy_module: bool = True
    bind_tunnels: bool = True
    serial: Optional[str] = None
    dry_run: bool = True
    kdn_uid: int = Field(default=10250, ge=0)
    tproxy_port: int = Field(default=12345, ge=1, le=65535)
    dns_port: int = Field(default=5353, ge=1, le=65535)
    hotspot_iface: str = "wlan1"


@telemetry_router.post("/runtime/android-adb")
async def run_android_adb_route(req: Optional[AndroidAdbBridgeRequest] = None) -> JSONResponse:
    """Execute v2.14.0 Live Rooted Android (`su`) ADB & Magisk/KernelSU Runtime Verification Bridge."""
    params = req or AndroidAdbBridgeRequest()
    if params.mode == "live_adb":
        out = run_live_android_adb_inspect(
            serial=params.serial,
            auto_heal=params.auto_heal,
            dry_run=params.dry_run,
            kdn_uid=params.kdn_uid,
            tproxy_port=params.tproxy_port,
            dns_port=params.dns_port,
            hotspot_iface=params.hotspot_iface,
            event_bus=failover_event_bus,
        )
    else:
        out = run_android_adb_bridge_verification(
            scenario=params.scenario,
            auto_heal=params.auto_heal,
            deploy_module=params.deploy_module,
            bind_tunnels=params.bind_tunnels,
            kdn_uid=params.kdn_uid,
            tproxy_port=params.tproxy_port,
            dns_port=params.dns_port,
            hotspot_iface=params.hotspot_iface,
            event_bus=failover_event_bus,
        )
    caps = out.get("capabilities") or {}
    rv = out.get("runtime_verification") or {}
    telemetry_recorder.record(
        "android_adb_bridge",
        {
            "passed": out.get("passed", caps.get("ready_for_tproxy", False)),
            "mode": params.mode,
            "scenario": params.scenario,
            "root_framework": caps.get("root_framework"),
            "ready_for_tproxy": caps.get("ready_for_tproxy", False),
            "drift_detected": rv.get("drift_detected", False),
            "post_heal_healthy": rv.get("post_heal_healthy"),
            "elapsed_ms": out.get("elapsed_ms", 0.0),
        },
    )
    return JSONResponse(out)


class DPIClassifyRequest(BaseModel):
    mode: str = "scenario"  # "scenario" | "live_probe"
    scenario: str = "mci-rst-injection"
    host: Optional[str] = None
    port: int = Field(default=443, ge=1, le=65535)
    sni: Optional[str] = None
    timeout: float = Field(default=1.5, ge=0.1, le=10.0)
    target_os: str = "linux"
    asn: str = "AS197207"
    feed_policy_controller: bool = True


@telemetry_router.post("/probe/dpi-classify")
async def run_dpi_classify_route(req: Optional[DPIClassifyRequest] = None) -> JSONResponse:
    """Execute v2.15.0 PCAP-Free Live DPI Signature Fingerprinter & Censorship-Block Classifier."""
    params = req or DPIClassifyRequest()
    if params.mode == "live_probe" and params.host:
        out = await run_live_dpi_probe_async(
            host=params.host,
            port=params.port,
            sni=params.sni,
            timeout=params.timeout,
            target_os=params.target_os,
            asn=params.asn,
            feed_policy_controller=params.feed_policy_controller,
            event_bus=failover_event_bus,
        )
    else:
        out = await run_dpi_classifier_scenario_async(
            scenario=params.scenario,
            target_os=params.target_os,
            asn=params.asn,
            feed_policy_controller=params.feed_policy_controller,
            event_bus=failover_event_bus,
        )
    verdict = out.get("verdict") or {}
    telemetry_recorder.record(
        "dpi_classifier",
        {
            "passed": out.get("passed", False),
            "mode": out.get("mode"),
            "scenario": params.scenario,
            "block_class": verdict.get("block_class"),
            "confidence": verdict.get("confidence"),
            "recommended_carrier": verdict.get("recommended_carrier"),
            "recommended_evasion": verdict.get("recommended_evasion"),
        },
    )
    return JSONResponse(out)


class BlockcheckRequest(BaseModel):
    mode: str = "scenario"  # "scenario" | "live"
    scenario: str = "stateful-reassembly-dpi"
    host: Optional[str] = None
    port: int = Field(default=443, ge=1, le=65535)
    target_sni: Optional[str] = None
    timeout: float = Field(default=1.5, ge=0.1, le=10.0)
    target_os: str = "linux"
    asn: str = "AS197207"
    dpi_block_class: Optional[str] = None
    feed_policy_controller: bool = True


@telemetry_router.post("/probe/blockcheck")
async def run_blockcheck_route(req: Optional[BlockcheckRequest] = None) -> JSONResponse:
    """Execute v2.16.0 Automated blockcheck-Style Live DPI Desync Auto-Discovery & Rule Synthesizer."""
    params = req or BlockcheckRequest()
    if params.mode == "live" and params.host:
        out = await run_live_blockcheck_async(
            host=params.host,
            port=params.port,
            target_sni=params.target_sni,
            target_os=params.target_os,
            timeout=params.timeout,
            asn=params.asn,
            dpi_block_class=params.dpi_block_class,
            feed_policy_controller=params.feed_policy_controller,
            event_bus=failover_event_bus,
        )
    else:
        out = await run_blockcheck_scenario_async(
            scenario=params.scenario,
            target_sni=params.target_sni or "blocked.example.com",
            target_os=params.target_os,
            asn=params.asn,
            dpi_block_class=params.dpi_block_class,
            feed_policy_controller=params.feed_policy_controller,
            event_bus=failover_event_bus,
        )
    verdict = out.get("verdict") or {}
    winner = verdict.get("winning_strategy") or {}
    telemetry_recorder.record(
        "blockcheck",
        {
            "passed": out.get("passed", False),
            "mode": out.get("mode"),
            "scenario": params.scenario,
            "winning_strategy": winner.get("strategy_id"),
            "passed_count": verdict.get("passed_count", 0),
            "total_tested": verdict.get("total_candidates_tested", 0),
            "elapsed_ms": verdict.get("elapsed_ms", 0.0),
        },
    )
    return JSONResponse(out)


class CDNScanRequest(BaseModel):
    mode: str = "scenario"  # "scenario" | "live"
    scenario: str = "iran-nov2026-cf-throttle"
    providers: List[str] = Field(default_factory=lambda: ["cloudflare", "fastly", "gcore"])
    ports: List[int] = Field(default_factory=lambda: [443])
    sni: str = "speed.cloudflare.com"
    max_per_provider: int = Field(default=6, ge=1, le=64)
    custom_cidrs: Optional[List[str]] = None
    exclude_cidrs: Optional[List[str]] = None
    timeout: float = Field(default=2.0, ge=0.1, le=10.0)
    chunk_stall_timeout: float = Field(default=1.5, ge=0.05, le=10.0)
    attempts: int = Field(default=3, ge=1, le=10)
    target_os: str = "linux"
    asn: str = "AS197207"
    top_n: int = Field(default=5, ge=1, le=50)
    feed_policy_controller: bool = True


@telemetry_router.post("/probe/cdn-scan")
async def run_cdn_scan_route(req: Optional[CDNScanRequest] = None) -> JSONResponse:
    """Execute v2.17.0 Multi-CDN Clean Anycast Edge IP Scanner & Stall-Resistant Validator."""
    params = req or CDNScanRequest()
    if params.mode == "live":
        out = await run_live_cdn_scan_async(
            providers=params.providers,
            ports=params.ports,
            sni=params.sni,
            max_per_provider=params.max_per_provider,
            custom_cidrs=params.custom_cidrs,
            exclude_cidrs=params.exclude_cidrs,
            timeout=params.timeout,
            chunk_stall_timeout=params.chunk_stall_timeout,
            attempts=params.attempts,
            target_os=params.target_os,
            asn=params.asn,
            top_n=params.top_n,
            feed_policy_controller=params.feed_policy_controller,
            event_bus=failover_event_bus,
        )
    else:
        out = await run_cdn_scan_scenario_async(
            scenario=params.scenario,
            sni=params.sni,
            target_os=params.target_os,
            asn=params.asn,
            top_n=params.top_n,
            feed_policy_controller=params.feed_policy_controller,
            event_bus=failover_event_bus,
        )
    rep = out.get("report") or {}
    telemetry_recorder.record(
        "cdn_scan",
        {
            "passed": out.get("passed", False),
            "mode": out.get("mode"),
            "scenario": params.scenario,
            "clean_count": rep.get("clean_count", 0),
            "stalled_count": rep.get("stalled_count", 0),
            "cloudflare_throttled": rep.get("cloudflare_throttled", False),
            "recommended_provider": rep.get("recommended_provider"),
            "elapsed_ms": rep.get("elapsed_ms", 0.0),
        },
    )
    return JSONResponse(out)


class Hysteria2Request(BaseModel):
    mode: str = "live_test"  # "live_test" | "synth" | "validate"
    obfs_mode: str = "gecko"
    server_host: str = "203.0.113.42"
    server_port: int = Field(default=443, ge=1, le=65535)
    sni: str = "cdn.aparat.com"
    up_mbps: int = Field(default=50, ge=1, le=10000)
    down_mbps: int = Field(default=100, ge=1, le=10000)
    port_hopping_spec: str = "20000-25000"
    simulated_loss_rate: float = Field(default=0.0, ge=0.0, le=0.5)
    target_os: str = "linux"
    payload_bytes: int = Field(default=2048, ge=128, le=16384)
    seed: Optional[str] = None


@telemetry_router.post("/runtime/hysteria2")
async def run_hysteria2_route(req: Optional[Hysteria2Request] = None) -> JSONResponse:
    """Execute v2.19.0 KDN-Hysteria2 (Salamander/Gecko, HTTP/3 233 HyOK, Brutal CC & Port Hopping)."""
    params = req or Hysteria2Request()
    if params.mode == "synth":
        out = synthesize_hysteria2_bundle(
            server_host=params.server_host,
            server_port=params.server_port,
            sni=params.sni,
            obfs_mode=params.obfs_mode,
            up_mbps=params.up_mbps,
            down_mbps=params.down_mbps,
            port_hopping_spec=params.port_hopping_spec,
            target_os=params.target_os,
            seed=params.seed,
        )
        telemetry_recorder.record(
            "hysteria2",
            {
                "mode": "synth",
                "obfs_mode": params.obfs_mode,
                "valid": (out.get("validation") or {}).get("valid", False),
            },
        )
        return JSONResponse(out)
    if params.mode == "validate":
        cfg = Hysteria2Config(
            host=params.server_host,
            port=params.server_port,
            sni=params.sni,
            obfs_mode=params.obfs_mode,
            up_mbps=params.up_mbps,
            down_mbps=params.down_mbps,
            port_hopping_spec=params.port_hopping_spec,
        )
        out = {"config": cfg.to_dict(), "validation": validate_hysteria2_config(cfg)}
        telemetry_recorder.record("hysteria2", {"mode": "validate", "valid": out["validation"]["valid"]})
        return JSONResponse(out)

    out = await run_live_hysteria2_test(
        obfs_mode=params.obfs_mode,
        payload_bytes=params.payload_bytes,
        simulated_loss_rate=params.simulated_loss_rate,
        up_mbps=params.up_mbps,
        down_mbps=params.down_mbps,
        target_os=params.target_os,
        seed=params.seed or "kdn-v219-hy2",
        event_bus=failover_event_bus,
    )
    telemetry_recorder.record(
        "hysteria2",
        {
            "mode": "live_test",
            "passed": out.get("passed", False),
            "obfs_mode": out.get("obfs_mode"),
            "rtt_ms": out.get("rtt_ms", 0.0),
        },
    )
    return JSONResponse(out)


class AmneziaWGv2Request(BaseModel):
    mode: str = "live_test"  # "live_test" | "synth"
    version: str = "awg-2.0"
    cps_preset: str = "quic_initial"
    server_host: str = "203.0.113.42"
    server_port: int = Field(default=443, ge=1, le=65535)
    iran_split_tunnel: bool = True
    target_os: str = "linux"
    payload_bytes: int = Field(default=2048, ge=128, le=16384)
    seed: Optional[str] = None


@telemetry_router.post("/runtime/amneziawg-v2")
async def run_amneziawg_v2_route(req: Optional[AmneziaWGv2Request] = None) -> JSONResponse:
    """Execute v2.18.0 AmneziaWG 2.0 / 3.1 Obfuscated UDP Carrier & CPS Signature Synthesizer."""
    params = req or AmneziaWGv2Request()
    if params.mode == "synth":
        out = synthesize_awg_v2_bundle(
            version=params.version,
            cps_preset=params.cps_preset,
            server_host=params.server_host,
            server_port=params.server_port,
            iran_split_tunnel=params.iran_split_tunnel,
            target_os=params.target_os,
            seed=params.seed,
        )
        telemetry_recorder.record(
            "amneziawg_v2",
            {
                "mode": "synth",
                "version": out.get("version"),
                "cps_preset": out.get("cps_preset"),
                "valid": (out.get("validation") or {}).get("valid", False),
            },
        )
        return JSONResponse(out)

    out = await run_live_amneziawg_v2_test(
        version=params.version,
        cps_preset=params.cps_preset,
        payload_bytes=params.payload_bytes,
        target_os=params.target_os,
        seed=params.seed or "kdn-v218-selftest",
        event_bus=failover_event_bus,
    )
    telemetry_recorder.record(
        "amneziawg_v2",
        {
            "mode": "live_test",
            "passed": out.get("passed", False),
            "version": out.get("version"),
            "cps_preset": out.get("cps_preset"),
            "rtt_ms": out.get("rtt_ms", 0.0),
            "elapsed_ms": out.get("elapsed_ms", 0.0),
        },
    )
    return JSONResponse(out)


@telemetry_router.post("/runtime/udp-obfs-failover")
async def run_udp_obfs_failover_route(payload: Optional[Dict[str, Any]] = None) -> JSONResponse:
    """Run live 3-tier FakeHTTP -> Hysteria 2 (Gecko/Brutal) -> AmneziaWG 2.0/3.1 failover or drill."""
    body = payload or {}
    mode = str(body.get("mode", "live_test"))
    if mode == "policy_drill":
        from kdn.router.policy_controller import run_policy_autotuner_scenario

        out = run_policy_autotuner_scenario(
            scenario="cellular-loss-udp-escalation",
            target_os=str(body.get("target_os", "linux")),
        )
    elif mode == "failover_drill":
        from kdn.router.failover_daemon import run_failover_drill

        out = run_failover_drill(scenario="high-loss-cellular-blackout")
    else:
        from kdn.router.live_runtime import run_live_udp_obfs_failover_test

        out = await run_live_udp_obfs_failover_test(
            payload_bytes=int(body.get("payload_bytes", 1024)),
            simulated_loss_rate=float(body.get("simulated_loss_rate", 0.15)),
            event_bus=failover_event_bus,
        )
    telemetry_recorder.record(
        "udp_obfs_failover",
        {
            "mode": mode,
            "passed": out.get("passed", True),
            "switch_count": out.get("switch_count", 0),
            "elapsed_ms": out.get("elapsed_ms", 0.0),
        },
    )
    return JSONResponse(out)


@telemetry_router.post("/evasion/ech-bootstrap")
async def run_ech_bootstrap_route(payload: Optional[Dict[str, Any]] = None) -> JSONResponse:
    """Run v2.21.0 RFC 9849 ECH + DNS Type 65 HTTPS RR + RFC 8484 DoH bootstrap engine."""
    from kdn.evasion.ech_bootstrap import (
        classify_ech_censorship_scenario,
        run_live_ech_bootstrap_test,
        synthesize_ech_bundle,
    )

    body = payload or {}
    mode = str(body.get("mode", "live_test"))
    inner_sni = str(body.get("inner_sni", "blocked-news.org"))
    public_name = str(body.get("public_name", "cloudflare-ech.com"))
    target_os = str(body.get("target_os", "linux"))
    if mode == "synth":
        out = synthesize_ech_bundle(
            public_name=public_name,
            inner_sni=inner_sni,
            doh_endpoint=str(body.get("doh_endpoint", "https://1.1.1.1/dns-query")),
            target_os=target_os,
            seed=body.get("seed"),
        )
    elif mode == "scenario":
        out = classify_ech_censorship_scenario(
            scenario=str(body.get("scenario", "iran-dns-type65-stripped")),
            target_os=target_os,
            inner_sni=inner_sni,
            public_name=public_name,
        )
    else:
        out = await run_live_ech_bootstrap_test(
            inner_sni=inner_sni,
            public_name=public_name,
            event_bus=failover_event_bus,
        )
    telemetry_recorder.record(
        "ech_bootstrap",
        {
            "mode": mode,
            "passed": out.get("passed", True),
            "elapsed_ms": out.get("elapsed_ms", 0.0),
        },
    )
    return JSONResponse(out)


@telemetry_router.post("/runtime/ech-splithttp-test")
async def run_ech_splithttp_route(payload: Optional[Dict[str, Any]] = None) -> JSONResponse:
    """Run v2.22.0 live DoH + ECH-wrapped SplitHTTP loopback and ECH policy upgrade / TSPU pivot drill."""
    from kdn.carriers.splithttp_tls import run_live_ech_splithttp_test
    from kdn.router.policy_controller import run_policy_autotuner_scenario

    body = payload or {}
    mode = str(body.get("mode", "combined"))
    inner_sni = str(body.get("inner_sni", "blocked-news.org"))
    public_name = str(body.get("public_name", "cloudflare-ech.com"))
    payload_bytes = int(body.get("payload_bytes", 1024))
    target_os = str(body.get("target_os", "linux"))
    if mode == "live_test":
        out = await run_live_ech_splithttp_test(
            inner_sni=inner_sni,
            public_name=public_name,
            payload_bytes=payload_bytes,
            event_bus=failover_event_bus,
        )
    elif mode == "policy_drill":
        out = run_policy_autotuner_scenario(
            scenario="ech-doh-upgrade-and-tspu-pivot",
            target_os=target_os,
            event_bus=failover_event_bus,
        )
    else:
        live_res = await run_live_ech_splithttp_test(
            inner_sni=inner_sni,
            public_name=public_name,
            payload_bytes=payload_bytes,
            event_bus=failover_event_bus,
        )
        drill_res = run_policy_autotuner_scenario(
            scenario="ech-doh-upgrade-and-tspu-pivot",
            target_os=target_os,
            event_bus=failover_event_bus,
        )
        out = {
            "passed": bool(live_res.get("passed")) and bool(drill_res.get("passed")),
            "mode": "combined",
            "elapsed_ms": round(float(live_res.get("elapsed_ms", 0.0)) + float(drill_res.get("elapsed_ms", 0.0)), 2),
            "live_ech_splithttp": live_res,
            "policy_drill": drill_res,
        }
    telemetry_recorder.record(
        "ech_splithttp_test",
        {
            "mode": mode,
            "passed": out.get("passed", True),
            "elapsed_ms": out.get("elapsed_ms", 0.0),
        },
    )
    return JSONResponse(out)


@telemetry_router.post("/probe/dns-race")
async def run_encrypted_dns_race_route(payload: Optional[Dict[str, Any]] = None) -> JSONResponse:
    """Run the Multi-Provider Encrypted DNS Racer (DoH/DoT/DoQ/Chinvat) & ECH Type 65 failover."""
    from kdn.probe.encrypted_dns_racer import (
        run_encrypted_dns_race_scenario,
        run_live_encrypted_dns_race_test,
    )

    body = payload or {}
    mode = str(body.get("mode", "live_test"))
    scenario = str(body.get("scenario", "russia-aug2026-doh-dot-block"))
    domain = str(body.get("domain", "blocked-news.org"))
    public_name = str(body.get("public_name", "cloudflare-ech.com"))
    verify_splithttp = bool(body.get("verify_splithttp", True))
    payload_bytes = int(body.get("payload_bytes", 512))
    target_os = str(body.get("target_os", "linux"))
    feed_policy = bool(body.get("feed_policy_controller", True))

    if mode == "scenario":
        out = run_encrypted_dns_race_scenario(
            scenario=scenario,
            domain=domain,
            target_os=target_os,
            feed_policy_controller=feed_policy,
            event_bus=failover_event_bus,
        )
    elif mode == "combined":
        live_res = await run_live_encrypted_dns_race_test(
            domain=domain,
            public_name=public_name,
            verify_splithttp=verify_splithttp,
            payload_bytes=payload_bytes,
            target_os=target_os,
            feed_policy_controller=feed_policy,
            event_bus=failover_event_bus,
        )
        scen_res = run_encrypted_dns_race_scenario(
            scenario=scenario,
            domain=domain,
            target_os=target_os,
            feed_policy_controller=feed_policy,
            event_bus=failover_event_bus,
        )
        out = {
            "passed": bool(live_res.get("passed") and scen_res.get("passed")),
            "mode": "combined",
            "live_race": live_res,
            "scenario_race": scen_res,
        }
    else:
        out = await run_live_encrypted_dns_race_test(
            domain=domain,
            public_name=public_name,
            verify_splithttp=verify_splithttp,
            payload_bytes=payload_bytes,
            target_os=target_os,
            feed_policy_controller=feed_policy,
            event_bus=failover_event_bus,
        )

    telemetry_recorder.record(
        "encrypted_dns_race",
        {
            "mode": mode,
            "scenario": scenario,
            "passed": out.get("passed", True),
            "domain": domain,
        },
    )
    return JSONResponse(out)


@telemetry_router.post("/runtime/dns-proxy")
async def api_v2_runtime_dns_proxy(payload: Dict[str, Any]) -> JSONResponse:
    """v2.24.0: Run live UDP+TCP Stub DNS Proxy (FakeIP + Anti-Poisoning + ECH Type 65 Cache) verification."""
    from kdn.apps.dns_proxy import (
        run_dns_proxy_scenario,
        run_live_dns_proxy_verification,
    )

    mode = str(payload.get("mode", "live_test")).lower()
    scenario = str(payload.get("scenario", "iran-isp-sinkhole-shield"))
    domain = str(payload.get("domain", "blocked-news.org"))
    domestic_domain = str(payload.get("domestic_domain", "cdn.aparat.com"))
    public_name = str(payload.get("public_name", "cloudflare-ech.com"))
    target_os = str(payload.get("target_os", "linux"))
    feed_policy = bool(payload.get("feed_policy_controller", True))

    if mode == "scenario":
        out = run_dns_proxy_scenario(
            scenario=scenario,
            domain=domain,
            target_os=target_os,
            feed_policy_controller=feed_policy,
        )
    elif mode == "combined":
        live_res = await run_live_dns_proxy_verification(
            domain=domain,
            domestic_domain=domestic_domain,
            public_name=public_name,
            target_os=target_os,
            feed_policy_controller=feed_policy,
            event_bus=failover_event_bus,
        )
        scen_res = run_dns_proxy_scenario(
            scenario=scenario,
            domain=domain,
            target_os=target_os,
            feed_policy_controller=feed_policy,
        )
        out = {
            "passed": bool(live_res.get("passed") and scen_res.get("passed")),
            "mode": "combined",
            "live_verification": live_res,
            "scenario_verification": scen_res,
        }
    else:
        out = await run_live_dns_proxy_verification(
            domain=domain,
            domestic_domain=domestic_domain,
            public_name=public_name,
            target_os=target_os,
            feed_policy_controller=feed_policy,
            event_bus=failover_event_bus,
        )

    telemetry_recorder.record(
        "dns_proxy",
        {
            "mode": mode,
            "scenario": scenario,
            "passed": out.get("passed", True),
            "domain": domain,
        },
    )
    return JSONResponse(out)

@telemetry_router.post("/runtime/leak-audit")
async def api_v2_runtime_leak_audit(payload: Dict[str, Any]) -> JSONResponse:
    """v2.25.0: Run Live TUN-to-FakeIP Bridge & Multi-Vector Leak Self-Audit."""
    from kdn.apps.tun_leak_audit import (
        run_live_tun_leak_audit,
        run_tun_leak_audit_scenario,
    )

    mode = str(payload.get("mode", "live_test")).lower()
    scenario = str(payload.get("scenario", "iran-android-tproxy-hardened"))
    domain = str(payload.get("domain", "blocked-press.org"))
    target_os = str(payload.get("target_os", "linux"))
    simulate_exposed = bool(payload.get("simulate_exposed", False))
    feed_policy = bool(payload.get("feed_policy_controller", True))

    if mode == "scenario":
        out = run_tun_leak_audit_scenario(
            scenario=scenario,
            domain=domain,
            target_os=target_os,
        )
    elif mode == "combined":
        live_res = await run_live_tun_leak_audit(
            domain=domain,
            target_os=target_os,
            simulate_exposed=simulate_exposed,
            feed_policy_controller=feed_policy,
            event_bus=failover_event_bus,
        )
        scen_res = run_tun_leak_audit_scenario(
            scenario=scenario,
            domain=domain,
            target_os=target_os,
        )
        out = {
            "passed": bool(live_res.get("passed") and scen_res.get("passed")),
            "mode": "combined",
            "live_audit": live_res,
            "scenario_audit": scen_res,
        }
    else:
        out = await run_live_tun_leak_audit(
            domain=domain,
            target_os=target_os,
            simulate_exposed=simulate_exposed,
            feed_policy_controller=feed_policy,
            event_bus=failover_event_bus,
        )

    telemetry_recorder.record(
        "tun_leak_audit",
        {
            "mode": mode,
            "scenario": scenario,
            "target_os": target_os,
            "passed": out.get("passed", True),
            "immunity_score": out.get("summary", {}).get("immunity_score"),
        },
    )
    return JSONResponse(out)

_recent_split_tunnel_flows: List[Dict[str, Any]] = []


@telemetry_router.post("/runtime/split-tunnel")
async def api_v2_runtime_split_tunnel(payload: Dict[str, Any]) -> JSONResponse:
    """v2.26.0: Compile Per-App Split-Tunnel Rules & Run Real-Time Flow Inspector."""
    from kdn.router.split_tunnel import (
        run_live_split_tunnel_test,
        run_split_tunnel_compile_only,
    )

    mode = str(payload.get("mode", "live_test")).lower()
    scenario = str(payload.get("scenario", "iran-nin-banking-direct"))
    target_os = payload.get("target_os")
    feed_policy = bool(payload.get("feed_policy_controller", True))

    if mode == "compile":
        out = run_split_tunnel_compile_only(scenario=scenario, target_os=target_os)
    else:
        out = await run_live_split_tunnel_test(
            scenario=scenario,
            target_os=target_os,
            feed_policy_controller=feed_policy,
            event_bus=failover_event_bus,
        )
        flows = out.get("flows") or []
        _recent_split_tunnel_flows.extend(flows)
        del _recent_split_tunnel_flows[:-256]

    telemetry_recorder.record(
        "split_tunnel",
        {
            "mode": mode,
            "scenario": scenario,
            "target_os": out.get("target_os"),
            "passed": out.get("passed", True),
            "flows_inspected": len(out.get("flows") or []),
        },
    )
    return JSONResponse(out)


@telemetry_router.get("/runtime/flows")
async def api_v2_runtime_flows(limit: int = 50) -> JSONResponse:
    """v2.26.0: Return recent ring-buffered Split-Tunnel Flow Inspector verdicts."""
    sliced = _recent_split_tunnel_flows[-max(1, min(limit, 256)):]
    return JSONResponse({"count": len(sliced), "flows": sliced})


_recent_ruleset_snapshots: List[Dict[str, Any]] = []


@telemetry_router.post("/runtime/ruleset-compile")
async def api_v2_runtime_ruleset_compile(payload: Dict[str, Any]) -> JSONResponse:
    """v2.27.0: Compile GeoIP/GeoSite Rule-Sets & Run Signed Offline Delta Hot-Reload."""
    from kdn.router.ruleset_compiler import (
        run_live_ruleset_update_test,
        run_ruleset_compile_only,
    )

    mode = str(payload.get("mode", "live_test")).lower()
    profile = str(payload.get("profile", "iran-nin-full"))
    target_os = str(payload.get("target_os", "linux"))
    feed_policy = bool(payload.get("feed_policy_controller", True))

    if mode == "compile":
        out = run_ruleset_compile_only(profile=profile, target_os=target_os)
        snap = out.get("snapshot")
        if isinstance(snap, dict):
            _recent_ruleset_snapshots.append(
                {
                    "profile": snap.get("profile"),
                    "revision": snap.get("revision"),
                    "sha256": snap.get("sha256"),
                    "counts": snap.get("counts"),
                }
            )
            del _recent_ruleset_snapshots[:-32]
    else:
        out = await run_live_ruleset_update_test(
            profile=profile,
            target_os=target_os,
            feed_policy_controller=feed_policy,
            event_bus=failover_event_bus,
        )
        _recent_ruleset_snapshots.append(
            {
                "profile": out.get("profile"),
                "revision": out.get("applied_revision"),
                "delta_uri_chars": out.get("delta_uri_chars"),
                "sms_chunks_count": out.get("sms_chunks_count"),
                "passed": out.get("passed"),
            }
        )
        del _recent_ruleset_snapshots[:-32]

    telemetry_recorder.record(
        "ruleset_compile",
        {
            "mode": mode,
            "profile": profile,
            "target_os": target_os,
            "passed": out.get("passed", True),
            "revision": out.get("applied_revision") or (out.get("snapshot") or {}).get("revision"),
        },
    )
    return JSONResponse(out)


@telemetry_router.get("/runtime/rulesets")
async def api_v2_runtime_rulesets(limit: int = 16) -> JSONResponse:
    """v2.27.0: Return recent compiled/hot-reloaded GeoIP/GeoSite rule-set snapshots."""
    sliced = _recent_ruleset_snapshots[-max(1, min(limit, 32)):]
    return JSONResponse({"count": len(sliced), "snapshots": sliced})


_recent_subscription_syncs: List[Dict[str, Any]] = []


@telemetry_router.post("/runtime/subscription-sync")
async def api_v2_runtime_subscription_sync(payload: Dict[str, Any]) -> JSONResponse:
    """v2.28.0: Run Autonomous Out-of-Band (OOB) Bridge & Carrier Subscription Sync."""
    from kdn.router.subscription_sync import (
        run_live_subscription_sync_test,
        run_subscription_compile_only,
    )

    mode = str(payload.get("mode", "live_test")).lower()
    profile = str(payload.get("profile", "iran-blackout-resilient"))
    target_os = str(payload.get("target_os", "linux"))
    feed_policy = bool(payload.get("feed_policy_controller", True))

    if mode == "compile":
        out = run_subscription_compile_only(profile=profile, target_os=target_os)
    else:
        out = await run_live_subscription_sync_test(
            profile=profile,
            target_os=target_os,
            feed_policy_controller=feed_policy,
            event_bus=failover_event_bus,
        )

    reg = out.get("registry") or {}
    _recent_subscription_syncs.append(
        {
            "mode": mode,
            "profile": out.get("profile"),
            "oob_channel": out.get("oob_channel", "cdn_mirror"),
            "total_nodes": reg.get("total_nodes", 0),
            "pruned_count": reg.get("pruned_count", 0),
            "passed": out.get("passed", True),
        }
    )
    del _recent_subscription_syncs[:-32]

    telemetry_recorder.record(
        "subscription_sync",
        {
            "mode": mode,
            "profile": profile,
            "target_os": target_os,
            "passed": out.get("passed", True),
            "pruned_count": reg.get("pruned_count", 0),
        },
    )
    return JSONResponse(out)


@telemetry_router.get("/runtime/subscriptions")
async def api_v2_runtime_subscriptions(limit: int = 16) -> JSONResponse:
    """v2.28.0: Return recent OOB Bridge & Carrier Subscription Sync records."""
    sliced = _recent_subscription_syncs[-max(1, min(limit, 32)):]
    return JSONResponse({"count": len(sliced), "syncs": sliced})


_recent_session_migrations: List[Dict[str, Any]] = []
_recent_chaos_runs: List[Dict[str, Any]] = []
_recent_oob_rendezvous_runs: List[Dict[str, Any]] = []


@telemetry_router.post("/runtime/session-migration")
async def api_v2_runtime_session_migration(payload: Dict[str, Any]) -> JSONResponse:
    """v2.29.0: Run Live QUICstep / Stork Connection Migration & Mid-Stream Stall Resumption."""
    from kdn.router.session_migration import (
        run_live_session_migration_test,
        run_session_migration_compile_only,
    )

    mode = str(payload.get("mode", "live_test")).lower()
    profile = str(payload.get("profile", "stork-post-headers"))
    target_os = str(payload.get("target_os", "linux"))
    payload_bytes = int(payload.get("payload_bytes", 8192))
    feed_policy = bool(payload.get("feed_policy_controller", True))

    if mode == "compile":
        out = run_session_migration_compile_only(profile=profile, target_os=target_os)
    else:
        out = await run_live_session_migration_test(
            profile=profile,
            target_os=target_os,
            payload_bytes=payload_bytes,
            feed_policy_controller=feed_policy,
            event_bus=failover_event_bus,
        )

    sess = out.get("session") or {}
    _recent_session_migrations.append(
        {
            "mode": mode,
            "profile": out.get("profile"),
            "active_frontier": sess.get("active_frontier", "direct-native"),
            "direct_offload_pct": sess.get("direct_offload_pct", 0.0),
            "stalls_recovered": sess.get("stalls_recovered", 0),
            "passed": out.get("passed", True),
        }
    )
    del _recent_session_migrations[:-32]

    telemetry_recorder.record(
        "session_migration",
        {
            "mode": mode,
            "profile": profile,
            "target_os": target_os,
            "passed": out.get("passed", True),
            "direct_offload_pct": sess.get("direct_offload_pct", 0.0),
        },
    )
    return JSONResponse(out)


@telemetry_router.get("/runtime/migrations")
async def api_v2_runtime_migrations(limit: int = 16) -> JSONResponse:
    """v2.29.0: Return recent QUICstep / Stork Connection Migration & Resumption records."""
    sliced = _recent_session_migrations[-max(1, min(limit, 32)):]
    return JSONResponse({"count": len(sliced), "migrations": sliced})


@telemetry_router.post("/runtime/chaos-suite")
async def api_v2_runtime_chaos_suite(payload: Dict[str, Any]) -> JSONResponse:
    """v2.30.0: Run Automated End-to-End Censorship Chaos & Multi-Fault Resilience Harness."""
    from kdn.probe.chaos_harness import (
        run_chaos_plan_only,
        run_live_chaos_suite,
    )

    mode = str(payload.get("mode", "live_test")).lower()
    suite = str(payload.get("suite", "iran-2026-stealth-blackout"))
    target_os = str(payload.get("target_os", "linux"))
    sla_min_score = payload.get("sla_min_score")
    sla_val = float(sla_min_score) if sla_min_score is not None else None
    feed_policy = bool(payload.get("feed_policy_controller", True))

    if mode == "plan":
        out = run_chaos_plan_only(
            suite=suite,
            target_os=target_os,
            sla_min_score=sla_val,
        )
    else:
        out = await run_live_chaos_suite(
            suite=suite,
            target_os=target_os,
            sla_min_score=sla_val,
            feed_policy_controller=feed_policy,
            event_bus=failover_event_bus,
        )

    _recent_chaos_runs.append(
        {
            "run_id": out.get("run_id", "plan"),
            "mode": mode,
            "suite": out.get("suite", suite),
            "target_os": target_os,
            "resilience_score": out.get("resilience_score", 100.0),
            "grade": out.get("grade", "A+"),
            "sla_passed": out.get("sla_passed", out.get("passed", True)),
            "stages_passed": out.get("stages_passed", out.get("stage_count", 0)),
            "stages_total": out.get("stages_total", out.get("stage_count", 0)),
            "mttr_ms": out.get("mttr_ms", 0.0),
        }
    )
    del _recent_chaos_runs[:-32]

    telemetry_recorder.record(
        "chaos_suite",
        {
            "mode": mode,
            "suite": suite,
            "target_os": target_os,
            "resilience_score": out.get("resilience_score", 100.0),
            "grade": out.get("grade", "A+"),
            "passed": out.get("passed", True),
        },
    )
    return JSONResponse(out)


@telemetry_router.get("/runtime/chaos-history")
async def api_v2_runtime_chaos_history(limit: int = 16) -> JSONResponse:
    """v2.30.0: Return recent Censorship Chaos & Multi-Fault Resilience Scorecard runs."""
    sliced = _recent_chaos_runs[-max(1, min(limit, 32)):]
    return JSONResponse({"count": len(sliced), "runs": sliced})

@telemetry_router.post("/runtime/oob-rendezvous")
async def api_v2_runtime_oob_rendezvous(payload: Optional[Dict[str, Any]] = None) -> JSONResponse:
    """v2.31.0: Run Air-Gapped OOB Bootstrap Rendezvous (Fountain QR, Acoustic FSK, LAN UDP)."""
    from ..carriers.oob_rendezvous import (
        run_live_oob_rendezvous_test,
        run_oob_rendezvous_plan,
    )

    body = payload or {}
    mode = str(body.get("mode", "live_test")).lower().replace("-", "_")
    channel = str(body.get("channel", "all")).lower()
    target_os = str(body.get("target_os", "linux"))
    acoustic_profile = str(body.get("acoustic_profile", "audible"))
    qr_drop_rate = float(body.get("qr_drop_rate", 0.30))
    acoustic_noise = float(body.get("acoustic_noise_stddev", 0.04))
    feed_policy = bool(body.get("feed_policy_controller", True))

    if mode == "plan":
        out = run_oob_rendezvous_plan(
            channel=channel,
            target_os=target_os,
            acoustic_profile=acoustic_profile,
        )
    else:
        out = await run_live_oob_rendezvous_test(
            channel=channel,
            target_os=target_os,
            acoustic_profile=acoustic_profile,
            qr_drop_rate=qr_drop_rate,
            acoustic_noise_stddev=acoustic_noise,
            feed_policy_controller=feed_policy,
            event_bus=failover_event_bus,
        )

    _recent_oob_rendezvous_runs.append(
        {
            "mode": mode,
            "channel": channel,
            "target_os": target_os,
            "acoustic_profile": acoustic_profile,
            "channels_verified": out.get("channels_verified", out.get("active_channels", [])),
            "passed": out.get("passed", True),
            "elapsed_ms": out.get("elapsed_ms", 0.0),
        }
    )
    del _recent_oob_rendezvous_runs[:-32]

    telemetry_recorder.record(
        "oob_rendezvous",
        {
            "mode": mode,
            "channel": channel,
            "target_os": target_os,
            "acoustic_profile": acoustic_profile,
            "passed": out.get("passed", True),
        },
    )
    return JSONResponse(out)


@telemetry_router.get("/runtime/oob-rendezvous-history")
async def api_v2_runtime_oob_rendezvous_history(limit: int = 16) -> JSONResponse:
    """v2.31.0: Return recent Air-Gapped OOB Bootstrap Rendezvous runs."""
    sliced = _recent_oob_rendezvous_runs[-max(1, min(limit, 32)):]
    return JSONResponse({"count": len(sliced), "runs": sliced})


_recent_observability_runs: List[Dict[str, Any]] = []


def render_prometheus_metrics_text() -> str:
    """v2.32.0: Render live Prometheus 0.0.4 exposition text from KDN telemetry."""
    from collections import Counter
    from .observability import (
        global_alert_engine,
        global_incident_timeline,
        global_prometheus_exporter,
    )

    ops_counts: Counter[str] = Counter()
    for ev in telemetry_recorder.history().get("events", []):
        ops_counts[str(ev.get("kind", "unknown"))] += 1
    timeline_events = global_incident_timeline.events
    switches = sum(1 for r in _recent_observability_runs if r.get("transitions_triggered", 0) > 0)
    alerts = global_alert_engine.evaluate(timeline_events, carrier_switches=switches)
    return global_prometheus_exporter.render(
        uptime_sec=float(telemetry_recorder.summary().get("uptime_sec", 0.0)),
        ops_by_kind=dict(ops_counts),
        carrier_switches=switches,
        events=timeline_events,
        alerts=alerts,
    )


@telemetry_router.get("/observability/metrics")
async def api_v2_observability_metrics() -> PlainTextResponse:
    """v2.32.0: Prometheus text exposition 0.0.4 metrics endpoint."""
    return PlainTextResponse(
        content=render_prometheus_metrics_text(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


@telemetry_router.get("/observability/otlp")
async def api_v2_observability_otlp() -> JSONResponse:
    """v2.32.0: OpenTelemetry OTLP/JSON 2026 correlated logs, spans, and metrics bundle."""
    from .observability import (
        global_alert_engine,
        global_incident_timeline,
        global_otlp_exporter,
    )

    timeline_events = global_incident_timeline.events
    alerts = global_alert_engine.evaluate(timeline_events)
    bundle = global_otlp_exporter.export_bundle(
        events=timeline_events,
        alerts=alerts,
        uptime_sec=float(telemetry_recorder.summary().get("uptime_sec", 0.0)),
    )
    return JSONResponse(bundle)


@telemetry_router.post("/observability/replay")
async def api_v2_observability_replay(payload: Optional[Dict[str, Any]] = None) -> JSONResponse:
    """v2.32.0: Run deterministic Censorship Incident Replay & Prometheus/OTLP export verification."""
    from .observability import (
        generate_preset_incident_timeline,
        global_incident_timeline,
        run_live_observability_replay_test,
        run_observability_plan,
    )

    body = payload or {}
    mode = str(body.get("mode", "live_test")).lower().replace("-", "_")
    preset = str(body.get("preset", "iran-nin-2026-escalation"))
    target_os = str(body.get("target_os", "linux"))
    jsonl_input = body.get("jsonl_input")
    feed_policy = bool(body.get("feed_policy_controller", True))

    if mode == "plan":
        out = run_observability_plan(preset=preset, target_os=target_os)
    else:
        out = await run_live_observability_replay_test(
            preset=preset,
            target_os=target_os,
            jsonl_input=jsonl_input,
            feed_policy_controller=feed_policy,
            event_bus=failover_event_bus,
        )
        if not jsonl_input:
            for ev in generate_preset_incident_timeline(preset).events:
                global_incident_timeline.record_event(
                    ev.event_type,
                    asn=ev.asn,
                    carrier=ev.carrier,
                    evasion=ev.evasion,
                    rtt_ms=ev.rtt_ms,
                    loss_rate=ev.loss_rate,
                    sinkhole_ip=ev.sinkhole_ip,
                    severity=ev.severity,
                    details=ev.details,
                )

    _recent_observability_runs.append(
        {
            "mode": mode,
            "preset": out.get("preset", preset),
            "target_os": target_os,
            "events_replayed": out.get("events_replayed", 0),
            "transitions_triggered": out.get("transitions_triggered", 0),
            "alerts_fired": out.get("alerts_fired", 0),
            "passed": out.get("passed", True),
            "elapsed_ms": out.get("elapsed_ms", 0.0),
        }
    )
    del _recent_observability_runs[:-32]

    telemetry_recorder.record(
        "observability_replay",
        {
            "mode": mode,
            "preset": preset,
            "target_os": target_os,
            "alerts_fired": out.get("alerts_fired", 0),
            "passed": out.get("passed", True),
        },
    )
    return JSONResponse(out)


@telemetry_router.get("/observability/history")
async def api_v2_observability_history(limit: int = 16) -> JSONResponse:
    """v2.32.0: Return recent Censorship Incident Replay & Observability runs."""
    sliced = _recent_observability_runs[-max(1, min(limit, 32)):]
    return JSONResponse({"count": len(sliced), "runs": sliced})


_recent_triage_runs: List[Dict[str, Any]] = []


@telemetry_router.post("/triage/compile")
async def api_v2_triage_compile(payload: Optional[Dict[str, Any]] = None) -> JSONResponse:
    """v2.33.0: Run Local AI Incident Triage & Autonomous Recovery Playbook Compiler."""
    from ..mcp.triage_playbook import (
        run_live_triage_playbook_test,
        run_triage_compile,
    )

    body = payload or {}
    mode = str(body.get("mode", "execute")).lower().replace("-", "_")
    preset = str(body.get("preset", "iran-nin-2026-escalation"))
    target_os = str(body.get("target_os", "linux"))
    autonomy_level = str(body.get("autonomy_level", "supervised"))
    approve_high_risk = bool(body.get("approve_high_risk", False))
    execute_mcp = bool(body.get("execute_mcp", False))
    jsonl_input = body.get("jsonl_input")
    feed_policy = bool(body.get("feed_policy_controller", True))

    if mode == "compile":
        out = run_triage_compile(
            preset=preset,
            target_os=target_os,
            autonomy_level=autonomy_level,
            jsonl_input=jsonl_input,
        )
    else:
        out = await run_live_triage_playbook_test(
            preset=preset,
            target_os=target_os,
            autonomy_level=autonomy_level,
            approve_high_risk=approve_high_risk,
            execute_mcp=execute_mcp,
            jsonl_input=jsonl_input,
            feed_policy_controller=feed_policy,
            event_bus=failover_event_bus,
        )

    diag = out.get("diagnosis") or {}
    pb = out.get("playbook") or {}
    exec_summary = out.get("execution") or {}
    _recent_triage_runs.append(
        {
            "mode": mode,
            "preset": out.get("preset", preset),
            "target_os": out.get("target_os", target_os),
            "autonomy_level": out.get("autonomy_level", autonomy_level),
            "playbook_id": pb.get("playbook_id", ""),
            "root_cause": diag.get("primary_root_cause", ""),
            "steps_count": len(pb.get("steps", [])),
            "recovery_score": exec_summary.get("recovery_score", 0.0),
            "passed": out.get("passed", True),
            "elapsed_ms": out.get("elapsed_ms", 0.0),
        }
    )
    del _recent_triage_runs[:-32]

    telemetry_recorder.record(
        "triage_playbook",
        {
            "mode": mode,
            "preset": preset,
            "target_os": target_os,
            "autonomy_level": autonomy_level,
            "root_cause": diag.get("primary_root_cause", ""),
            "passed": out.get("passed", True),
        },
    )
    return JSONResponse(out)


@telemetry_router.get("/triage/history")
async def api_v2_triage_history(limit: int = 16) -> JSONResponse:
    """v2.33.0: Return recent Local AI Incident Triage & Recovery Playbook runs."""
    sliced = _recent_triage_runs[-max(1, min(limit, 32)):]
    return JSONResponse({"count": len(sliced), "runs": sliced})

_recent_bandit_runs: List[Dict[str, Any]] = []


@telemetry_router.post("/bandit/select")
async def api_v2_bandit_select(payload: Optional[Dict[str, Any]] = None) -> JSONResponse:
    """v2.34.0: Run Multi-Armed Bandit Adaptive Carrier & Evasion Selector."""
    from ..router.bandit_selector import (
        run_bandit_select,
        run_live_bandit_simulation,
    )

    body = payload or {}
    mode = str(body.get("mode", "simulate")).lower().replace("-", "_")
    scenario = str(body.get("scenario", "iran-evening-dpi-shift"))
    algorithm = str(body.get("algorithm", "discounted_thompson")).lower().replace("-", "_")
    target_os = str(body.get("target_os", "linux"))
    discount_gamma = float(body.get("discount_gamma", 0.96))
    feed_policy = bool(body.get("feed_policy_controller", True))

    if mode == "select":
        out = run_bandit_select(
            asn=str(body.get("asn", "AS197207")),
            regime=str(body.get("regime", "SNI_DPI_FILTERED")),
            time_bucket=str(body.get("time_bucket", "peak_evening")),
            target_os=target_os,
            algorithm=algorithm,
            discount_gamma=discount_gamma,
        )
        winning_arm = (out.get("selection") or {}).get("arm_id", "")
    else:
        out = await run_live_bandit_simulation(
            scenario=scenario,
            algorithm=algorithm,
            rounds_per_phase=int(body.get("rounds_per_phase", 36)),
            discount_gamma=discount_gamma,
            target_os=target_os,
            feed_policy_controller=feed_policy,
            event_bus=failover_event_bus,
        )
        winning_arm = out.get("final_winning_arm", "")

    _recent_bandit_runs.append(
        {
            "mode": mode,
            "scenario": out.get("scenario", scenario),
            "algorithm": algorithm,
            "target_os": target_os,
            "winning_arm": winning_arm,
            "drift_detected": bool(out.get("drift_detected", False)),
            "passed": bool(out.get("passed", True)),
            "elapsed_ms": out.get("elapsed_ms", 0.0),
        }
    )
    del _recent_bandit_runs[:-32]

    telemetry_recorder.record(
        "bandit_selector",
        {
            "mode": mode,
            "scenario": scenario,
            "algorithm": algorithm,
            "winning_arm": winning_arm,
            "passed": bool(out.get("passed", True)),
        },
    )
    return JSONResponse(out)


@telemetry_router.get("/bandit/history")
async def api_v2_bandit_history(limit: int = 16) -> JSONResponse:
    """v2.34.0: Return recent Multi-Armed Bandit Adaptive Carrier & Evasion runs."""
    sliced = _recent_bandit_runs[-max(1, min(limit, 32)):]
    return JSONResponse({"count": len(sliced), "runs": sliced})

_recent_anytls_runs: List[Dict[str, Any]] = []


@telemetry_router.post("/anytls/test")
async def api_v2_anytls_test(payload: Optional[Dict[str, Any]] = None) -> JSONResponse:
    """v2.35.0: Run KDN-AnyTLS TLS-in-TLS anti-fingerprinting loopback test or config synthesis."""
    from ..carriers.anytls import run_live_anytls_test, synthesize_anytls_bundle

    body = payload or {}
    mode = str(body.get("mode", "test")).lower()
    preset = str(body.get("padding_preset", "default"))
    sni = str(body.get("sni", "cdn.cloudflare.net"))
    target_os = str(body.get("target_os", "linux"))
    min_idle = int(body.get("min_idle_session", 5))

    if mode == "synth":
        out = synthesize_anytls_bundle(
            server=str(body.get("server", "edge.example.org")),
            port=int(body.get("port", 8445)),
            sni=sni,
            padding_preset=preset,
            min_idle_session=min_idle,
            target_os=target_os,
        )
        passed = True
        stealth = 100.0
    else:
        out = await run_live_anytls_test(
            padding_preset=preset,
            sni=sni,
            target_os=target_os,
            min_idle_session=min_idle,
            push_padding_update=bool(body.get("push_padding_update", True)),
            feed_policy_controller=bool(body.get("feed_policy_controller", True)),
        )
        passed = bool(out.get("passed", False))
        stealth = float((out.get("tls_in_tls_audit") or {}).get("stealth_score", 0.0))

    _recent_anytls_runs.append(
        {
            "mode": mode,
            "padding_preset": preset,
            "sni": sni,
            "target_os": target_os,
            "stealth_score": stealth,
            "passed": passed,
            "elapsed_ms": out.get("elapsed_ms", 0.0),
        }
    )
    del _recent_anytls_runs[:-32]

    telemetry_recorder.record(
        "anytls_carrier",
        {
            "mode": mode,
            "padding_preset": preset,
            "stealth_score": stealth,
            "passed": passed,
        },
    )
    return JSONResponse(out)


@telemetry_router.get("/anytls/history")
async def api_v2_anytls_history(limit: int = 16) -> JSONResponse:
    """v2.35.0: Return recent KDN-AnyTLS carrier runs."""
    sliced = _recent_anytls_runs[-max(1, min(limit, 32)):]
    return JSONResponse({"count": len(sliced), "runs": sliced})


@telemetry_router.post("/runtime/tls-failover-test")
async def run_tls_failover_route(payload: Optional[Dict[str, Any]] = None) -> JSONResponse:
    """v2.36.0: Run 3-tier SplitHTTP -> KDN-AnyTLS -> Hysteria 2 live failover, daemon drill, or bandit drift drill."""
    body = payload or {}
    mode = str(body.get("mode", "live_test")).lower()
    if mode == "failover_drill":
        from kdn.router.failover_daemon import run_failover_drill

        out = run_failover_drill(scenario="tls-in-tls-dpi-escalation")
    elif mode == "bandit_drill":
        from kdn.router.bandit_selector import run_live_bandit_simulation

        out = await run_live_bandit_simulation(
            scenario="tls-in-tls-dpi-drift",
            target_os=str(body.get("target_os", "linux")),
            event_bus=failover_event_bus,
        )
    else:
        from kdn.router.live_runtime import run_live_tls_in_tls_failover_test

        out = await run_live_tls_in_tls_failover_test(
            payload_bytes=int(body.get("payload_bytes", 1024)),
            padding_preset=str(body.get("padding_preset", "aggressive-iran-dpi")),
            event_bus=failover_event_bus,
        )
    telemetry_recorder.record(
        "tls_in_tls_failover",
        {
            "mode": mode,
            "passed": out.get("passed", True),
            "switch_count": out.get("switch_count", 0),
            "elapsed_ms": out.get("elapsed_ms", 0.0),
        },
    )
    return JSONResponse(out)


_recent_xhttp_dual_runs: List[Dict[str, Any]] = []


@telemetry_router.post("/xhttp-dual/test")
async def api_v2_xhttp_dual_test(payload: Optional[Dict[str, Any]] = None) -> JSONResponse:
    """v2.37.0: Run live 2-port asymmetric KDN-XHTTP v2 Dual-Path test or synthesize Xray bundle."""
    from ..carriers.xhttp_dual import run_live_xhttp_dual_test, synthesize_xhttp_dual_bundle

    body = payload or {}
    mode = str(body.get("mode", "test")).lower()
    preset = str(body.get("preset", "cdn-asymmetric-iran"))
    xhttp_mode = body.get("xhttp_mode")
    target_os = str(body.get("target_os", "linux"))
    if mode == "synth":
        out = synthesize_xhttp_dual_bundle(
            preset=preset,
            uplink_host=str(body.get("uplink_host", "104.18.22.44")),
            downlink_host=str(body.get("downlink_host", "151.101.65.140")),
            xhttp_mode=str(xhttp_mode) if xhttp_mode else None,
            target_os=target_os,
        )
    else:
        out = await run_live_xhttp_dual_test(
            preset=preset,
            xhttp_mode=str(xhttp_mode) if xhttp_mode else None,
            payload_bytes=int(body.get("payload_bytes", 2048)),
            target_os=target_os,
            feed_policy_controller=bool(body.get("feed_policy_controller", True)),
        )
    passed = bool(out.get("passed", True))
    _recent_xhttp_dual_runs.append(
        {
            "timestamp": time.time(),
            "mode": mode,
            "preset": preset,
            "target_os": target_os,
            "passed": passed,
            "stealth_score": out.get("stealth_audit", {}).get("stealth_score"),
        }
    )
    del _recent_xhttp_dual_runs[:-32]
    telemetry_recorder.record(
        "xhttp_dual_carrier",
        {
            "mode": mode,
            "preset": preset,
            "passed": passed,
            "elapsed_ms": out.get("elapsed_ms", 0.0),
        },
    )
    return JSONResponse(out)


@telemetry_router.get("/xhttp-dual/history")
async def api_v2_xhttp_dual_history(limit: int = 16) -> JSONResponse:
    """v2.37.0: Return recent KDN-XHTTP v2 Dual-Path runs."""
    sliced = _recent_xhttp_dual_runs[-max(1, min(limit, 32)):]
    return JSONResponse({"count": len(sliced), "runs": sliced})


@telemetry_router.post("/runtime/xhttp-failover-test")
async def run_xhttp_failover_route(payload: Optional[Dict[str, Any]] = None) -> JSONResponse:
    """v2.38.0: Run 3-tier KDN-XHTTP Dual-Path -> KDN-AnyTLS -> Hysteria 2 live failover, daemon drill, or bandit drift drill."""
    body = payload or {}
    mode = str(body.get("mode", "live_test")).lower()
    if mode == "failover_drill":
        from kdn.router.failover_daemon import run_failover_drill

        out = run_failover_drill(scenario="asymmetric-cdn-dpi-escalation")
    elif mode == "bandit_drill":
        from kdn.router.bandit_selector import run_live_bandit_simulation

        out = await run_live_bandit_simulation(
            scenario="asymmetric-upload-throttle-drift",
            target_os=str(body.get("target_os", "linux")),
            event_bus=failover_event_bus,
        )
    else:
        from kdn.router.live_runtime import run_live_xhttp_dual_failover_test

        out = await run_live_xhttp_dual_failover_test(
            payload_bytes=int(body.get("payload_bytes", 1024)),
            preset=str(body.get("preset", "cdn-asymmetric-iran")),
            event_bus=failover_event_bus,
        )
    telemetry_recorder.record(
        "xhttp_dual_failover",
        {
            "mode": mode,
            "passed": out.get("passed", True),
            "switch_count": out.get("switch_count", 0),
            "elapsed_ms": out.get("elapsed_ms", 0.0),
        },
    )
    return JSONResponse(out)
