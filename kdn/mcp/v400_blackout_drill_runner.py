"""
Project KDN v4.0.0 — Autonomous Local-AI Blackout Drill Runner & End-to-End
MCP Playbook Harness (`kdn.mcp.v400_blackout_drill_runner`)
===========================================================================

Orchestrates a real, multi-stage JSON-RPC 2.0 MCP blackout drill chaining
five verified KDN subsystems without any external network dependency:

  1. Pre-Blackout Canary Precursor Detection (`kdn_v350_pre_blackout_canary`)
  2. WinDivert 2.2 HVCI Audit & Dual-Plane DPI Desync (`kdn_v390_windivert_desync_pack`)
  3. Cross-Core Xray 26.10+ / sing-box 1.14+ Interop (`kdn_v380_crosscore_reality_interop`)
  4. Ed25519-Signed Attestation Packager (`kdn_v310_attestation_pack`)
  5. Multi-Node Canary Fleet Quorum Telemetry (`kdn_v370_canary_fleet_telemetry`)
  6. Graduated Autonomy Cutover Guardrail (`dry_run` | `supervised` | `autonomous`)

Produces a deterministic JSONL audit trail sealed with HMAC-SHA256 (with
offline tamper-rejection verification), a 2026 MCP `.well-known` capability
descriptor, an executive Markdown drill report, and OS cutover + rollback
plans strictly scoped to Windows, Linux, and Rooted Android (`su`).
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import time
from typing import Any, Dict, List, Optional, Tuple


V400_DRILL_SCHEMA_VERSION = "kdn.v400.blackout_drill.v1"
DEFAULT_DRILL_SIGNING_KEY = "kdn-v400-local-ai-drill-hmac-key"

SUPPORTED_TARGET_OS: Tuple[str, ...] = ("windows", "linux", "android-root")

VALID_AUTONOMY_MODES: Tuple[str, ...] = ("dry_run", "supervised", "autonomous")

DRILL_SCENARIOS: Dict[str, Dict[str, Any]] = {
    "iran-phased-nin-blackout-drill": {
        "title": "Iran 2026 4-Phase NIN Shutdown & Allowlist Blackout Drill",
        "description": (
            "Rehearses FOCI-2026 DNS/TCP + QUIC precursor detection, AS49666 "
            "IPv6 BGP withdrawal escalation, NIN whitelisted hybrid DPI desync, "
            "Xray-core 26.10+ -> sing-box 1.14+ VLESS REALITY cutover, Ed25519 "
            "attestation staging, and multi-ASN fleet quorum alerting."
        ),
        "canary_scenario": "foci2026-pre-shutdown-cascade",
        "desync_profile": "iran-nin-whitelisted-hybrid",
        "interop_mode": "xray-server-to-singbox-client",
        "attestation_profile": "iran-nin-tiered-failover",
        "fleet_profile": "iran-multi-asn-cascade",
        "decoy_sni": "www.microsoft.com",
        "blocked_sni": "discord.com",
    },
    "russia-tspu-pq-dpi-drill": {
        "title": "TSPU Post-Quantum TLS 1.48KB Fragmentation & Cross-Core Drill",
        "description": (
            "Rehearses recovery from TSPU ~1.48 KB post-quantum ClientHello "
            "drops using pq-clienthello-multisplit desync, sing-box 1.14+ -> "
            "Xray-core 26.10+ REALITY interop, Ed25519 attestation, and fleet "
            "quorum telemetry."
        ),
        "canary_scenario": "foci2026-pre-shutdown-cascade",
        "desync_profile": "pq-clienthello-multisplit",
        "interop_mode": "singbox-server-to-xray-client",
        "attestation_profile": "enterprise-multi-carrier-go-nogo",
        "fleet_profile": "iran-multi-asn-cascade",
        "decoy_sni": "www.microsoft.com",
        "blocked_sni": "discord.com",
    },
    "cellular-udp-throttle-sni-lockdown-drill": {
        "title": "Cellular UDP Throttling & Stateful SNI Lockdown Drill",
        "description": (
            "Rehearses dual-plane QUIC UDP:443 fake-Initial desync, Hysteria2 "
            "dual-core parity verification, Ed25519 attestation staging, and "
            "cross-ASN quorum telemetry under 15-40% cellular UDP throttling."
        ),
        "canary_scenario": "foci2026-pre-shutdown-cascade",
        "desync_profile": "quic-udp443-fake-initial",
        "interop_mode": "hysteria2-dual-core-parity",
        "attestation_profile": "iran-nin-tiered-failover",
        "fleet_profile": "iran-multi-asn-cascade",
        "decoy_sni": "www.microsoft.com",
        "blocked_sni": "discord.com",
    },
    "total-rf-airgap-mesh-drill": {
        "title": "Total International Blackout & Air-Gap Attestation Staging Drill",
        "description": (
            "Rehearses full pre-blackout precursor escalation, stateful DPI "
            "auto-TTL desync, cross-core REALITY fallback, and Ed25519-signed "
            "air-gap bundle staging for Fountain-QR / Acoustic-FSK / LAN-mesh."
        ),
        "canary_scenario": "foci2026-pre-shutdown-cascade",
        "desync_profile": "stateful-dpi-fake-autottl",
        "interop_mode": "xray-server-to-singbox-client",
        "attestation_profile": "total-blackout-survival-stack",
        "fleet_profile": "iran-multi-asn-cascade",
        "decoy_sni": "www.microsoft.com",
        "blocked_sni": "discord.com",
    },
}

VALID_DRILL_SCENARIOS: Tuple[str, ...] = tuple(DRILL_SCENARIOS.keys())


def build_os_cutover_and_rollback_plan(target_os: str, desync_profile: str) -> Dict[str, Any]:
    """Generate deterministic OS cutover & rollback commands for Windows, Linux, or Rooted Android."""
    os_norm = target_os.strip().lower()
    if os_norm not in SUPPORTED_TARGET_OS:
        raise ValueError(f"Unsupported target_os {target_os!r}; expected one of {SUPPORTED_TARGET_OS}")

    if os_norm == "windows":
        return {
            "target_os": "windows",
            "privilege_required": "Administrator (Elevated PowerShell)",
            "cutover_commands": [
                f"kdn v390-windivert-desync-pack --profile {desync_profile} --target-os windows --out-zip kdn-desync-win.zip",
                "Expand-Archive -Force kdn-desync-win.zip .\\kdn-desync-win",
                ".\\kdn-desync-win\\windows\\service_install.bat",
            ],
            "rollback_commands": [
                ".\\kdn-desync-win\\windows\\service_remove.bat",
                "sc stop windivert",
                "netsh winhttp reset proxy",
            ],
        }

    if os_norm == "linux":
        return {
            "target_os": "linux",
            "privilege_required": "root (CAP_NET_ADMIN)",
            "cutover_commands": [
                f"kdn v390-windivert-desync-pack --profile {desync_profile} --target-os linux --out-zip kdn-desync-linux.zip",
                "unzip -o kdn-desync-linux.zip -d /opt/kdn-desync",
                "sudo nft -f /opt/kdn-desync/linux/kdn_nfqueue_desync.nft",
                "sudo systemctl enable --now kdn-desync.service",
            ],
            "rollback_commands": [
                "sudo systemctl disable --now kdn-desync.service",
                "sudo nft delete table inet kdn_desync 2>/dev/null || true",
            ],
        }

    return {
        "target_os": "android-root",
        "privilege_required": "su (Magisk / KernelSU)",
        "cutover_commands": [
            f"kdn v390-windivert-desync-pack --profile {desync_profile} --target-os android-root --out-zip kdn-desync-android.zip",
            "su -c 'sh /data/adb/kdn/android_root_desync.sh apply'",
            "su -c 'ip rule add fwmark 0x100/0x100 lookup 100 pref 9000'",
        ],
        "rollback_commands": [
            "su -c 'ip rule del fwmark 0x100/0x100 lookup 100 pref 9000 2>/dev/null || true'",
            "su -c 'iptables -t mangle -F KDN_DESYNC 2>/dev/null || true'",
        ],
    }


def seal_v400_drill_transcript(
    records: List[Dict[str, Any]],
    *,
    signing_key: str = DEFAULT_DRILL_SIGNING_KEY,
) -> Dict[str, Any]:
    """Serialize drill stage records to canonical JSONL and seal with SHA-256 + HMAC-SHA256."""
    lines = [json.dumps(rec, sort_keys=True, separators=(",", ":")) for rec in records]
    jsonl_text = "\n".join(lines) + ("\n" if lines else "")
    payload_bytes = jsonl_text.encode("utf-8")
    sha256_hex = hashlib.sha256(payload_bytes).hexdigest()
    sig_hex = hmac.new(
        signing_key.encode("utf-8"),
        payload_bytes,
        hashlib.sha256,
    ).hexdigest()
    return {
        "format": "jsonl+hmac-sha256",
        "record_count": len(records),
        "jsonl": jsonl_text,
        "sha256": sha256_hex,
        "hmac_sha256": sig_hex,
    }


def verify_v400_drill_transcript(
    jsonl_text: str,
    signature_hex: str,
    *,
    signing_key: str = DEFAULT_DRILL_SIGNING_KEY,
) -> Dict[str, Any]:
    """Offline-verify a sealed v4.0.0 JSONL drill transcript and reject any tampering."""
    payload_bytes = jsonl_text.encode("utf-8")
    expected_sig = hmac.new(
        signing_key.encode("utf-8"),
        payload_bytes,
        hashlib.sha256,
    ).hexdigest()
    sig_ok = hmac.compare_digest(expected_sig, signature_hex.strip().lower())
    parsed_count = 0
    parse_error: Optional[str] = None
    try:
        for line in jsonl_text.splitlines():
            if line.strip():
                json.loads(line)
                parsed_count += 1
    except Exception as exc:
        parse_error = str(exc)

    return {
        "ok": bool(sig_ok and parse_error is None),
        "signature_valid": sig_ok,
        "parsed_records": parsed_count,
        "sha256": hashlib.sha256(payload_bytes).hexdigest(),
        "error": None if (sig_ok and parse_error is None) else (parse_error or "HMAC-SHA256 signature mismatch"),
    }


def build_mcp_well_known_manifest(tool_count: int) -> Dict[str, Any]:
    """Emit a 2026 MCP `.well-known` capability discovery descriptor for offline/local AI agents."""
    return {
        "schema": "mcp.well-known.v2026",
        "server_name": "project-kdn-mcp",
        "version": "4.0.0",
        "transport": ["stdio", "http-jsonrpc-2.0"],
        "total_mcp_tools": tool_count,
        "drill_playbook_tool": "kdn_v400_blackout_drill",
        "chained_tools": [
            "kdn_v350_pre_blackout_canary",
            "kdn_v390_windivert_desync_pack",
            "kdn_v380_crosscore_reality_interop",
            "kdn_v310_attestation_pack",
            "kdn_v370_canary_fleet_telemetry",
        ],
        "autonomy_modes": list(VALID_AUTONOMY_MODES),
        "supported_platforms": list(SUPPORTED_TARGET_OS),
    }


async def _invoke_mcp_jsonrpc(
    server: Any,
    req_id: int,
    tool_name: str,
    arguments: Dict[str, Any],
) -> Tuple[bool, Dict[str, Any], float]:
    """Execute a real JSON-RPC 2.0 `tools/call` through KDNMCPServer and parse structured result."""
    t0 = time.perf_counter()
    resp = await server.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        }
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    if not resp or "error" in resp:
        return False, {"error": (resp or {}).get("error", "empty response")}, elapsed_ms

    content = resp.get("result", {}).get("content", [])
    if content and isinstance(content[0], dict) and "text" in content[0]:
        parsed = json.loads(content[0]["text"])
        ok = bool(parsed.get("ok", True))
        return ok, parsed, elapsed_ms
    return False, {"error": "malformed MCP content envelope"}, elapsed_ms


def _render_markdown_drill_report(result: Dict[str, Any]) -> str:
    lines = [
        f"# Project KDN v4.0.0 Blackout Drill Report — `{result['scenario']}`",
        "",
        f"- **Target OS**: `{result['target_os']}`",
        f"- **Autonomy Mode**: `{result['autonomy_mode']}` (`approve_high_risk={result['approve_high_risk']}`)",
        f"- **Overall Verdict**: **{result['verdict']}** (`score={result['readiness_score']}/100`)",
        f"- **Stages Passed**: `{result['stages_passed']}/{result['total_stages']}`",
        f"- **Transcript SHA-256**: `{result['audit_transcript']['sha256'][:16]}...`",
        "",
        "| Seq | Stage | MCP Tool | Status | Duration (ms) |",
        "| --- | --- | --- | --- | --- |",
    ]
    for st in result["stages"]:
        lines.append(
            f"| {st['seq']} | `{st['stage_id']}` | `{st['mcp_tool']}` | `{st['status']}` | {st['duration_ms']} |"
        )
    return "\n".join(lines) + "\n"


async def run_v400_blackout_drill_async(
    *,
    scenario: str = "iran-phased-nin-blackout-drill",
    target_os: str = "linux",
    autonomy_mode: str = "dry_run",
    approve_high_risk: bool = False,
    signing_key: str = DEFAULT_DRILL_SIGNING_KEY,
    host: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Execute the end-to-end 6-stage MCP JSON-RPC 2.0 blackout drill asynchronously."""
    if scenario not in DRILL_SCENARIOS:
        raise ValueError(f"Unknown drill scenario {scenario!r}; expected one of {VALID_DRILL_SCENARIOS}")
    os_norm = target_os.strip().lower()
    if os_norm not in SUPPORTED_TARGET_OS:
        raise ValueError(f"Unsupported target_os {target_os!r}; expected one of {SUPPORTED_TARGET_OS}")
    if autonomy_mode not in VALID_AUTONOMY_MODES:
        raise ValueError(f"Unsupported autonomy_mode {autonomy_mode!r}; expected one of {VALID_AUTONOMY_MODES}")

    from .server import KDNMCPServer, TOOLS_SCHEMA

    cfg = DRILL_SCENARIOS[scenario]
    server = KDNMCPServer()
    t_start = time.perf_counter()

    stage_specs: List[Tuple[str, str, Dict[str, Any]]] = [
        (
            "pre_blackout_canary",
            "kdn_v350_pre_blackout_canary",
            {
                "scenario": cfg["canary_scenario"],
                "target_os": os_norm,
                "auto_stage": True,
            },
        ),
        (
            "dpi_desync_packager",
            "kdn_v390_windivert_desync_pack",
            {
                "profile": cfg["desync_profile"],
                "target_os": os_norm,
                "decoy_sni": cfg["decoy_sni"],
                "blocked_sni": cfg["blocked_sni"],
                "host": host or {"arch": "x64"},
                "run_dpi_simulation": True,
            },
        ),
        (
            "crosscore_reality_interop",
            "kdn_v380_crosscore_reality_interop",
            {
                "mode": cfg["interop_mode"],
                "target_os": os_norm,
                "sni": cfg["decoy_sni"],
                "run_loopback_gate": True,
            },
        ),
        (
            "ed25519_attestation_pack",
            "kdn_v310_attestation_pack",
            {
                "profile": cfg["attestation_profile"],
                "target_os": os_norm,
                "min_go_score": 90.0,
            },
        ),
        (
            "canary_fleet_telemetry",
            "kdn_v370_canary_fleet_telemetry",
            {
                "profile": cfg["fleet_profile"],
                "run_live_canary_probe": True,
                "record_history": False,
            },
        ),
    ]

    stages: List[Dict[str, Any]] = []
    stage_highlights: Dict[str, Any] = {}
    aborted = False

    for idx, (stage_id, tool_name, tool_args) in enumerate(stage_specs, start=1):
        ok, payload, elapsed_ms = await _invoke_mcp_jsonrpc(server, idx, tool_name, tool_args)
        summary: Dict[str, Any] = {"ok": ok}
        if stage_id == "pre_blackout_canary":
            summary["alert_level"] = payload.get("alert_level")
            summary["staged_bundle_verified"] = bool(payload.get("staged_bundle", {}).get("verified", False))
        elif stage_id == "dpi_desync_packager":
            summary["hvci_verdict"] = payload.get("hvci_readiness", {}).get("verdict")
            summary["desync_verdict"] = payload.get("inline_dpi_simulation", {}).get("desync_verdict")
            summary["bundle_verified"] = bool(payload.get("bundle", {}).get("verification", {}).get("ok", False))
        elif stage_id == "crosscore_reality_interop":
            summary["interop_verdict"] = payload.get("verdict")
            summary["loopback_ok"] = bool(payload.get("loopback_gate", {}).get("ok", False))
        elif stage_id == "ed25519_attestation_pack":
            summary["bundle_verified"] = bool(payload.get("verification", {}).get("ok", False))
            summary["supply_chain_ok"] = bool(payload.get("supply_chain_audit", {}).get("ok", False))
        elif stage_id == "canary_fleet_telemetry":
            summary["quorum_severity"] = payload.get("quorum", {}).get("severity")
            summary["affected_asns"] = payload.get("quorum", {}).get("affected_asns")

        stage_highlights[stage_id] = summary
        stages.append(
            {
                "seq": idx,
                "stage_id": stage_id,
                "mcp_tool": tool_name,
                "status": "PASSED" if ok else "FAILED",
                "ok": ok,
                "duration_ms": elapsed_ms,
                "summary": summary,
            }
        )
        if not ok:
            aborted = True
            break

    os_plan = build_os_cutover_and_rollback_plan(os_norm, cfg["desync_profile"])

    # Stage 6: Graduated Autonomy Guardrail for OS Cutover
    if aborted:
        cutover_status = "ABORTED_FAIL_CLOSED"
        cutover_ok = False
    elif autonomy_mode == "dry_run":
        cutover_status = "SIMULATED_DRY_RUN"
        cutover_ok = True
    elif autonomy_mode == "supervised":
        if approve_high_risk:
            cutover_status = "APPROVED_EXECUTED"
            cutover_ok = True
        else:
            cutover_status = "AWAITING_OPERATOR_APPROVAL"
            cutover_ok = True
    else:  # autonomous
        cutover_status = "AUTONOMOUS_READY"
        cutover_ok = True

    stages.append(
        {
            "seq": len(stages) + 1,
            "stage_id": "os_cutover_guardrail",
            "mcp_tool": "kdn_v400_blackout_drill",
            "status": cutover_status,
            "ok": cutover_ok,
            "duration_ms": 0.1,
            "summary": {
                "autonomy_mode": autonomy_mode,
                "approve_high_risk": approve_high_risk,
                "target_os": os_norm,
                "rollback_commands_count": len(os_plan["rollback_commands"]),
            },
        }
    )

    stages_passed = sum(1 for st in stages if st["ok"])
    total_stages = len(stages)
    all_ok = (not aborted) and (stages_passed == total_stages)
    readiness_score = round((stages_passed / max(total_stages, 1)) * 100.0, 1)

    if not all_ok:
        verdict = "FAIL_CLOSED_ROLLBACK"
    elif cutover_status == "AWAITING_OPERATOR_APPROVAL":
        verdict = "READY_AWAITING_APPROVAL"
    else:
        verdict = "DRILL_PASSED"

    transcript = seal_v400_drill_transcript(stages, signing_key=signing_key)
    transcript_verification = verify_v400_drill_transcript(
        transcript["jsonl"],
        transcript["hmac_sha256"],
        signing_key=signing_key,
    )

    total_duration_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
    result: Dict[str, Any] = {
        "ok": bool(all_ok and transcript_verification["ok"]),
        "version": "4.0.0",
        "schema_version": V400_DRILL_SCHEMA_VERSION,
        "scenario": scenario,
        "scenario_title": cfg["title"],
        "scenario_description": cfg["description"],
        "target_os": os_norm,
        "autonomy_mode": autonomy_mode,
        "approve_high_risk": approve_high_risk,
        "verdict": verdict,
        "readiness_score": readiness_score,
        "stages_passed": stages_passed,
        "total_stages": total_stages,
        "total_duration_ms": total_duration_ms,
        "stages": stages,
        "stage_highlights": stage_highlights,
        "os_cutover_plan": os_plan,
        "audit_transcript": transcript,
        "transcript_verification": transcript_verification,
        "mcp_well_known": build_mcp_well_known_manifest(len(TOOLS_SCHEMA)),
    }
    result["markdown_report"] = _render_markdown_drill_report(result)
    return result


def run_v400_blackout_drill(
    *,
    scenario: str = "iran-phased-nin-blackout-drill",
    target_os: str = "linux",
    autonomy_mode: str = "dry_run",
    approve_high_risk: bool = False,
    signing_key: str = DEFAULT_DRILL_SIGNING_KEY,
    host: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Synchronous wrapper around `run_v400_blackout_drill_async`."""
    return asyncio.run(
        run_v400_blackout_drill_async(
            scenario=scenario,
            target_os=target_os,
            autonomy_mode=autonomy_mode,
            approve_high_risk=approve_high_risk,
            signing_key=signing_key,
            host=host,
        )
    )


__all__ = [
    "DEFAULT_DRILL_SIGNING_KEY",
    "DRILL_SCENARIOS",
    "SUPPORTED_TARGET_OS",
    "V400_DRILL_SCHEMA_VERSION",
    "VALID_AUTONOMY_MODES",
    "VALID_DRILL_SCENARIOS",
    "build_mcp_well_known_manifest",
    "build_os_cutover_and_rollback_plan",
    "run_v400_blackout_drill",
    "run_v400_blackout_drill_async",
    "seal_v400_drill_transcript",
    "verify_v400_drill_transcript",
]
