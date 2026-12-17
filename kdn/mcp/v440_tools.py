"""
Project KDN v4.4.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v440_tools`)
=======================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 134):
  134. `kdn_v440_fleet_ledger_airgap` — Aggregates N Ed25519-signed drill-ledger
       snapshots across Windows, Linux, and Rooted Android (`su`) nodes over
       air-gapped Fountain-QR / Acoustic-FSK channels, quarantines rogue/tampered
       peers fail-closed, evaluates asymmetric-trust fleet quorum, exports
       Prometheus 0.0.4 metrics, and triggers bounded multi-turn local-LLM
       remediation for degraded hosts.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V440_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_v440_fleet_ledger_airgap",
        "description": (
            "Aggregate N Ed25519-signed drill-ledger snapshots across Windows, Linux, "
            "and Rooted Android (su) nodes with air-gapped Fountain-QR / Acoustic-FSK "
            "sync, fail-closed rogue-peer quarantine, asymmetric-trust quorum scoring, "
            "Prometheus 0.0.4 metrics, and autonomous multi-turn local-LLM remediation."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "backend": {
                    "type": "string",
                    "enum": ["ollama", "vllm", "llamacpp"],
                    "default": "ollama",
                },
                "model": {"type": "string"},
                "endpoint": {"type": "string"},
                "scenario": {
                    "type": "string",
                    "enum": [
                        "iran-phased-nin-blackout-drill",
                        "russia-tspu-pq-dpi-drill",
                        "cellular-udp-throttle-sni-lockdown-drill",
                        "total-rf-airgap-mesh-drill",
                    ],
                    "default": "iran-phased-nin-blackout-drill",
                },
                "airgap_channel": {
                    "type": "string",
                    "enum": ["both", "fountain-qr", "acoustic-fsk"],
                    "default": "both",
                },
                "acoustic_profile": {
                    "type": "string",
                    "enum": ["audible", "ultrasound"],
                    "default": "audible",
                },
                "drop_rate": {"type": "number", "default": 0.25},
                "noise_stddev": {"type": "number", "default": 0.04},
                "include_rogue_node": {"type": "boolean", "default": True},
                "include_degraded_node": {"type": "boolean", "default": True},
                "auto_remediate": {"type": "boolean", "default": True},
                "max_turns": {"type": "integer", "default": 4, "minimum": 1, "maximum": 8},
                "live_probe": {"type": "boolean", "default": False},
                "allow_lan": {"type": "boolean", "default": False},
            },
        },
    },
]

V440_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V440_TOOLS_SCHEMA)


async def dispatch_v440_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_v440_fleet_ledger_airgap":
        return None

    from .v440_fleet_ledger_airgap_remediator import run_v440_fleet_ledger_airgap_async

    return await run_v440_fleet_ledger_airgap_async(
        backend=str(args.get("backend", "ollama")).strip().lower(),
        model=args.get("model"),
        endpoint=args.get("endpoint"),
        scenario=str(args.get("scenario", "iran-phased-nin-blackout-drill")).strip(),
        airgap_channel=str(args.get("airgap_channel", "both")).strip().lower(),
        acoustic_profile=str(args.get("acoustic_profile", "audible")).strip().lower(),
        drop_rate=float(args.get("drop_rate", 0.25)),
        noise_stddev=float(args.get("noise_stddev", 0.04)),
        include_rogue_node=bool(args.get("include_rogue_node", True)),
        include_degraded_node=bool(args.get("include_degraded_node", True)),
        auto_remediate=bool(args.get("auto_remediate", True)),
        max_turns=int(args.get("max_turns", 4)),
        live_probe=bool(args.get("live_probe", False)),
        allow_lan=bool(args.get("allow_lan", False)),
    )


def install_v440_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V440_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v440_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V440_TOOL_NAMES:
                res = await dispatch_v440_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v440_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v440_installed", False):
        async def v440_fleet_ledger_airgap(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v440_tool("kdn_v440_fleet_ledger_airgap", kwargs)  # type: ignore[return-value]

        agent_cls.v440_fleet_ledger_airgap = v440_fleet_ledger_airgap
        agent_cls._kdn_v440_installed = True


__all__ = [
    "V440_TOOLS_SCHEMA",
    "V440_TOOL_NAMES",
    "dispatch_v440_tool",
    "install_v440_mcp_extensions",
]
