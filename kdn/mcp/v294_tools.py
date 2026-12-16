"""
Project KDN v2.94.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v294_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 114):
  114. `kdn_tuic_juicity_mieru_audit` — Audits and hardens TUIC v5 (UUID+pw,
       BBR congestion control, udp_relay_mode vs udp_over_stream exclusion,
       zero_rtt_handshake replay protection, auth_timeout/heartbeat, TLS+h3),
       Juicity (64-hex cert pinning, UDP-over-Stream), and Mieru (portRange
       exclusivity, 2-min time-step key sync, MTU 1280..1400, MULTIPLEXING_HIGH,
       low-entropy trafficPattern, SSRF guards) with 3 live async loopback gates.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V294_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_tuic_juicity_mieru_audit",
        "description": (
            "Audit and harden TUIC v5 (BBR congestion control, udp_relay_mode "
            "vs udp_over_stream exclusion, zero_rtt_handshake replay guard, "
            "TLS+h3), Juicity (64-hex cert pinning, UDP-over-Stream), and Mieru "
            "(portRange, 2-min time-step sync, MTU 1280..1400, MULTIPLEXING_HIGH, "
            "lowEntropy trafficPattern, SSRF guards) with 3 live async loopback "
            "gates across Windows, Linux, and Rooted Android."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "scenario": {
                    "type": "string",
                    "enum": [
                        "tuic-v5-bbr-replay-hardening",
                        "juicity-cert-pin-uos-blackout",
                        "mieru-multiplex-low-entropy-dpi",
                    ],
                    "default": "tuic-v5-bbr-replay-hardening",
                },
                "target_os": {
                    "type": "string",
                    "enum": ["windows", "linux", "android-root"],
                    "default": "linux",
                },
            },
        },
    },
]

V294_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V294_TOOLS_SCHEMA)


async def dispatch_v294_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_tuic_juicity_mieru_audit":
        return None

    from ..carriers.tuic_juicity_mieru_auditor import verify_tjm_audit_async

    return await verify_tjm_audit_async(
        scenario=str(args.get("scenario", "tuic-v5-bbr-replay-hardening")).strip(),
        target_os=str(args.get("target_os", "linux")).strip().lower(),
    )


def install_v294_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V294_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v294_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V294_TOOL_NAMES:
                res = await dispatch_v294_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v294_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v294_installed", False):
        async def tuic_juicity_mieru_audit(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v294_tool("kdn_tuic_juicity_mieru_audit", kwargs)  # type: ignore[return-value]

        agent_cls.tuic_juicity_mieru_audit = tuic_juicity_mieru_audit
        agent_cls._kdn_v294_installed = True


__all__ = [
    "V294_TOOLS_SCHEMA",
    "V294_TOOL_NAMES",
    "dispatch_v294_tool",
    "install_v294_mcp_extensions",
]
