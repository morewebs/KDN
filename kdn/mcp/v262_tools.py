"""
Project KDN v2.62.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v262_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 82):
  82. `kdn_udp_fingerprint_audit` — Audit AmneziaWG 2.0/3.1 and QUIC v1/v2
      MASQUE wire datagrams for Shannon entropy, mod-16 WireGuard length leaks,
      static headers, RFC 9000 1200B Initial compliance, and DCID rotation.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V262_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_udp_fingerprint_audit",
        "description": (
            "Audit AmneziaWG 2.0/3.1 and QUIC v1/v2 MASQUE wire datagrams against "
            "stateful UDP DPI heuristics (Shannon byte entropy, WireGuard mod-16 "
            "length lock-in, static 4-byte headers, RFC 9000 1200B Initial padding, "
            "and DCID rotation) with comparative 0-100 stealth scorecards."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "cps_preset": {
                    "type": "string",
                    "enum": ["quic_initial", "dns_reply", "sip_invite", "stun_binding", "dtls_hello"],
                    "default": "quic_initial",
                },
                "num_data_packets": {"type": "integer", "default": 24},
                "seed": {"type": "integer", "default": 2026},
                "target_os": {"type": "string", "enum": ["windows", "linux", "android-root"], "default": "linux"},
            },
        },
    },
]

V262_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V262_TOOLS_SCHEMA)


async def dispatch_v262_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_udp_fingerprint_audit":
        return None

    from ..probe.udp_fingerprint_auditor import audit_udp_carrier_suite

    return audit_udp_carrier_suite(
        cps_preset=str(args.get("cps_preset", "quic_initial")).strip().lower(),
        num_data_packets=int(args.get("num_data_packets", 24)),
        seed=int(args.get("seed", 2026)),
        target_os=str(args.get("target_os", "linux")).strip().lower(),
    )


def install_v262_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V262_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v262_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V262_TOOL_NAMES:
                res = await dispatch_v262_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v262_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v262_installed", False):
        async def udp_fingerprint_audit(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v262_tool("kdn_udp_fingerprint_audit", kwargs)  # type: ignore[return-value]

        agent_cls.udp_fingerprint_audit = udp_fingerprint_audit
        agent_cls._kdn_v262_installed = True


__all__ = [
    "V262_TOOLS_SCHEMA",
    "V262_TOOL_NAMES",
    "dispatch_v262_tool",
    "install_v262_mcp_extensions",
]
