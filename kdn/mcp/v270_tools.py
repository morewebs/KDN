"""
Project KDN v2.70.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v270_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 90):
  90. `kdn_oob_bootstrap_audit` — Audit Fountain QR drop resilience, Acoustic
      FSK WAV CRC-8 round-trip, LAN UDP X25519 + SAS rendezvous, and
      subscription-sync sinkhole/HMAC-SHA256 OOB envelope integrity across
      Windows, Linux, and Rooted Android (`su`).
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V270_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_oob_bootstrap_audit",
        "description": (
            "Audit air-gapped out-of-band (OOB) bootstrap integrity offline: Fountain QR "
            "droplet drop-resilience & tamper rejection, Acoustic FSK WAV CRC-8 round-trip, "
            "LAN UDP X25519 + SAS rendezvous, subscription-sync sinkhole/SSRF sanitization, "
            "HMAC-SHA256 OOB envelope verification, and 3-OS (Windows/Linux/Rooted Android) plans."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_os": {
                    "type": "string",
                    "enum": ["windows", "linux", "android-root"],
                    "default": "linux",
                },
                "acoustic_profile": {
                    "type": "string",
                    "enum": ["audible", "ultrasound"],
                    "default": "audible",
                },
                "qr_drop_rate": {
                    "type": "number",
                    "minimum": 0.0,
                    "maximum": 0.5,
                    "default": 0.25,
                },
                "subscription_profile": {
                    "type": "string",
                    "default": "iran-blackout-resilient",
                },
            },
        },
    },
]

V270_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V270_TOOLS_SCHEMA)


async def dispatch_v270_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_oob_bootstrap_audit":
        return None

    from ..carriers.oob_bootstrap_auditor import audit_oob_bootstrap_suite

    return audit_oob_bootstrap_suite(
        target_os=str(args.get("target_os", "linux")).strip().lower(),
        acoustic_profile=str(args.get("acoustic_profile", "audible")).strip().lower(),
        qr_drop_rate=float(args.get("qr_drop_rate", 0.25)),
        subscription_profile=str(
            args.get("subscription_profile", "iran-blackout-resilient")
        ).strip(),
    )


def install_v270_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V270_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v270_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V270_TOOL_NAMES:
                res = await dispatch_v270_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v270_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v270_installed", False):
        async def oob_bootstrap_audit(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v270_tool("kdn_oob_bootstrap_audit", kwargs)  # type: ignore[return-value]

        agent_cls.oob_bootstrap_audit = oob_bootstrap_audit
        agent_cls._kdn_v270_installed = True


__all__ = [
    "V270_TOOLS_SCHEMA",
    "V270_TOOL_NAMES",
    "dispatch_v270_tool",
    "install_v270_mcp_extensions",
]
