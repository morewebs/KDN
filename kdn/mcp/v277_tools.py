"""
Project KDN v2.77.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v277_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 97):
  97. `kdn_mesh_crypto_audit` — Offline Off-Grid DTN Mesh, Store-and-Forward
      Spool & Zero-Fingerprint Crypto Handshake Auditor cross-validating
      Noise_NK+PSK handshakes, AEAD framing & ReplayWindow enforcement,
      PSK hardening & ClientAuthRegistry capability revocation, encrypted
      DTN mule spooling & tombstone purging, authenticated UDP mesh beacon
      discovery & multi-hop exit routing, and 3-OS off-grid parity.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V277_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_mesh_crypto_audit",
        "description": (
            "Audit Zero-Fingerprint Noise_NK+PSK handshake, AEAD framing & "
            "ReplayWindow enforcement, PSK hardening & ClientAuthRegistry "
            "revocation, encrypted DTN store-and-forward zero-knowledge mule "
            "spooling, authenticated UDP mesh beacon discovery & multi-hop "
            "exit routing, and Windows/Linux/Rooted Android off-grid parity."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_os": {
                    "type": "string",
                    "enum": ["windows", "linux", "android-root"],
                    "default": "linux",
                },
                "mesh_transport": {
                    "type": "string",
                    "enum": ["udp-lan-beacon", "wifi-direct-p2p", "adb-usb-bridge"],
                    "default": "udp-lan-beacon",
                },
                "bundle_count": {
                    "type": "integer",
                    "default": 3,
                },
                "payload_bytes": {
                    "type": "integer",
                    "default": 512,
                },
                "replay_window_size": {
                    "type": "integer",
                    "default": 64,
                },
                "psk_label": {
                    "type": "string",
                    "default": "kdn-audit-ephemeral-psk-v277",
                },
            },
        },
    },
]

V277_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V277_TOOLS_SCHEMA)


async def dispatch_v277_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_mesh_crypto_audit":
        return None

    from ..carriers.mesh_crypto_auditor import audit_mesh_crypto_suite_async

    return await audit_mesh_crypto_suite_async(
        target_os=str(args.get("target_os", "linux")).strip().lower(),
        mesh_transport=str(args.get("mesh_transport", "udp-lan-beacon")).strip().lower(),
        bundle_count=int(args.get("bundle_count", 3)),
        payload_bytes=int(args.get("payload_bytes", 512)),
        replay_window_size=int(args.get("replay_window_size", 64)),
        psk_label=str(args.get("psk_label", "kdn-audit-ephemeral-psk-v277")).strip(),
    )


def install_v277_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V277_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v277_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V277_TOOL_NAMES:
                res = await dispatch_v277_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v277_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v277_installed", False):
        async def mesh_crypto_audit(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v277_tool("kdn_mesh_crypto_audit", kwargs)  # type: ignore[return-value]

        agent_cls.mesh_crypto_audit = mesh_crypto_audit
        agent_cls._kdn_v277_installed = True


__all__ = [
    "V277_TOOLS_SCHEMA",
    "V277_TOOL_NAMES",
    "dispatch_v277_tool",
    "install_v277_mcp_extensions",
]
