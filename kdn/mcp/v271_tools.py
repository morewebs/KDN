"""
Project KDN v2.71.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v271_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 91):
  91. `kdn_session_migration_audit` — Audit QUICstep / Stork Long-Header vs
      1-RTT Short-Header classification, RFC 9000 PATH_CHALLENGE DCID rotation,
      IRGFW 10-packet graylist stall recovery, HMAC-SHA256 resumption ticket
      tamper/expiry rejection, and Windows/Linux/Rooted Android/sing-box/Xray
      config parity offline.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V271_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_session_migration_audit",
        "description": (
            "Audit QUICstep / Stork connection migration and mid-stream stall resumption offline: "
            "QUIC v2 Long-Header vs 1-RTT Short-Header classification, HMAC-SHA256 resumption ticket "
            "tamper/expiry rejection, live loopback PATH_CHALLENGE DCID rotation & IRGFW stall recovery, "
            "and sing-box/Xray/Windows/Linux/Rooted Android hook parity."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "profile": {
                    "type": "string",
                    "enum": [
                        "quicstep-post-handshake",
                        "stork-post-headers",
                        "iran-graylist-resumption",
                        "mobile-nat-rebind",
                    ],
                    "default": "stork-post-headers",
                },
                "target_os": {
                    "type": "string",
                    "enum": ["windows", "linux", "android-root"],
                    "default": "linux",
                },
                "payload_bytes": {
                    "type": "integer",
                    "minimum": 512,
                    "maximum": 65536,
                    "default": 4096,
                },
            },
        },
    },
]

V271_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V271_TOOLS_SCHEMA)


async def dispatch_v271_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_session_migration_audit":
        return None

    from ..router.session_migration_auditor import audit_session_migration_suite

    return audit_session_migration_suite(
        profile=str(args.get("profile", "stork-post-headers")).strip(),
        target_os=str(args.get("target_os", "linux")).strip().lower(),
        payload_bytes=int(args.get("payload_bytes", 4096)),
    )


def install_v271_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V271_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v271_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V271_TOOL_NAMES:
                res = await dispatch_v271_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v271_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v271_installed", False):
        async def session_migration_audit(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v271_tool("kdn_session_migration_audit", kwargs)  # type: ignore[return-value]

        agent_cls.session_migration_audit = session_migration_audit
        agent_cls._kdn_v271_installed = True


__all__ = [
    "V271_TOOLS_SCHEMA",
    "V271_TOOL_NAMES",
    "dispatch_v271_tool",
    "install_v271_mcp_extensions",
]
