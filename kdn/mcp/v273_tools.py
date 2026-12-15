"""
Project KDN v2.73.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v273_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 93):
  93. `kdn_ech_dns_audit` — Offline ECH / DoH Type-65 & Encrypted DNS Racer
      Anti-Blocking Auditor cross-validating RFC 9849 `0xfe0d` wire SNI
      blindness and AEAD tamper rejection, live loopback DoH/DoT/DoQ/Chinvat
      DPI trap races, SplitHTTP-ECH end-to-end inner-SNI recovery, adversarial
      Iran/Russia scenario matrices, and Windows/Linux/Rooted Android/Xray/sing-box parity.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V273_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_ech_dns_audit",
        "description": (
            "Audit RFC 9849 0xfe0d ECH wire SNI blindness and AEAD tamper rejection, "
            "live loopback DoH/DoT/DoQ/Chinvat encrypted DNS DPI trap races, "
            "SplitHTTP-ECH end-to-end inner-SNI recovery, Iran/Russia censorship scenarios, "
            "and Windows/Linux/Rooted Android/Xray/sing-box config parity offline."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "inner_sni": {
                    "type": "string",
                    "default": "blocked-news.org",
                    "description": "Protected inner SNI hostname hidden inside ECH ClientHello",
                },
                "public_name": {
                    "type": "string",
                    "default": "cloudflare-ech.com",
                    "description": "Outer decoy SNI visible to DPI middleboxes",
                },
                "ech_scenario": {
                    "type": "string",
                    "enum": [
                        "iran-dns-type65-stripped",
                        "russia-tspu-ech-dropped",
                        "doh-blocked-chinvat-rescue",
                    ],
                    "default": "iran-dns-type65-stripped",
                },
                "dns_scenario": {
                    "type": "string",
                    "enum": [
                        "russia-aug2026-doh-dot-block",
                        "iran-filternet-isp-selective",
                    ],
                    "default": "russia-aug2026-doh-dot-block",
                },
                "target_os": {
                    "type": "string",
                    "enum": ["windows", "linux", "android-root"],
                    "default": "linux",
                },
                "payload_bytes": {
                    "type": "integer",
                    "minimum": 64,
                    "maximum": 4096,
                    "default": 512,
                },
            },
        },
    },
]

V273_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V273_TOOLS_SCHEMA)


async def dispatch_v273_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_ech_dns_audit":
        return None

    from ..evasion.ech_dns_auditor import audit_ech_dns_pipeline_async

    return await audit_ech_dns_pipeline_async(
        inner_sni=str(args.get("inner_sni", "blocked-news.org")).strip(),
        public_name=str(args.get("public_name", "cloudflare-ech.com")).strip(),
        ech_scenario=str(args.get("ech_scenario", "iran-dns-type65-stripped")).strip(),
        dns_scenario=str(args.get("dns_scenario", "russia-aug2026-doh-dot-block")).strip(),
        target_os=str(args.get("target_os", "linux")).strip().lower(),
        payload_bytes=int(args.get("payload_bytes", 512)),
    )


def install_v273_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V273_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v273_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V273_TOOL_NAMES:
                res = await dispatch_v273_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v273_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v273_installed", False):
        async def ech_dns_audit(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v273_tool("kdn_ech_dns_audit", kwargs)  # type: ignore[return-value]

        agent_cls.ech_dns_audit = ech_dns_audit
        agent_cls._kdn_v273_installed = True


__all__ = [
    "V273_TOOLS_SCHEMA",
    "V273_TOOL_NAMES",
    "dispatch_v273_tool",
    "install_v273_mcp_extensions",
]
