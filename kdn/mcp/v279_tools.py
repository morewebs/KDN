"""
Project KDN v2.79.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v279_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 99):
  99. `kdn_export_readiness_bundle` — Exports or verifies a cryptographically
      signed (HMAC-SHA256 `ATTESTATION.json`) Pre-Blackout Deployment Bundle
      `.zip` combining the 6-pillar Master Readiness Rollup, compiled
      split-tunnel/sidecar configs, OS-specific deployment artifacts
      (Windows WinDivert PowerShell, Linux nftables, or Rooted Android
      Magisk/KernelSU ZIP), and air-gapped OOB handoff metadata.
"""

from __future__ import annotations

import base64
from typing import Any, Dict, List, Optional, Tuple


V279_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_export_readiness_bundle",
        "description": (
            "Export or offline-verify an HMAC-SHA256-signed Pre-Blackout "
            "Deployment Bundle (.zip with ATTESTATION.json) combining the "
            "6-pillar Master Readiness Rollup scorecard, split-tunnel/sidecar "
            "configs, Windows/Linux/Rooted Android artifacts, and air-gapped "
            "OOB handoff metadata."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["export", "verify"],
                    "default": "export",
                },
                "target_os": {
                    "type": "string",
                    "enum": ["windows", "linux", "android-root"],
                    "default": "linux",
                },
                "signing_key": {
                    "type": "string",
                    "default": "kdn-v279-default-attestation-key",
                },
                "block_dot_853": {
                    "type": "boolean",
                    "default": True,
                },
                "block_webrtc_stun": {
                    "type": "boolean",
                    "default": True,
                },
                "require_go_verdict": {
                    "type": "boolean",
                    "default": False,
                },
                "include_zip_base64": {
                    "type": "boolean",
                    "default": False,
                },
                "bundle_zip_base64": {
                    "type": "string",
                    "description": "Base64-encoded .zip archive when mode='verify'.",
                },
            },
        },
    },
]

V279_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V279_TOOLS_SCHEMA)


async def dispatch_v279_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_export_readiness_bundle":
        return None

    from ..probe.readiness_bundle_exporter import (
        DEFAULT_SIGNING_KEY,
        export_readiness_bundle_async,
        verify_readiness_bundle,
    )

    mode = str(args.get("mode", "export")).strip().lower()
    signing_key = str(args.get("signing_key", DEFAULT_SIGNING_KEY))

    if mode == "verify":
        b64 = str(args.get("bundle_zip_base64", "")).strip()
        if not b64:
            return {"ok": False, "valid": False, "error": "bundle_zip_base64 is required for mode='verify'"}
        return verify_readiness_bundle(
            base64.b64decode(b64),
            signing_key=signing_key,
            require_go_verdict=bool(args.get("require_go_verdict", True)),
        )

    return await export_readiness_bundle_async(
        target_os=str(args.get("target_os", "linux")).strip().lower(),
        signing_key=signing_key,
        block_dot_853=bool(args.get("block_dot_853", True)),
        block_webrtc_stun=bool(args.get("block_webrtc_stun", True)),
        require_go_verdict=bool(args.get("require_go_verdict", False)),
        include_zip_base64=bool(args.get("include_zip_base64", False)),
    )


def install_v279_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V279_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v279_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V279_TOOL_NAMES:
                res = await dispatch_v279_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v279_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v279_installed", False):
        async def export_readiness_bundle(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v279_tool("kdn_export_readiness_bundle", kwargs)  # type: ignore[return-value]

        agent_cls.export_readiness_bundle = export_readiness_bundle
        agent_cls._kdn_v279_installed = True


__all__ = [
    "V279_TOOLS_SCHEMA",
    "V279_TOOL_NAMES",
    "dispatch_v279_tool",
    "install_v279_mcp_extensions",
]
