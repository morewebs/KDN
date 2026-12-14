"""
Modular MCP Tool & Local AI SDK Extension for ShadowTLS v3 and VayDNS v2 / NoizDNS + Soar
(`kdn.mcp.shadowtls_vaydns_tools`)
=========================================================================================

Registers 4 native JSON-RPC 2.0 MCP tools (bringing KDN to 62 MCP tools) and
matching `AutonomousBlackoutAgent` SDK helpers without bloating `kdn/mcp/server.py`:
  - `kdn_shadowtls_v3`
  - `kdn_live_shadowtls_failover`
  - `kdn_vaydns_noiz`
  - `kdn_live_vaydns_failover`
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


SHADOWTLS_VAYDNS_TOOL_NAMES: Tuple[str, ...] = (
    "kdn_shadowtls_v3",
    "kdn_live_shadowtls_failover",
    "kdn_vaydns_noiz",
    "kdn_live_vaydns_failover",
)


SHADOWTLS_VAYDNS_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_shadowtls_v3",
        "description": (
            "Project KDN v2.40.0/v2.44.0 KDN-ShadowTLS v3 (13th Covert Carrier): real TLS 1.3 "
            "handshake hijacking with SessionID HMAC multi-user auth, strict anti-downgrade, "
            "running-HMAC anti-splice (bad_record_mac) enforcement, active-probe transparent decoy "
            "passthrough, sing-box 1.12+ config synthesis, and Windows/Linux/Rooted Android plans."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["test", "synth"], "default": "test"},
                "preset": {
                    "type": "string",
                    "enum": ["strict-icloud-tls13", "iran-nin-microsoft-edge", "wildcard-cdn-flex"],
                    "default": "strict-icloud-tls13",
                },
                "sni": {"type": "string", "default": "gateway.icloud.com"},
                "strict_mode": {"type": "boolean", "default": True},
                "wildcard_sni": {"type": "string", "enum": ["off", "authed", "all"], "default": "off"},
                "listen_port": {"type": "integer", "default": 8443},
                "target_os": {
                    "type": "string",
                    "enum": ["windows", "linux", "android-root"],
                    "default": "linux",
                },
            },
        },
    },
    {
        "name": "kdn_live_shadowtls_failover",
        "description": (
            "Project KDN v2.41.0/v2.44.0 Autonomous ShadowTLS v3 Active-Probe & TLS-Downgrade "
            "Failover: runs live 3-stage loopback failover (FakeHTTP/AnyTLS -> TLS 1.2 downgrade trap -> "
            "ShadowTLS v3 strict mode + active-probe immunity + bad_record_mac), deterministic "
            "active-probe-tls-downgrade-escalation daemon drill, or active-probe-tls-downgrade-drift bandit drill."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["live_test", "failover_drill", "bandit_drill"],
                    "default": "live_test",
                },
                "primary_carrier": {
                    "type": "string",
                    "enum": ["fakehttp", "anytls"],
                    "default": "fakehttp",
                },
                "preset": {
                    "type": "string",
                    "enum": ["strict-icloud-tls13", "iran-nin-microsoft-edge", "wildcard-cdn-flex"],
                    "default": "strict-icloud-tls13",
                },
                "sni": {"type": "string", "default": "gateway.icloud.com"},
                "target_os": {
                    "type": "string",
                    "enum": ["windows", "linux", "android-root"],
                    "default": "linux",
                },
            },
        },
    },
    {
        "name": "kdn_vaydns_noiz",
        "description": (
            "Project KDN v2.42.0/v2.44.0 KDN-VayDNS v2 / NoizDNS + Soar (14th Covert Carrier): "
            "9 switchable DNS RR types (TXT/CAA/SRV/CNAME/AAAA/MX/NS/A/NULL) with sinkhole-aware "
            "RRTypeRotator, Soar UDP/53 -> RFC 1035 TCP/53 fallback, NoizDNS decoy cover queries & "
            "jittered timing, and Windows/Linux/Rooted Android (su) deployment bundle synthesis."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["test", "synth"], "default": "test"},
                "preset": {
                    "type": "string",
                    "enum": ["iran-nin-survival", "noiz-max-stealth", "soar-tcp53-resilient"],
                    "default": "iran-nin-survival",
                },
                "tunnel_domain": {"type": "string", "default": "t.kdn.local"},
                "resolver_ip": {"type": "string", "default": "178.22.122.100"},
                "port": {"type": "integer", "default": 53},
                "target_os": {
                    "type": "string",
                    "enum": ["windows", "linux", "android-root"],
                    "default": "linux",
                },
            },
        },
    },
    {
        "name": "kdn_live_vaydns_failover",
        "description": (
            "Project KDN v2.43.0/v2.44.0 Autonomous VayDNS v2 / NoizDNS + Soar DNS-Only Blackout "
            "Failover: runs live 3-stage loopback failover (FakeHTTP/DNS-TXT -> 9-RR survivability probe "
            "catching TXT block + CAA 10.10.34.34 sinkhole -> live RR rotation & UDP/53 -> TCP/53 cutover), "
            "dns-only-rr-block-and-udp53-blackout daemon drill, or dns-only-rr-block-udp53-drift bandit drill."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["live_test", "failover_drill", "bandit_drill"],
                    "default": "live_test",
                },
                "primary_carrier": {
                    "type": "string",
                    "enum": ["fakehttp", "dns-txt"],
                    "default": "fakehttp",
                },
                "preset": {
                    "type": "string",
                    "enum": ["iran-nin-survival", "mci-udp53-blackout", "noiz-max-stealth"],
                    "default": "iran-nin-survival",
                },
                "tunnel_domain": {"type": "string", "default": "t.kdn.local"},
                "inject_udp53_blackout": {"type": "boolean", "default": True},
                "target_os": {
                    "type": "string",
                    "enum": ["windows", "linux", "android-root"],
                    "default": "linux",
                },
            },
        },
    },
]


def _normalize_platform(raw_os: str) -> str:
    norm = raw_os.lower().strip()
    return "android" if norm in ("android", "android-root") else norm


async def dispatch_shadowtls_vaydns_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Dispatch ShadowTLS v3 and VayDNS v2 MCP tools; returns None for other tool names."""
    if name == "kdn_shadowtls_v3":
        from kdn.carriers.shadowtls_v3 import (
            run_live_shadowtls_v3_test,
            synthesize_shadowtls_v3_bundle,
        )

        mode = str(args.get("mode", "test")).lower()
        preset = str(args.get("preset", "strict-icloud-tls13"))
        sni = str(args.get("sni", "gateway.icloud.com"))
        strict_mode = bool(args.get("strict_mode", True))
        wildcard_sni = str(args.get("wildcard_sni", "off"))
        plat = _normalize_platform(str(args.get("target_os", "linux")))
        if mode == "synth":
            return synthesize_shadowtls_v3_bundle(
                preset=preset,
                sni=sni,
                platform=plat,
                wildcard_sni=wildcard_sni,
                strict_mode=strict_mode,
                listen_port=int(args.get("listen_port", 8443)),
            )
        return await run_live_shadowtls_v3_test(
            preset=preset,
            sni=sni,
            strict_mode=strict_mode,
            wildcard_sni=wildcard_sni,
            platform=plat,
        )

    if name == "kdn_live_shadowtls_failover":
        mode = str(args.get("mode", "live_test")).lower()
        raw_os = str(args.get("target_os", "linux")).lower()
        plat = _normalize_platform(raw_os)
        if mode == "live_test":
            from kdn.router.shadowtls_failover import run_live_shadowtls_v3_failover_test

            return await run_live_shadowtls_v3_failover_test(
                primary_carrier=str(args.get("primary_carrier", "fakehttp")),
                platform=plat,
                preset=str(args.get("preset", "strict-icloud-tls13")),
                sni=str(args.get("sni", "gateway.icloud.com")),
            )
        if mode == "failover_drill":
            from kdn.router.failover_daemon import run_failover_drill

            return run_failover_drill(scenario="active-probe-tls-downgrade-escalation")
        if mode == "bandit_drill":
            from kdn.router.bandit_selector import run_live_bandit_simulation

            return await run_live_bandit_simulation(
                scenario="active-probe-tls-downgrade-drift",
                target_os=raw_os,
            )
        raise ValueError(f"Unsupported kdn_live_shadowtls_failover mode: {mode}")

    if name == "kdn_vaydns_noiz":
        from kdn.carriers.vaydns_noiz import (
            run_live_vaydns_noiz_self_test,
            synthesize_vaydns_noiz_bundle,
        )

        mode = str(args.get("mode", "test")).lower()
        preset = str(args.get("preset", "iran-nin-survival"))
        plat = _normalize_platform(str(args.get("target_os", "linux")))
        if mode == "synth":
            return synthesize_vaydns_noiz_bundle(
                preset=preset,
                platform=plat,
                tunnel_domain=str(args.get("tunnel_domain", "t.kdn.local")),
                resolver_ip=str(args.get("resolver_ip", "178.22.122.100")),
                port=int(args.get("port", 53)),
            )
        return await run_live_vaydns_noiz_self_test(
            preset=preset,
            platform=plat,
        )

    if name == "kdn_live_vaydns_failover":
        mode = str(args.get("mode", "live_test")).lower()
        raw_os = str(args.get("target_os", "linux")).lower()
        if mode == "live_test":
            from kdn.router.vaydns_failover import run_live_vaydns_noiz_failover_test

            return await run_live_vaydns_noiz_failover_test(
                primary_carrier=str(args.get("primary_carrier", "fakehttp")),
                platform=raw_os,
                preset=str(args.get("preset", "iran-nin-survival")),
                tunnel_domain=str(args.get("tunnel_domain", "t.kdn.local")),
                inject_udp53_blackout=bool(args.get("inject_udp53_blackout", True)),
            )
        if mode == "failover_drill":
            from kdn.router.failover_daemon import run_failover_drill

            return run_failover_drill(scenario="dns-only-rr-block-and-udp53-blackout")
        if mode == "bandit_drill":
            from kdn.router.bandit_selector import run_live_bandit_simulation

            return await run_live_bandit_simulation(
                scenario="dns-only-rr-block-udp53-drift",
                target_os=raw_os,
            )
        raise ValueError(f"Unsupported kdn_live_vaydns_failover mode: {mode}")

    return None


def install_shadowtls_vaydns_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any,
) -> None:
    """Idempotently register ShadowTLS v3 & VayDNS v2 MCP tools and Agent SDK helpers."""
    existing = {t["name"] for t in tools_schema}
    for schema in SHADOWTLS_VAYDNS_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v244_ext_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in SHADOWTLS_VAYDNS_TOOL_NAMES:
                res = await dispatch_shadowtls_vaydns_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v244_ext_installed = True

    if not hasattr(agent_cls, "run_shadowtls_v3"):

        async def run_shadowtls_v3(
            self: Any,
            *,
            mode: str = "test",
            preset: str = "strict-icloud-tls13",
            sni: str = "gateway.icloud.com",
            strict_mode: bool = True,
            wildcard_sni: str = "off",
            listen_port: int = 8443,
            target_os: str = "linux",
        ) -> Dict[str, Any]:
            return await self._call_mcp_tool(
                "kdn_shadowtls_v3",
                {
                    "mode": mode,
                    "preset": preset,
                    "sni": sni,
                    "strict_mode": strict_mode,
                    "wildcard_sni": wildcard_sni,
                    "listen_port": listen_port,
                    "target_os": target_os,
                },
            )

        async def run_live_shadowtls_failover(
            self: Any,
            *,
            mode: str = "live_test",
            primary_carrier: str = "fakehttp",
            preset: str = "strict-icloud-tls13",
            sni: str = "gateway.icloud.com",
            target_os: str = "linux",
        ) -> Dict[str, Any]:
            return await self._call_mcp_tool(
                "kdn_live_shadowtls_failover",
                {
                    "mode": mode,
                    "primary_carrier": primary_carrier,
                    "preset": preset,
                    "sni": sni,
                    "target_os": target_os,
                },
            )

        async def run_vaydns_noiz(
            self: Any,
            *,
            mode: str = "test",
            preset: str = "iran-nin-survival",
            tunnel_domain: str = "t.kdn.local",
            resolver_ip: str = "178.22.122.100",
            port: int = 53,
            target_os: str = "linux",
        ) -> Dict[str, Any]:
            return await self._call_mcp_tool(
                "kdn_vaydns_noiz",
                {
                    "mode": mode,
                    "preset": preset,
                    "tunnel_domain": tunnel_domain,
                    "resolver_ip": resolver_ip,
                    "port": port,
                    "target_os": target_os,
                },
            )

        async def run_live_vaydns_failover(
            self: Any,
            *,
            mode: str = "live_test",
            primary_carrier: str = "fakehttp",
            preset: str = "iran-nin-survival",
            tunnel_domain: str = "t.kdn.local",
            inject_udp53_blackout: bool = True,
            target_os: str = "linux",
        ) -> Dict[str, Any]:
            return await self._call_mcp_tool(
                "kdn_live_vaydns_failover",
                {
                    "mode": mode,
                    "primary_carrier": primary_carrier,
                    "preset": preset,
                    "tunnel_domain": tunnel_domain,
                    "inject_udp53_blackout": inject_udp53_blackout,
                    "target_os": target_os,
                },
            )

        agent_cls.run_shadowtls_v3 = run_shadowtls_v3
        agent_cls.run_live_shadowtls_failover = run_live_shadowtls_failover
        agent_cls.run_vaydns_noiz = run_vaydns_noiz
        agent_cls.run_live_vaydns_failover = run_live_vaydns_failover
