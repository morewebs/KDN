"""
Project KDN v2.46.0 — Modular CLI Commands for Ecosystem Expansion
(`kdn.cli.ecosystem_v246_cmds`)
==================================================================

Registers 3 new CLI subcommands (bringing total CLI subcommands to 69):
  67. `kdn dns-router`   — Multi-Tunnel Port-53 QNAME Router + RFC 7766 TCP/53 + ARQ
  68. `kdn warp-worker`  — Handshake WARP Scanner + Zero-VPS Worker/Pages + L7 Fronting
  69. `kdn p2p-bridge`   — NATProxy P2P Sharing + Telegram MTProto-WS + netns/Wintun Kill-Switch
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

import click


def register_ecosystem_v246_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v246_ecosystem_registered", False):
        return

    @cli_group.command("dns-router")
    @click.option("--mode", type=click.Choice(["live_test", "synth"]), default="live_test")
    @click.option("--domain", default="v.kdn.local")
    @click.option("--tunnel-type", default="vaydns")
    @click.option("--target-os", type=click.Choice(["linux", "windows", "android-root"]), default="linux")
    @click.pass_context
    def dns_router_cmd(ctx: click.Context, mode: str, domain: str, tunnel_type: str, target_os: str) -> None:
        """Multi-Tunnel Port-53 QNAME Router, RFC 7766 TCP/53 Bridge & DNS-Native ARQ."""
        from ..carriers.dns_multiplex_router import run_live_dns_router_test, synthesize_slipnet_bundle

        if mode == "synth":
            res = synthesize_slipnet_bundle(domain=domain, tunnel_type=tunnel_type, target_os=target_os)
        else:
            res = asyncio.run(run_live_dns_router_test(target_os=target_os))
        click.echo(json.dumps(res, indent=2))

    @cli_group.command("warp-worker")
    @click.option("--mode", type=click.Choice(["live_test", "synth"]), default="live_test")
    @click.option("--worker-domain", default="edge-relay.workers.dev")
    @click.option("--clean-ip", default="162.159.192.1")
    @click.option("--cdn-provider", type=click.Choice(["cloudflare", "cloudfront"]), default="cloudflare")
    @click.option("--target-os", type=click.Choice(["linux", "windows", "android-root"]), default="linux")
    @click.pass_context
    def warp_worker_cmd(
        ctx: click.Context,
        mode: str,
        worker_domain: str,
        clean_ip: str,
        cdn_provider: str,
        target_os: str,
    ) -> None:
        """Handshake WARP/MASQUE Scanner, Zero-VPS Cloudflare Worker & L7 Domain Fronting."""
        from ..carriers.warp_worker import run_live_warp_worker_test, synthesize_warp_worker_bundle

        if mode == "synth":
            res = synthesize_warp_worker_bundle(
                worker_domain=worker_domain,
                clean_ip=clean_ip,
                cdn_provider=cdn_provider,
                target_os=target_os,
            )
        else:
            res = asyncio.run(run_live_warp_worker_test(target_os=target_os))
        click.echo(json.dumps(res, indent=2))

    @cli_group.command("p2p-bridge")
    @click.option("--mode", type=click.Choice(["live_test", "plan"]), default="live_test")
    @click.option("--namespace", default="kdn_ns")
    @click.option("--target-os", type=click.Choice(["linux", "windows", "android-root"]), default="linux")
    @click.pass_context
    def p2p_bridge_cmd(ctx: click.Context, mode: str, namespace: str, target_os: str) -> None:
        """NATProxy P2P Sharing, Telegram MTProto-WS Bridge & Linux netns/Windows Kill-Switch."""
        from ..carriers.p2p_nat_and_tg_bridge import (
            build_isolation_and_killswitch_plan,
            run_live_p2p_and_tg_bridge_test,
        )

        if mode == "plan":
            res = {"ok": True, "passed": True, "isolation_plan": build_isolation_and_killswitch_plan(target_os=target_os, namespace=namespace)}
        else:
            res = asyncio.run(run_live_p2p_and_tg_bridge_test(target_os=target_os))
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v246_ecosystem_registered = True


__all__ = ["register_ecosystem_v246_commands"]
