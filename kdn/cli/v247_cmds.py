"""
Project KDN v2.47.0 — Modular CLI Commands
(`kdn.cli.v247_cmds`)
==========================================

Registers 2 new CLI subcommands (bringing total CLI subcommands to 71):
  70. `kdn meta-convert` — Unified 10-scheme Share-Link & Multi-Core Meta-Converter
  71. `kdn frag-ping`    — Real-Core Subprocess Fragment Ping & IP-Security Analyzer
"""

from __future__ import annotations

import asyncio
import json
from dataclasses import asdict
from typing import Any

import click


def register_v247_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v247_registered", False):
        return

    @cli_group.command("meta-convert")
    @click.option("--mode", type=click.Choice(["live_test", "convert"]), default="live_test")
    @click.option("--source-text", default="", help="Raw share links, Base64 sub, or Xray/sing-box/Clash config")
    @click.option("--target-format", type=click.Choice(["all", "xray", "sing-box", "clash"]), default="all")
    @click.option("--inject-fragment/--no-fragment", default=True)
    @click.option("--target-os", type=click.Choice(["linux", "windows", "android-root"]), default="linux")
    @click.pass_context
    def meta_convert_cmd(
        ctx: click.Context,
        mode: str,
        source_text: str,
        target_format: str,
        inject_fragment: bool,
        target_os: str,
    ) -> None:
        """Unified 10-scheme Share-Link & Xray/sing-box/Clash Meta-Converter."""
        from ..router.meta_converter import convert_proxy_bundle, run_live_meta_converter_test

        if mode == "convert" and source_text.strip():
            res = convert_proxy_bundle(
                source_text=source_text,
                target_format=target_format,
                inject_fragment=inject_fragment,
                target_os=target_os,
            )
        else:
            res = run_live_meta_converter_test(target_os=target_os)
        click.echo(json.dumps(res, indent=2))

    @cli_group.command("frag-ping")
    @click.option("--mode", type=click.Choice(["live_test", "analyze_ip", "worker_js"]), default="live_test")
    @click.option("--ip", default="104.16.10.5")
    @click.option("--rtt-ms", type=float, default=45.0)
    @click.option("--packet-loss-pct", type=float, default=0.0)
    @click.option("--target-os", type=click.Choice(["linux", "windows", "android-root"]), default="linux")
    @click.pass_context
    def frag_ping_cmd(
        ctx: click.Context,
        mode: str,
        ip: str,
        rtt_ms: float,
        packet_loss_pct: float,
        target_os: str,
    ) -> None:
        """Real-Core Fragment Ping (/generate_204) & IP-Security / Clean-IP Analyzer."""
        from ..probe.fragment_ping import IPSecurityAnalyzer, run_live_fragment_ping_and_ip_audit

        if mode == "analyze_ip":
            rep = IPSecurityAnalyzer().analyze_ip(ip, rtt_ms=rtt_ms, packet_loss_pct=packet_loss_pct)
            res: Any = {"ok": True, "report": asdict(rep)}
        elif mode == "worker_js":
            res = {"ok": True, "worker_js": IPSecurityAnalyzer.synthesize_ip_security_worker_js()}
        else:
            res = asyncio.run(run_live_fragment_ping_and_ip_audit(target_os=target_os))
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v247_registered = True


__all__ = ["register_v247_commands"]
