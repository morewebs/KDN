"""
Project KDN v2.68.0 — Modular CLI Commands (`kdn.cli.v268_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 92):
  92. `kdn dns-tun-audit` — Audit FakeIP allocation, Iran sinkhole interception,
      and all 6 blackout TUN leak vectors offline.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v268_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v268_registered", False):
        return

    @cli_group.command("dns-tun-audit")
    @click.option("--target-os", type=click.Choice(["windows", "linux", "android-root"]), default="linux")
    @click.option("--inet4-range", type=str, default="198.18.0.0/15", help="RFC 2544 IPv4 FakeIP CIDR")
    @click.option("--inet6-range", type=str, default="fc00::/18", help="ULA IPv6 FakeIP CIDR")
    @click.option("--hotspot-iface", type=str, default="wlan1", help="Hotspot gateway interface")
    @click.option("--allow-dot-853", is_flag=True, default=False, help="Simulate unblocked DoT/853")
    @click.option("--allow-stun", is_flag=True, default=False, help="Simulate unblocked WebRTC STUN")
    def dns_tun_audit_cmd(
        target_os: str,
        inet4_range: str,
        inet6_range: str,
        hotspot_iface: str,
        allow_dot_853: bool,
        allow_stun: bool,
    ) -> None:
        """Audit FakeIP / Stub DNS sinkhole shield & 6-vector TUN leak matrix."""
        from ..apps.dns_tun_auditor import audit_dns_tun_suite

        res = audit_dns_tun_suite(
            target_os=target_os,
            inet4_range=inet4_range,
            inet6_range=inet6_range,
            hotspot_iface=hotspot_iface,
            block_dot_853=not allow_dot_853,
            block_webrtc_stun=not allow_stun,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v268_registered = True


__all__ = ["register_v268_commands"]
