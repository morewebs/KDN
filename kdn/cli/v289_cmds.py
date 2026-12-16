"""
Project KDN v2.89.0 — Modular CLI Commands (`kdn.cli.v289_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 113):
  113. `kdn dns-tunnel-audit` — Audit & harden DNSTT/VayDNS/Slipstream
       authoritative NS delegation, port-53 DNS router, RFC 7766 TCP/53
       fallback, and multi-resolver bandwidth bottlenecks.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v289_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v289_registered", False):
        return

    @cli_group.command("dns-tunnel-audit")
    @click.option(
        "--scenario",
        type=click.Choice(
            [
                "iran-dns-only-blackout-multitunnel",
                "slipstream-quic-vs-vaydns-edns-bottleneck",
                "android-root-soar-tcp53-fallback",
            ]
        ),
        default="iran-dns-only-blackout-multitunnel",
    )
    @click.option(
        "--target-os",
        type=click.Choice(["windows", "linux", "android-root"]),
        default="linux",
    )
    def dns_tunnel_audit_cmd(scenario: str, target_os: str) -> None:
        """Audit & harden DNSTT/VayDNS/Slipstream NS delegation & DNS router."""
        from ..carriers.dns_tunnel_auditor import verify_dns_tunnel_audit

        res = verify_dns_tunnel_audit(scenario=scenario, target_os=target_os)
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v289_registered = True


__all__ = ["register_v289_commands"]
