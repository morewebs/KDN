"""
Project KDN v2.95.0 — Modular CLI Commands (`kdn.cli.v295_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 119):
  119. `kdn wg-over-tcp-audit` — Audit & harden WireGuard-over-TCP
       encapsulation (wstunnel, udp2raw, phantun) for UDP-blackout regimes.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v295_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v295_registered", False):
        return

    @cli_group.command("wg-over-tcp-audit")
    @click.option(
        "--scenario",
        type=click.Choice(
            [
                "wstunnel-h2-sni-routing-loop",
                "udp2raw-faketcp-rst-crypto-hardening",
                "phantun-faketcp-nat-mtu-blackout",
            ]
        ),
        default="wstunnel-h2-sni-routing-loop",
    )
    @click.option(
        "--target-os",
        type=click.Choice(["windows", "linux", "android-root"]),
        default="linux",
    )
    def wg_over_tcp_audit_cmd(scenario: str, target_os: str) -> None:
        """Audit & harden WireGuard-over-TCP (wstunnel/udp2raw/phantun) hygiene."""
        from ..carriers.wg_over_tcp_auditor import verify_wg_tcp_audit

        res = verify_wg_tcp_audit(scenario=scenario, target_os=target_os)
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v295_registered = True


__all__ = ["register_v295_commands"]
