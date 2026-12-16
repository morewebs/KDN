"""
Project KDN v2.80.0 — Modular CLI Commands (`kdn.cli.v280_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 104):
  104. `kdn dns-mtu-optimize` — Binary-search DNS QNAME wire-length & EDNS0
       ceilings, quarantine sinkholed/burned apex domains, and synthesize
       short-MTU VayDNS v2 / Xray XDNS profiles across Windows, Linux, and
       Rooted Android (`su`).
"""

from __future__ import annotations

import json
from typing import Any, Tuple

import click


def register_v280_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v280_registered", False):
        return

    @cli_group.command("dns-mtu-optimize")
    @click.option(
        "--scenario",
        type=click.Choice(
            [
                "iran-strict-short-mtu-68b",
                "iran-moderate-101b-edns512",
                "open-edns-1232b",
            ]
        ),
        default="iran-strict-short-mtu-68b",
    )
    @click.option(
        "--target-os",
        type=click.Choice(["windows", "linux", "android-root"]),
        default="linux",
    )
    @click.option(
        "--domain",
        multiple=True,
        type=str,
        help="Candidate tunnel apex domain (repeatable).",
    )
    def dns_mtu_optimize_cmd(
        scenario: str,
        target_os: str,
        domain: Tuple[str, ...],
    ) -> None:
        """Probe DNS wire-length/EDNS0 ceilings and optimize short-MTU DNS tunnels."""
        from ..carriers.dns_mtu_optimizer import optimize_dns_mtu

        res = optimize_dns_mtu(
            scenario=scenario,
            domains=list(domain) if domain else None,
            target_os=target_os,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v280_registered = True


__all__ = ["register_v280_commands"]
