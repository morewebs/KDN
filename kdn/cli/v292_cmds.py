"""
Project KDN v2.92.0 — Modular CLI Commands (`kdn.cli.v292_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 116):
  116. `kdn warp-masque-audit` — Audit & harden Cloudflare WARP/MASQUE-Plus
       & WireGuard-in-WireGuard (AmneziaWG) endpoint hygiene and nested MTU.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v292_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v292_registered", False):
        return

    @cli_group.command("warp-masque-audit")
    @click.option(
        "--scenario",
        type=click.Choice(
            [
                "warp-masque-h3-to-h2-fragment",
                "wow-amneziawg-nested-mtu-clamp",
                "android-root-warp-masque-killswitch",
            ]
        ),
        default="warp-masque-h3-to-h2-fragment",
    )
    @click.option(
        "--target-os",
        type=click.Choice(["windows", "linux", "android-root"]),
        default="linux",
    )
    def warp_masque_audit_cmd(scenario: str, target_os: str) -> None:
        """Audit & harden Cloudflare WARP/MASQUE & nested WoW/AmneziaWG MTU."""
        from ..carriers.warp_masque_auditor import verify_warp_masque_audit

        res = verify_warp_masque_audit(scenario=scenario, target_os=target_os)
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v292_registered = True


__all__ = ["register_v292_commands"]
