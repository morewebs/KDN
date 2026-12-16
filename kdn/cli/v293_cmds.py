"""
Project KDN v2.93.0 — Modular CLI Commands (`kdn.cli.v293_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 117):
  117. `kdn ss2022-cloak-audit` — Audit & harden Shadowsocks-2022
       (SIP022/SIP023), Cloak active-probe decoy, and ShadowQUIC JLS 0-RTT.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v293_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v293_registered", False):
        return

    @cli_group.command("ss2022-cloak-audit")
    @click.option(
        "--scenario",
        type=click.Choice(
            [
                "ss2022-multiuser-eih-replay",
                "cloak-ss2022-active-probe-decoy",
                "shadowquic-jls-0rtt-android-root",
            ]
        ),
        default="ss2022-multiuser-eih-replay",
    )
    @click.option(
        "--target-os",
        type=click.Choice(["windows", "linux", "android-root"]),
        default="linux",
    )
    def ss2022_cloak_audit_cmd(scenario: str, target_os: str) -> None:
        """Audit & harden Shadowsocks-2022, Cloak decoy & ShadowQUIC JLS 0-RTT."""
        from ..carriers.ss2022_cloak_auditor import verify_ss2022_cloak_audit

        res = verify_ss2022_cloak_audit(scenario=scenario, target_os=target_os)
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v293_registered = True


__all__ = ["register_v293_commands"]
