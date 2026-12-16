"""
Project KDN v2.91.0 — Modular CLI Commands (`kdn.cli.v291_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 115):
  115. `kdn tor-pt-audit` — Audit & harden Tor Pluggable Transports
       (WebTunnel, Snowflake AMP/Fronts, obfs4 IAT) & active-probe hygiene.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v291_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v291_registered", False):
        return

    @cli_group.command("tor-pt-audit")
    @click.option(
        "--scenario",
        type=click.Choice(
            [
                "webtunnel-nginx-probe-resistance",
                "snowflake-ampcache-front-hygiene",
                "obfs4-iat-private-bridge-android",
            ]
        ),
        default="webtunnel-nginx-probe-resistance",
    )
    @click.option(
        "--target-os",
        type=click.Choice(["windows", "linux", "android-root"]),
        default="linux",
    )
    def tor_pt_audit_cmd(scenario: str, target_os: str) -> None:
        """Audit & harden Tor Pluggable Transports & active-probe resistance."""
        from ..carriers.tor_pt_auditor import verify_tor_pt_audit

        res = verify_tor_pt_audit(scenario=scenario, target_os=target_os)
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v291_registered = True


__all__ = ["register_v291_commands"]
