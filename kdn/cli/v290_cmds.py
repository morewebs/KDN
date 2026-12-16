"""
Project KDN v2.90.0 — Modular CLI Commands (`kdn.cli.v290_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 114):
  114. `kdn naiveproxy-audit` — Audit & harden NaiveProxy Chrome-stack
       HTTPS/HTTP3 forwardproxy & Caddy decoy active-probe resistance.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v290_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v290_registered", False):
        return

    @cli_group.command("naiveproxy-audit")
    @click.option(
        "--scenario",
        type=click.Choice(
            [
                "caddy-forwardproxy-active-probe-decoy",
                "singbox-cronet-h3-quic-padding-audit",
                "android-root-naive-h2-fallback",
            ]
        ),
        default="caddy-forwardproxy-active-probe-decoy",
    )
    @click.option(
        "--target-os",
        type=click.Choice(["windows", "linux", "android-root"]),
        default="linux",
    )
    def naiveproxy_audit_cmd(scenario: str, target_os: str) -> None:
        """Audit & harden NaiveProxy Chrome-stack & Caddy decoy resistance."""
        from ..carriers.naiveproxy_auditor import verify_naiveproxy_audit

        res = verify_naiveproxy_audit(scenario=scenario, target_os=target_os)
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v290_registered = True


__all__ = ["register_v290_commands"]
