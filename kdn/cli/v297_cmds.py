"""
Project KDN v2.97.0 — Modular CLI Commands (`kdn.cli.v297_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 121):
  121. `kdn ssh-sslh-chisel-audit` — Audit & harden SSLH port-443 demux,
       SSH-over-TLS HAProxy/stunnel, and Chisel reverse-tunnel pivots.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v297_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v297_registered", False):
        return

    @cli_group.command("ssh-sslh-chisel-audit")
    @click.option(
        "--scenario",
        type=click.Choice(
            [
                "sslh-port443-alpn-demux-hardening",
                "ssh-over-tls-haproxy-stunnel-stealth",
                "chisel-ws-tls-reverse-pivot-stealth",
            ]
        ),
        default="sslh-port443-alpn-demux-hardening",
    )
    @click.option(
        "--target-os",
        type=click.Choice(["windows", "linux", "android-root"]),
        default="linux",
    )
    def ssh_sslh_chisel_audit_cmd(scenario: str, target_os: str) -> None:
        """Audit & harden SSH-over-TLS / SSLH / Chisel blackout pivot hygiene."""
        from ..carriers.ssh_sslh_chisel_auditor import verify_ssh_chisel_audit

        res = verify_ssh_chisel_audit(scenario=scenario, target_os=target_os)
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v297_registered = True


__all__ = ["register_v297_commands"]
