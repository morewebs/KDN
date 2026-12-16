"""
Project KDN v2.88.0 — Modular CLI Commands (`kdn.cli.v288_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 112):
  112. `kdn hysteria2-audit` — Audit & harden Hysteria 2 Brutal congestion,
       Salamander/Gecko obfuscation, HTTP/3 masquerade, and UDP port-hopping
       firewall/NAT resilience with live UDP loopback gates.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v288_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v288_registered", False):
        return

    @cli_group.command("hysteria2-audit")
    @click.option(
        "--scenario",
        type=click.Choice(
            [
                "iran-cellular-udp-port-hop",
                "salamander-gecko-and-masquerade-probe",
                "brutal-vs-bbr-nat-rebind-android-root",
            ]
        ),
        default="iran-cellular-udp-port-hop",
    )
    @click.option(
        "--target-os",
        type=click.Choice(["windows", "linux", "android-root"]),
        default="linux",
    )
    def hysteria2_audit_cmd(scenario: str, target_os: str) -> None:
        """Audit & harden Hysteria 2 Brutal, Salamander/Gecko & UDP port-hopping."""
        from ..carriers.hysteria2_auditor import verify_hysteria2_audit

        res = verify_hysteria2_audit(scenario=scenario, target_os=target_os)
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v288_registered = True


__all__ = ["register_v288_commands"]
