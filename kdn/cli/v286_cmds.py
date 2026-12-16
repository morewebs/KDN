"""
Project KDN v2.86.0 — Modular CLI Commands (`kdn.cli.v286_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 110):
  110. `kdn anytls-masque-audit` — Audit & harden sing-box 1.14+ AnyTLS
       and RFC 9298 HTTP/3 CONNECT-UDP MASQUE profiles with live loopback
       gates and 3-OS deployment plans.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v286_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v286_registered", False):
        return

    @cli_group.command("anytls-masque-audit")
    @click.option(
        "--scenario",
        type=click.Choice(
            [
                "anytls-1.14-metadata-leak-hardening",
                "masque-h3-connect-udp-iran-throttle",
                "dual-anytls-masque-android-root-blackout",
            ]
        ),
        default="anytls-1.14-metadata-leak-hardening",
    )
    @click.option(
        "--target-os",
        type=click.Choice(["windows", "linux", "android-root"]),
        default="linux",
    )
    def anytls_masque_audit_cmd(scenario: str, target_os: str) -> None:
        """Audit & harden AnyTLS 1.14+ & HTTP/3 CONNECT-UDP MASQUE with live loopback gates."""
        from ..carriers.anytls_masque_auditor import verify_anytls_masque

        res = verify_anytls_masque(scenario=scenario, target_os=target_os)
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v286_registered = True


__all__ = ["register_v286_commands"]
