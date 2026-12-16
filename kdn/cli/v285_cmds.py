"""
Project KDN v2.85.0 — Modular CLI Commands (`kdn.cli.v285_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 109):
  109. `kdn singbox-migration-audit` — Audit and auto-migrate sing-box
       1.12–1.15+ configs (`rule_set`, `endpoints[]`, typed `dns.servers`,
       `evaluate` + `match_response`, `tls.certificate_provider`, native `sing-tun`)
       with live loopback verification and 3-OS deployment plans.
"""

from __future__ import annotations

import json
from typing import Any, Optional

import click


def register_v285_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v285_registered", False):
        return

    @cli_group.command("singbox-migration-audit")
    @click.option(
        "--scenario",
        type=click.Choice(
            [
                "legacy-1.10-iran-tun-to-1.14",
                "singbox-1.14-dns-evaluate-and-acme",
                "singbox-1.15-tun-native-stack-android",
            ]
        ),
        default="legacy-1.10-iran-tun-to-1.14",
    )
    @click.option(
        "--target-os",
        type=click.Choice(["windows", "linux", "android-root"]),
        default="linux",
    )
    @click.option("--target-version", type=str, default=None)
    def singbox_migration_audit_cmd(
        scenario: str,
        target_os: str,
        target_version: Optional[str],
    ) -> None:
        """Audit & auto-migrate sing-box 1.12-1.15+ configs with live loopback gate."""
        from ..carriers.singbox_migration_auditor import verify_singbox_migration

        res = verify_singbox_migration(
            scenario=scenario,
            target_os=target_os,
            target_version=target_version,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v285_registered = True


__all__ = ["register_v285_commands"]
