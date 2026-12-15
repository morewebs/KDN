"""
Project KDN v2.71.0 — Modular CLI Commands (`kdn.cli.v271_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 95):
  95. `kdn session-migration-audit` — Audit QUICstep / Stork connection
      migration, RFC 9000 PATH_CHALLENGE DCID rotation, IRGFW 10-packet
      graylist stall recovery, and HMAC-SHA256 resumption ticket integrity.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v271_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v271_registered", False):
        return

    @cli_group.command("session-migration-audit")
    @click.option(
        "--profile",
        type=click.Choice([
            "quicstep-post-handshake",
            "stork-post-headers",
            "iran-graylist-resumption",
            "mobile-nat-rebind",
        ]),
        default="stork-post-headers",
        help="QUICstep / Stork migration profile to audit",
    )
    @click.option(
        "--target-os",
        type=click.Choice(["windows", "linux", "android-root"]),
        default="linux",
    )
    @click.option(
        "--payload-bytes",
        type=int,
        default=4096,
        help="Loopback stream payload size in bytes (512–65536)",
    )
    def session_migration_audit_cmd(
        profile: str,
        target_os: str,
        payload_bytes: int,
    ) -> None:
        """Audit QUICstep / Stork Connection Migration & Stall Resumption offline."""
        from ..router.session_migration_auditor import audit_session_migration_suite

        res = audit_session_migration_suite(
            profile=profile,
            target_os=target_os,
            payload_bytes=payload_bytes,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v271_registered = True


__all__ = ["register_v271_commands"]
