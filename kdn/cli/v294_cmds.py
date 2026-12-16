"""
Project KDN v2.94.0 — Modular CLI Commands (`kdn.cli.v294_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 118):
  118. `kdn tuic-juicity-mieru-audit` — Audit & harden TUIC v5, Juicity, and
       Mieru multiplexed TCP/UDP & congestion-control active-probe hygiene.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v294_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v294_registered", False):
        return

    @cli_group.command("tuic-juicity-mieru-audit")
    @click.option(
        "--scenario",
        type=click.Choice(
            [
                "tuic-v5-bbr-replay-hardening",
                "juicity-cert-pin-uos-blackout",
                "mieru-multiplex-low-entropy-dpi",
            ]
        ),
        default="tuic-v5-bbr-replay-hardening",
    )
    @click.option(
        "--target-os",
        type=click.Choice(["windows", "linux", "android-root"]),
        default="linux",
    )
    def tuic_juicity_mieru_audit_cmd(scenario: str, target_os: str) -> None:
        """Audit & harden TUIC v5, Juicity & Mieru multiplexed TCP/UDP hygiene."""
        from ..carriers.tuic_juicity_mieru_auditor import verify_tjm_audit

        res = verify_tjm_audit(scenario=scenario, target_os=target_os)
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v294_registered = True


__all__ = ["register_v294_commands"]
