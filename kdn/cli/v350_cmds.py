"""
Project KDN v3.5.0 — Modular CLI Commands (`kdn.cli.v350_cmds`)
===============================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 129):
  129. `kdn v350-pre-blackout-canary` — Run FOCI-2026 pre-blackout canary
       probes (QUIC Initial, DNS-over-TCP, IPv6 BGP withdrawal precursor)
       and auto-stage a verified v3.1.0 Ed25519 attestation bundle across
       Windows, Linux, and Rooted Android (`su`).
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v350_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v350_registered", False):
        return

    @cli_group.command("v350-pre-blackout-canary")
    @click.option(
        "--scenario",
        type=click.Choice(
            [
                "foci2026-pre-shutdown-cascade",
                "jan2026-ipv6-bgp-withdrawal-precursor",
                "post-shutdown-partial-recovery",
                "normal-baseline",
            ]
        ),
        default="foci2026-pre-shutdown-cascade",
    )
    @click.option(
        "--target-os",
        type=click.Choice(["windows", "linux", "android-root"]),
        default="linux",
    )
    @click.option(
        "--auto-stage/--no-auto-stage",
        default=True,
        help="Automatically pre-stage a verified v3.1.0 Ed25519 bundle on ORANGE/RED alerts.",
    )
    def v350_pre_blackout_canary_cmd(
        scenario: str,
        target_os: str,
        auto_stage: bool,
    ) -> None:
        """Run FOCI-2026 pre-blackout canary probes & auto-stage offline bundles."""
        from ..probe.v350_pre_blackout_canary import (
            run_v350_pre_blackout_canary,
        )

        res = run_v350_pre_blackout_canary(
            scenario=scenario,
            target_os=target_os,
            auto_stage=auto_stage,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v350_registered = True


__all__ = ["register_v350_commands"]
