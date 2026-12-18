"""
Project KDN v5.9.0 — Modular CLI Commands (`kdn.cli.v590_cmds`)
===============================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 153):
  153. `kdn v590-edge-convergence-packager` — Package & offline-verify
       Ed25519-signed edge receipt & revocation-gossip watchdog bundles for
       Rooted Android (Magisk/KernelSU), Linux (hardened systemd), and
       Windows (Task Scheduler 1.2 + WinDivert 2.2).
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v590_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v590_registered", False):
        return

    @cli_group.command("v590-edge-convergence-packager")
    @click.option(
        "--target-os",
        type=click.Choice(["all", "android-root", "linux", "windows"]),
        default="all",
    )
    @click.option("--poll-interval-sec", type=int, default=60)
    @click.option("--battery-floor-pct", type=int, default=15)
    @click.option("--cutover-epoch", type=int, default=8)
    @click.option("--revocation-epoch", type=int, default=4)
    @click.option("--target-asn", type=str, default="AS197207-MCI")
    @click.option("--no-live-drill", is_flag=True, default=False)
    def v590_edge_convergence_packager_cmd(
        target_os: str,
        poll_interval_sec: int,
        battery_floor_pct: int,
        cutover_epoch: int,
        revocation_epoch: int,
        target_asn: str,
        no_live_drill: bool,
    ) -> None:
        """Build & verify v5.9.0 signed edge convergence watchdog bundles."""
        from ..platforms.v590_edge_convergence_packager import (
            run_v590_edge_convergence_packager,
        )

        res = run_v590_edge_convergence_packager(
            target_os=target_os,
            poll_interval_sec=poll_interval_sec,
            battery_floor_pct=battery_floor_pct,
            cutover_epoch=cutover_epoch,
            revocation_epoch=revocation_epoch,
            target_asn=target_asn,
            run_live_convergence_drill=not no_live_drill,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v590_registered = True


__all__ = ["register_v590_commands"]
