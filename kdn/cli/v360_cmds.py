"""
Project KDN v3.6.0 — Modular CLI Commands (`kdn.cli.v360_cmds`)
===============================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 130):
  130. `kdn v360-canary-watchdog-pack` — Build, audit, and live-drill a
       SHA-256-verified Pre-Blackout Canary Watchdog package for Rooted
       Android (Magisk/KernelSU), Linux (systemd), or Windows (Task Scheduler).
"""

from __future__ import annotations

import json
from typing import Any, Optional

import click


def register_v360_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v360_registered", False):
        return

    @cli_group.command("v360-canary-watchdog-pack")
    @click.option(
        "--target-os",
        type=click.Choice(["android-root", "linux", "windows"]),
        default="android-root",
    )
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
    @click.option("--poll-interval-sec", type=int, default=300)
    @click.option("--battery-floor-pct", type=int, default=20)
    @click.option("--mesh-handoff/--no-mesh-handoff", default=True)
    @click.option("--drill/--no-drill", default=True)
    @click.option("--out-zip", type=str, default=None)
    def v360_canary_watchdog_pack_cmd(
        target_os: str,
        scenario: str,
        poll_interval_sec: int,
        battery_floor_pct: int,
        mesh_handoff: bool,
        drill: bool,
        out_zip: Optional[str],
    ) -> None:
        """Build & verify a cross-platform Pre-Blackout Canary Watchdog bundle."""
        from ..platforms.v360_canary_watchdog_packager import (
            run_v360_canary_watchdog_pack,
        )

        res = run_v360_canary_watchdog_pack(
            target_os=target_os,
            scenario=scenario,
            poll_interval_sec=poll_interval_sec,
            battery_floor_pct=battery_floor_pct,
            mesh_handoff_enabled=mesh_handoff,
            run_escalation_drill=drill,
            out_zip=out_zip,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v360_registered = True


__all__ = ["register_v360_commands"]
