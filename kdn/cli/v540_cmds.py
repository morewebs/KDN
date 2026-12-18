"""
Project KDN v5.4.0 — Modular CLI Commands (`kdn.cli.v540_cmds`)
===============================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 148):
  148. `kdn v540-hardware-driver-bridge` — Probe live host hardware signers,
       audit 3-OS driver posture, run v5.3.0 hardware ceremony dry-run, and
       package/verify an Ed25519-signed Pre-Blackout Operator Kit `.zip`.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v540_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v540_registered", False):
        return

    @cli_group.command("v540-hardware-driver-bridge")
    @click.option("--live-probe/--no-live-probe", default=True)
    @click.option("--simulate-optical-jam/--no-optical-jam", default=False)
    @click.option(
        "--acoustic-profile",
        type=click.Choice(["audible", "ultrasound"]),
        default="audible",
    )
    @click.option("--threshold", type=int, default=2)
    @click.option("--total-operators", type=int, default=3)
    def v540_hardware_driver_bridge_cmd(
        live_probe: bool,
        simulate_optical_jam: bool,
        acoustic_profile: str,
        threshold: int,
        total_operators: int,
    ) -> None:
        """Run v5.4.0 live hardware signer driver bridge & operator kit packager."""
        from ..router.v540_hardware_driver_bridge import run_v540_hardware_driver_bridge

        res = run_v540_hardware_driver_bridge(
            live_probe=live_probe,
            simulate_optical_jam=simulate_optical_jam,
            acoustic_profile=acoustic_profile,
            threshold=threshold,
            total_operators=total_operators,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v540_registered = True


__all__ = ["register_v540_commands"]
