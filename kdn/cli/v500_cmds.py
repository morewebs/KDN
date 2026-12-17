"""
Project KDN v5.0.0 — Modular CLI Commands (`kdn.cli.v500_cmds`)
===============================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 144):
  144. `kdn v500-control-plane-recovery` — Export Ed25519-signed WAL SQLite
       control-plane snapshot `.zip`, sync over Fountain-QR / Acoustic-FSK,
       cold-boot a standby control plane across Windows, Linux, and Rooted
       Android (`su`), and verify tamper & `CVE-2025-2888` rollback rejection.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v500_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v500_registered", False):
        return

    @cli_group.command("v500-control-plane-recovery")
    @click.option("--initial-policy-epoch", type=int, default=5)
    @click.option(
        "--canary-os",
        type=click.Choice(["android-root", "windows", "linux"]),
        default="android-root",
    )
    @click.option("--simulate-canary-failure/--no-canary-failure", default=True)
    @click.option("--simulate-optical-jam/--no-optical-jam", default=False)
    @click.option("--optical-drop-rate", type=float, default=0.2)
    @click.option(
        "--acoustic-profile",
        type=click.Choice(["audible", "ultrasound"]),
        default="audible",
    )
    @click.option(
        "--autonomy-mode",
        type=click.Choice(["dry_run", "supervised"]),
        default="supervised",
    )
    @click.option(
        "--algorithm",
        type=click.Choice(["discounted_thompson", "discounted_ucb1"]),
        default="discounted_thompson",
    )
    def v500_control_plane_recovery_cmd(
        initial_policy_epoch: int,
        canary_os: str,
        simulate_canary_failure: bool,
        simulate_optical_jam: bool,
        optical_drop_rate: float,
        acoustic_profile: str,
        autonomy_mode: str,
        algorithm: str,
    ) -> None:
        """Run v5.0.0 Ed25519 control-plane snapshot & air-gapped standby recovery drill."""
        from ..router.v500_control_plane_recovery import run_v500_control_plane_recovery

        res = run_v500_control_plane_recovery(
            initial_policy_epoch=initial_policy_epoch,
            canary_os=canary_os,
            simulate_canary_failure=simulate_canary_failure,
            simulate_optical_jam=simulate_optical_jam,
            optical_drop_rate=optical_drop_rate,
            acoustic_profile=acoustic_profile,
            autonomy_mode=autonomy_mode,
            algorithm=algorithm,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v500_registered = True


__all__ = ["register_v500_commands"]
