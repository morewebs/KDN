"""
Project KDN v5.1.0 — Modular CLI Commands (`kdn.cli.v510_cmds`)
===============================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 145):
  145. `kdn v510-threshold-quorum-rotation` — Run M-of-N Ed25519 operator
       threshold quorum signing, TUF-style chained root rotation & CRL
       revocation, air-gapped Fountain-QR / Acoustic-FSK standby cold-boot
       across Windows, Linux, and Rooted Android (`su`), and 4 adversarial
       fail-closed proofs.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v510_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v510_registered", False):
        return

    @cli_group.command("v510-threshold-quorum-rotation")
    @click.option("--threshold", type=int, default=2)
    @click.option("--total-operators", type=int, default=3)
    @click.option("--initial-policy-epoch", type=int, default=5)
    @click.option(
        "--canary-os",
        type=click.Choice(["android-root", "windows", "linux"]),
        default="android-root",
    )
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
    def v510_threshold_quorum_rotation_cmd(
        threshold: int,
        total_operators: int,
        initial_policy_epoch: int,
        canary_os: str,
        simulate_optical_jam: bool,
        optical_drop_rate: float,
        acoustic_profile: str,
        autonomy_mode: str,
        algorithm: str,
    ) -> None:
        """Run v5.1.0 M-of-N Ed25519 threshold quorum rotation & standby verification drill."""
        from ..router.v510_threshold_quorum_rotation import run_v510_threshold_quorum_rotation

        res = run_v510_threshold_quorum_rotation(
            threshold=threshold,
            total_operators=total_operators,
            initial_policy_epoch=initial_policy_epoch,
            canary_os=canary_os,
            simulate_optical_jam=simulate_optical_jam,
            optical_drop_rate=optical_drop_rate,
            acoustic_profile=acoustic_profile,
            autonomy_mode=autonomy_mode,
            algorithm=algorithm,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v510_registered = True


__all__ = ["register_v510_commands"]
