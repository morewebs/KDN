"""
Project KDN v4.9.0 — Modular CLI Commands (`kdn.cli.v490_cmds`)
===============================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 143):
  143. `kdn v490-canary-wave-rollout` — Run canary-staged multi-wave fleet
       rollout (`canary -> half_fleet -> full_fleet`) with WAL-mode SQLite
       `BanditPenaltyStore`, auto-pause on Wave 1 regression, targeted
       `epoch + 1` re-planning, and MCP `2026-07-28` SSE progress telemetry.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v490_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v490_registered", False):
        return

    @cli_group.command("v490-canary-wave-rollout")
    @click.option("--initial-policy-epoch", type=int, default=5)
    @click.option(
        "--canary-os",
        type=click.Choice(["android-root", "windows", "linux"]),
        default="android-root",
    )
    @click.option("--simulate-canary-failure/--no-canary-failure", default=True)
    @click.option("--min-wave-quorum", type=float, default=1.0)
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
    @click.option("--include-rogue-receipt/--no-rogue-receipt", default=True)
    @click.option("--progress-token", type=str, default="kdn-v490-wave-rollout-1")
    def v490_canary_wave_rollout_cmd(
        initial_policy_epoch: int,
        canary_os: str,
        simulate_canary_failure: bool,
        min_wave_quorum: float,
        autonomy_mode: str,
        algorithm: str,
        include_rogue_receipt: bool,
        progress_token: str,
    ) -> None:
        """Run v4.9.0 canary-staged multi-wave fleet rollout controller."""
        from ..router.v490_canary_wave_rollout import run_v490_canary_wave_rollout

        res = run_v490_canary_wave_rollout(
            initial_policy_epoch=initial_policy_epoch,
            canary_os=canary_os,
            simulate_canary_failure=simulate_canary_failure,
            min_wave_quorum=min_wave_quorum,
            autonomy_mode=autonomy_mode,
            algorithm=algorithm,
            include_rogue_receipt=include_rogue_receipt,
            progress_token=progress_token,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v490_registered = True


__all__ = ["register_v490_commands"]
