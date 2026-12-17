"""
Project KDN v4.8.0 — Modular CLI Commands (`kdn.cli.v480_cmds`)
===============================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 142):
  142. `kdn v480-rollback-feedback-replanner` — Run closed-loop edge receipt
       ingestion into FleetQuorumLedger, rollback-feedback bandit carrier
       penalization, targeted epoch+1 remediation across Windows/Linux/
       Rooted-Android (`su`), and post-remediation TUF anti-rollback checks.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v480_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v480_registered", False):
        return

    @cli_group.command("v480-rollback-feedback-replanner")
    @click.option("--initial-policy-epoch", type=int, default=3)
    @click.option(
        "--simulate-health-failure-os",
        type=click.Choice(["none", "windows", "linux", "android-root"]),
        default="android-root",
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
    @click.option("--include-rogue-receipt/--no-rogue-receipt", default=True)
    def v480_rollback_feedback_replanner_cmd(
        initial_policy_epoch: int,
        simulate_health_failure_os: str,
        autonomy_mode: str,
        algorithm: str,
        include_rogue_receipt: bool,
    ) -> None:
        """Run v4.8.0 fleet receipt ingestion & automatic rollback-feedback bandit re-planner."""
        from ..router.v480_rollback_feedback_replanner import run_v480_rollback_feedback_replanner

        res = run_v480_rollback_feedback_replanner(
            initial_policy_epoch=initial_policy_epoch,
            simulate_health_failure_os=simulate_health_failure_os,
            autonomy_mode=autonomy_mode,
            algorithm=algorithm,
            include_rogue_receipt=include_rogue_receipt,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v480_registered = True


__all__ = ["register_v480_commands"]
