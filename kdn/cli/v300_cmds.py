"""
Project KDN v3.0.0 — Modular CLI Commands (`kdn.cli.v300_cmds`)
===============================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 124):
  124. `kdn v300-blackout-orchestrator` — Run the 6-tier Grand Blackout
       Readiness Meta-Orchestrator & Multi-Tier Failover Matrix.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v300_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v300_registered", False):
        return

    @cli_group.command("v300-blackout-orchestrator")
    @click.option(
        "--profile",
        type=click.Choice(
            [
                "iran-nin-tiered-failover",
                "total-blackout-survival-stack",
                "enterprise-multi-carrier-go-nogo",
            ]
        ),
        default="iran-nin-tiered-failover",
    )
    @click.option(
        "--target-os",
        type=click.Choice(["windows", "linux", "android-root"]),
        default="linux",
    )
    @click.option("--min-go-score", type=float, default=92.0)
    def v300_blackout_orchestrator_cmd(profile: str, target_os: str, min_go_score: float) -> None:
        """Run the v3.0.0 6-tier Grand Blackout Readiness Meta-Orchestrator."""
        from ..probe.v300_blackout_orchestrator import run_v300_blackout_orchestrator

        res = run_v300_blackout_orchestrator(
            profile=profile,
            target_os=target_os,
            min_go_score=min_go_score,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v300_registered = True


__all__ = ["register_v300_commands"]
