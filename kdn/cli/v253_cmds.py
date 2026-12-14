"""
Project KDN v2.53.0 — Modular CLI Commands (`kdn.cli.v253_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 77):
  77. `kdn bandit-scheduler` — Live WAL-Backed Drift-Aware Bandit Scheduler
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v253_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v253_registered", False):
        return

    @cli_group.command("bandit-scheduler")
    @click.option("--mode", type=click.Choice(["live_test", "plan"]), default="live_test")
    @click.option("--algorithm", type=click.Choice(["discounted_ucb", "discounted_thompson"]), default="discounted_ucb")
    @click.option("--target-os", type=click.Choice(["linux", "windows", "android-root"]), default="linux")
    @click.option("--network-context", type=str, default="AS197207:SNI_DPI_FILTERED")
    def bandit_scheduler_cmd(
        mode: str,
        algorithm: str,
        target_os: str,
        network_context: str,
    ) -> None:
        """Run or plan the Live WAL-Backed Drift-Aware Bandit Scheduler."""
        from ..router.bandit_scheduler import (
            GLOBAL_BANDIT_EVENT_BUS,
            build_bandit_scheduler_os_plan,
            run_live_bandit_scheduler_test,
        )

        if mode == "plan":
            res: Any = {
                "ok": True,
                "os_plan": build_bandit_scheduler_os_plan(target_os=target_os),
                "recent_events": GLOBAL_BANDIT_EVENT_BUS.replay(limit=10),
            }
        else:
            res = run_live_bandit_scheduler_test(
                algorithm=algorithm,
                target_os=target_os,
                network_context=network_context,
            )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v253_registered = True


__all__ = ["register_v253_commands"]
