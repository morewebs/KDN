"""
Project KDN v4.0.0 — Modular CLI Commands (`kdn.cli.v400_cmds`)
===============================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 134):
  134. `kdn v400-blackout-drill` — Run a 6-stage Autonomous Local-AI Blackout
       Drill across Windows, Linux, or Rooted Android (`su`) with HMAC-SHA256
       sealed JSONL audit trail and graduated autonomy cutover guardrails.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v400_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v400_registered", False):
        return

    @cli_group.command("v400-blackout-drill")
    @click.option(
        "--scenario",
        type=click.Choice(
            [
                "iran-phased-nin-blackout-drill",
                "russia-tspu-pq-dpi-drill",
                "cellular-udp-throttle-sni-lockdown-drill",
                "total-rf-airgap-mesh-drill",
            ]
        ),
        default="iran-phased-nin-blackout-drill",
    )
    @click.option(
        "--target-os",
        type=click.Choice(["windows", "linux", "android-root"]),
        default="linux",
    )
    @click.option(
        "--autonomy-mode",
        type=click.Choice(["dry_run", "supervised", "autonomous"]),
        default="dry_run",
    )
    @click.option("--approve-high-risk", is_flag=True, default=False)
    def v400_blackout_drill_cmd(
        scenario: str,
        target_os: str,
        autonomy_mode: str,
        approve_high_risk: bool,
    ) -> None:
        """Execute 6-stage Autonomous Local-AI Blackout Drill & MCP Playbook."""
        from ..mcp.v400_blackout_drill_runner import run_v400_blackout_drill

        res = run_v400_blackout_drill(
            scenario=scenario,
            target_os=target_os,
            autonomy_mode=autonomy_mode,
            approve_high_risk=approve_high_risk,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v400_registered = True


__all__ = ["register_v400_commands"]
