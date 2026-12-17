"""
Project KDN v4.7.0 — Modular CLI Commands (`kdn.cli.v470_cmds`)
===============================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 141):
  141. `kdn v470-edge-cutover-agent` — Run dual-channel Fountain-QR +
       Acoustic-FSK sync, 3-OS TUF anti-rollback edge cutover, live
       loopback health probe / auto-rollback, and Ed25519 receipt quorum.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v470_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v470_registered", False):
        return

    @cli_group.command("v470-edge-cutover-agent")
    @click.option("--policy-epoch", type=int, default=3)
    @click.option(
        "--autonomy-mode",
        type=click.Choice(["dry_run", "supervised"]),
        default="supervised",
    )
    @click.option("--simulate-optical-jam/--no-optical-jam", default=False)
    @click.option(
        "--simulate-health-failure-os",
        type=click.Choice(["none", "windows", "linux", "android-root"]),
        default="none",
    )
    @click.option("--include-rogue-receipt/--no-rogue-receipt", default=True)
    @click.option(
        "--acoustic-profile",
        type=click.Choice(["audible", "ultrasound"]),
        default="audible",
    )
    def v470_edge_cutover_agent_cmd(
        policy_epoch: int,
        autonomy_mode: str,
        simulate_optical_jam: bool,
        simulate_health_failure_os: str,
        include_rogue_receipt: bool,
        acoustic_profile: str,
    ) -> None:
        """Run v4.7.0 edge-node offline cutover applier, dual-channel sync & rollback receipt engine."""
        from ..router.v470_edge_cutover_agent import run_v470_edge_cutover_agent

        res = run_v470_edge_cutover_agent(
            policy_epoch=policy_epoch,
            autonomy_mode=autonomy_mode,
            simulate_optical_jam=simulate_optical_jam,
            simulate_health_failure_os=simulate_health_failure_os,
            include_rogue_receipt=include_rogue_receipt,
            acoustic_profile=acoustic_profile,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v470_registered = True


__all__ = ["register_v470_commands"]
