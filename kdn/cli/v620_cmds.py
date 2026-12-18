"""
Project KDN v6.2.0 — Modular CLI Commands (`kdn.cli.v620_cmds`)
===============================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 156):
  156. `kdn v620-atomic-staging-executor` — Execute v6.2.0 Offline Multi-OS
       Atomic Staging Applier, Persistent SQLite EdgeEpochStore & Post-Cutover
       Self-Healing Rollback Executor across Windows, Linux, and Rooted Android.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v620_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v620_registered", False):
        return

    @cli_group.command("v620-atomic-staging-executor")
    @click.option("--cutover-epoch", type=int, default=11)
    @click.option("--revocation-epoch", type=int, default=6)
    @click.option("--initial-device-epoch", type=int, default=10)
    @click.option("--target-asn", type=str, default="AS197207-MCI")
    @click.option(
        "--carrier-plan",
        type=str,
        default="vaydns-tcp53-fallback+xhttp-dual",
    )
    @click.option("--simulate-optical-jam", is_flag=True, default=False)
    @click.option(
        "--simulate-health-failure-os",
        type=click.Choice(["", "android-root", "linux", "windows"]),
        default="",
    )
    @click.option("--threshold", type=int, default=2)
    @click.option("--node-id", type=str, default="kdn-field-node-01")
    def v620_atomic_staging_executor_cmd(
        cutover_epoch: int,
        revocation_epoch: int,
        initial_device_epoch: int,
        target_asn: str,
        carrier_plan: str,
        simulate_optical_jam: bool,
        simulate_health_failure_os: str,
        threshold: int,
        node_id: str,
    ) -> None:
        """Run v6.2.0 Offline Multi-OS Atomic Staging Applier & Rollback Executor."""
        from ..platforms.v620_atomic_staging_executor import (
            run_v620_atomic_staging_executor,
        )

        res = run_v620_atomic_staging_executor(
            cutover_epoch=cutover_epoch,
            revocation_epoch=revocation_epoch,
            initial_device_epoch=initial_device_epoch,
            target_asn=target_asn,
            carrier_plan=carrier_plan,
            simulate_optical_jam=simulate_optical_jam,
            simulate_health_failure_os=simulate_health_failure_os,
            threshold=threshold,
            node_id=node_id,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v620_registered = True


__all__ = ["register_v620_commands"]
