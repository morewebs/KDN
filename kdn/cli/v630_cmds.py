"""
Project KDN v6.3.0 — Modular CLI Commands (`kdn.cli.v630_cmds`)
===============================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 157):
  157. `kdn v630-airgap-receipt-reconciler` — Run v6.3.0 Air-Gapped
       Post-Cutover Receipt Return-Channel Bridge & Closed-Loop Bandit Fleet
       Reconciler across Windows, Linux, and Rooted Android.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v630_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v630_registered", False):
        return

    @cli_group.command("v630-airgap-receipt-reconciler")
    @click.option("--cutover-epoch", type=int, default=12)
    @click.option("--revocation-epoch", type=int, default=6)
    @click.option("--initial-device-epoch", type=int, default=11)
    @click.option("--target-asn", type=str, default="AS197207-MCI")
    @click.option(
        "--carrier-plan",
        type=str,
        default="vaydns-tcp53-fallback+xhttp-dual",
    )
    @click.option(
        "--simulate-health-failure-os",
        type=click.Choice(["", "android-root", "linux", "windows"]),
        default="linux",
    )
    @click.option("--simulate-return-optical-jam", is_flag=True, default=False)
    @click.option("--threshold", type=int, default=2)
    @click.option("--node-id", type=str, default="kdn-field-node-01")
    def v630_airgap_receipt_reconciler_cmd(
        cutover_epoch: int,
        revocation_epoch: int,
        initial_device_epoch: int,
        target_asn: str,
        carrier_plan: str,
        simulate_health_failure_os: str,
        simulate_return_optical_jam: bool,
        threshold: int,
        node_id: str,
    ) -> None:
        """Run v6.3.0 Air-Gapped Post-Cutover Receipt Return-Channel Reconciler."""
        from ..router.v630_airgap_receipt_reconciler import (
            run_v630_airgap_receipt_reconciler,
        )

        res = run_v630_airgap_receipt_reconciler(
            cutover_epoch=cutover_epoch,
            revocation_epoch=revocation_epoch,
            initial_device_epoch=initial_device_epoch,
            target_asn=target_asn,
            carrier_plan=carrier_plan,
            simulate_health_failure_os=simulate_health_failure_os,
            simulate_return_optical_jam=simulate_return_optical_jam,
            threshold=threshold,
            node_id=node_id,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v630_registered = True


__all__ = ["register_v630_commands"]
