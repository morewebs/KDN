"""
Project KDN v5.8.0 — Modular CLI Commands (`kdn.cli.v580_cmds`)
===============================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 152):
  152. `kdn v580-fleet-receipt-convergence` — Aggregate signed edge receipts,
       detect stalled epochs & G-Set divergence, and trigger targeted bandit
       re-planning across Windows, Linux, and Rooted Android (`su`).
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v580_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v580_registered", False):
        return

    @cli_group.command("v580-fleet-receipt-convergence")
    @click.option("--cutover-epoch", type=int, default=7)
    @click.option("--revocation-epoch", type=int, default=3)
    @click.option("--target-asn", type=str, default="AS197207-MCI")
    @click.option("--carrier-plan", type=str, default="vaydns-tcp53-fallback+xhttp-dual")
    @click.option(
        "--rollback-node",
        type=click.Choice(["edge-win-01", "edge-lin-02", "edge-and-03"]),
        default="edge-and-03",
    )
    @click.option(
        "--airgap-node",
        type=click.Choice(["edge-win-01", "edge-lin-02", "edge-and-03"]),
        default="edge-win-01",
    )
    def v580_fleet_receipt_convergence_cmd(
        cutover_epoch: int,
        revocation_epoch: int,
        target_asn: str,
        carrier_plan: str,
        rollback_node: str,
        airgap_node: str,
    ) -> None:
        """Run v5.8.0 fleet signed-receipt aggregation & convergence verification."""
        from ..router.v580_fleet_receipt_convergence import run_v580_fleet_receipt_convergence

        res = run_v580_fleet_receipt_convergence(
            cutover_epoch=cutover_epoch,
            revocation_epoch=revocation_epoch,
            target_asn=target_asn,
            carrier_plan=carrier_plan,
            simulate_rollback_node=rollback_node,
            airgap_failover_node=airgap_node,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v580_registered = True


__all__ = ["register_v580_commands"]
