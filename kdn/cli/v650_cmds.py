"""
Project KDN v6.5.0 — Modular CLI Commands (`kdn.cli.v650_cmds`)
===============================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 159):
  159. `kdn v650-fleet-convergence-certifier` — Run v6.5.0 Air-Gapped
       Convergence Proof Aggregator & Cross-Node Fleet Certification Packager
       across Windows, Linux, and Rooted Android field nodes.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v650_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v650_registered", False):
        return

    @cli_group.command("v650-fleet-convergence-certifier")
    @click.option("--fleet-id", type=str, default="kdn-iran-nin-fleet-alpha")
    @click.option("--cutover-epoch", type=int, default=12)
    @click.option("--revocation-epoch", type=int, default=6)
    @click.option("--initial-device-epoch", type=int, default=11)
    @click.option(
        "--carrier-plan",
        type=str,
        default="vaydns-tcp53-fallback+xhttp-dual",
    )
    @click.option("--node-count", type=int, default=3)
    @click.option("--witness-quorum", type=int, default=2)
    @click.option("--simulate-return-optical-jam", is_flag=True, default=False)
    @click.option("--threshold", type=int, default=2)
    def v650_fleet_convergence_certifier_cmd(
        fleet_id: str,
        cutover_epoch: int,
        revocation_epoch: int,
        initial_device_epoch: int,
        carrier_plan: str,
        node_count: int,
        witness_quorum: int,
        simulate_return_optical_jam: bool,
        threshold: int,
    ) -> None:
        """Run v6.5.0 Air-Gapped Convergence Proof Aggregator & Fleet Certifier."""
        from ..probe.v650_fleet_convergence_certifier import (
            run_v650_fleet_convergence_certifier,
        )

        res = run_v650_fleet_convergence_certifier(
            fleet_id=fleet_id,
            cutover_epoch=cutover_epoch,
            revocation_epoch=revocation_epoch,
            initial_device_epoch=initial_device_epoch,
            carrier_plan=carrier_plan,
            node_count=node_count,
            witness_quorum=witness_quorum,
            simulate_return_optical_jam=simulate_return_optical_jam,
            threshold=threshold,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v650_registered = True


__all__ = ["register_v650_commands"]
