"""
Project KDN v5.7.0 — Modular CLI Commands (`kdn.cli.v570_cmds`)
===============================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 151):
  151. `kdn v570-quorum-revocation-gossip` — Run live loopback hardware
       revocation G-Set gossip, anti-entropy partition healing, and
       hardware-quorum cutover enforcement across Windows, Linux, and
       Rooted Android (`su`).
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v570_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v570_registered", False):
        return

    @cli_group.command("v570-quorum-revocation-gossip")
    @click.option("--cutover-epoch", type=int, default=6)
    @click.option("--revocation-epoch", type=int, default=2)
    @click.option("--target-asn", type=str, default="AS197207-MCI")
    @click.option("--carrier-plan", type=str, default="vaydns-tcp53-fallback+xhttp-dual")
    @click.option(
        "--partition-node",
        type=click.Choice(["edge-win-01", "edge-lin-02", "edge-and-03"]),
        default="edge-and-03",
    )
    @click.option("--threshold", type=int, default=2)
    def v570_quorum_revocation_gossip_cmd(
        cutover_epoch: int,
        revocation_epoch: int,
        target_asn: str,
        carrier_plan: str,
        partition_node: str,
        threshold: int,
    ) -> None:
        """Run v5.7.0 live hardware-quorum edge cutover & revocation gossip sync."""
        from ..router.v570_quorum_revocation_gossip import run_v570_quorum_revocation_gossip

        res = run_v570_quorum_revocation_gossip(
            cutover_epoch=cutover_epoch,
            revocation_epoch=revocation_epoch,
            target_asn=target_asn,
            carrier_plan=carrier_plan,
            simulate_partition_node=partition_node,
            threshold=threshold,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v570_registered = True


__all__ = ["register_v570_commands"]
