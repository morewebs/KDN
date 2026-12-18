"""
Project KDN v6.6.0 — Modular CLI Commands (`kdn.cli.v660_cmds`)
===============================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 160):
  160. `kdn v660-offline-fleet-auditor` — Run v6.6.0 Air-Gapped Fleet
       Certificate Field Auditor & Offline Cross-Node Drift Diff Verifier
       across Windows, Linux, and Rooted Android field nodes.
"""

from __future__ import annotations

import json
from typing import Any, Optional

import click


def register_v660_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v660_registered", False):
        return

    @cli_group.command("v660-offline-fleet-auditor")
    @click.option("--fleet-id", type=str, default="kdn-iran-nin-fleet-alpha")
    @click.option("--auditor-id", type=str, default="kdn-airgap-auditor-tehran-01")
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
    @click.option("--tuf-root-version", type=int, default=7)
    @click.option("--simulate-drift-node-id", type=str, default=None)
    @click.option("--simulate-drift-os", type=str, default=None)
    @click.option("--threshold", type=int, default=2)
    def v660_offline_fleet_auditor_cmd(
        fleet_id: str,
        auditor_id: str,
        cutover_epoch: int,
        revocation_epoch: int,
        initial_device_epoch: int,
        carrier_plan: str,
        node_count: int,
        witness_quorum: int,
        tuf_root_version: int,
        simulate_drift_node_id: Optional[str],
        simulate_drift_os: Optional[str],
        threshold: int,
    ) -> None:
        """Run v6.6.0 Air-Gapped Fleet Certificate Field Auditor & Drift Diff Verifier."""
        from ..probe.v660_offline_fleet_auditor import (
            run_v660_offline_fleet_auditor,
        )

        res = run_v660_offline_fleet_auditor(
            fleet_id=fleet_id,
            auditor_id=auditor_id,
            cutover_epoch=cutover_epoch,
            revocation_epoch=revocation_epoch,
            initial_device_epoch=initial_device_epoch,
            carrier_plan=carrier_plan,
            node_count=node_count,
            witness_quorum=witness_quorum,
            tuf_root_version=tuf_root_version,
            simulate_drift_node_id=simulate_drift_node_id or None,
            simulate_drift_os=simulate_drift_os or None,
            threshold=threshold,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v660_registered = True


__all__ = ["register_v660_commands"]
