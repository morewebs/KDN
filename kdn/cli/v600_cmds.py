"""
Project KDN v6.0.0 — Modular CLI Commands (`kdn.cli.v600_cmds`)
===============================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 154):
  154. `kdn v600-control-plane-meta-certifier` — Chain v5.6-v5.9 control-plane
       stages across Windows, Linux, and Rooted Android, emit Ed25519-signed
       SLSA v1.0 / in-toto v1 release attestation, and verify 5 fail-closed
       adversarial release gates.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v600_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v600_registered", False):
        return

    @cli_group.command("v600-control-plane-meta-certifier")
    @click.option("--cutover-epoch", type=int, default=9)
    @click.option("--revocation-epoch", type=int, default=5)
    @click.option("--target-asn", type=str, default="AS197207-MCI")
    @click.option(
        "--carrier-plan",
        type=str,
        default="vaydns-tcp53-fallback+xhttp-dual",
    )
    @click.option("--simulate-optical-jam", is_flag=True, default=False)
    @click.option("--threshold", type=int, default=2)
    def v600_control_plane_meta_certifier_cmd(
        cutover_epoch: int,
        revocation_epoch: int,
        target_asn: str,
        carrier_plan: str,
        simulate_optical_jam: bool,
        threshold: int,
    ) -> None:
        """Run v6.0.0 Autonomous Blackout Control-Plane Meta-Certifier & SLSA Gate."""
        from ..probe.v600_control_plane_meta_certifier import (
            run_v600_control_plane_meta_certifier,
        )

        res = run_v600_control_plane_meta_certifier(
            cutover_epoch=cutover_epoch,
            revocation_epoch=revocation_epoch,
            target_asn=target_asn,
            carrier_plan=carrier_plan,
            simulate_optical_jam=simulate_optical_jam,
            threshold=threshold,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v600_registered = True


__all__ = ["register_v600_commands"]
