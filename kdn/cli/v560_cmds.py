"""
Project KDN v5.6.0 — Modular CLI Commands (`kdn.cli.v560_cmds`)
===============================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 150):
  150. `kdn v560-quorum-emergency-cutover` — Run hardware-attested M-of-N
       quorum-signed compromised-device revocation and emergency blackout
       carrier cutover across Windows, Linux, and Rooted Android (`su`).
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v560_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v560_registered", False):
        return

    @cli_group.command("v560-quorum-emergency-cutover")
    @click.option("--cutover-epoch", type=int, default=5)
    @click.option("--target-asn", type=str, default="AS197207-MCI")
    @click.option("--carrier-plan", type=str, default="vaydns-tcp53-fallback+xhttp-dual")
    @click.option("--simulate-optical-jam/--no-optical-jam", default=False)
    @click.option(
        "--acoustic-profile",
        type=click.Choice(["audible", "ultrasound"]),
        default="audible",
    )
    @click.option("--threshold", type=int, default=2)
    def v560_quorum_emergency_cutover_cmd(
        cutover_epoch: int,
        target_asn: str,
        carrier_plan: str,
        simulate_optical_jam: bool,
        acoustic_profile: str,
        threshold: int,
    ) -> None:
        """Run v5.6.0 hardware-attested quorum emergency cutover & device revocation sync."""
        from ..router.v560_quorum_emergency_cutover import run_v560_quorum_emergency_cutover

        res = run_v560_quorum_emergency_cutover(
            cutover_epoch=cutover_epoch,
            target_asn=target_asn,
            carrier_plan=carrier_plan,
            simulate_optical_jam=simulate_optical_jam,
            acoustic_profile=acoustic_profile,
            threshold=threshold,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v560_registered = True


__all__ = ["register_v560_commands"]
