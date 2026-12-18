"""
Project KDN v6.1.0 — Modular CLI Commands (`kdn.cli.v610_cmds`)
===============================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 155):
  155. `kdn v610-airgap-slsa-field-importer` — Transport a v6.0.0 Ed25519-signed
       SLSA/in-toto release attestation across an air gap via Fountain-QR (or
       Acoustic-FSK WAV failover), verify offline against pinned trusted root,
       revocation list, monotonic epoch store, and multi-OS SHA-256 bindings
       (Windows, Linux, Rooted Android), and enforce 5 fail-closed gates.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v610_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v610_registered", False):
        return

    @cli_group.command("v610-airgap-slsa-field-importer")
    @click.option("--cutover-epoch", type=int, default=10)
    @click.option("--revocation-epoch", type=int, default=6)
    @click.option("--initial-device-epoch", type=int, default=9)
    @click.option("--target-asn", type=str, default="AS197207-MCI")
    @click.option(
        "--carrier-plan",
        type=str,
        default="vaydns-tcp53-fallback+xhttp-dual",
    )
    @click.option("--simulate-optical-jam", is_flag=True, default=False)
    @click.option("--threshold", type=int, default=2)
    def v610_airgap_slsa_field_importer_cmd(
        cutover_epoch: int,
        revocation_epoch: int,
        initial_device_epoch: int,
        target_asn: str,
        carrier_plan: str,
        simulate_optical_jam: bool,
        threshold: int,
    ) -> None:
        """Run v6.1.0 Air-Gapped SLSA Release Attestation Verifier & Field-Import Gate."""
        from ..platforms.v610_airgap_slsa_field_importer import (
            run_v610_airgap_slsa_field_importer,
        )

        res = run_v610_airgap_slsa_field_importer(
            cutover_epoch=cutover_epoch,
            revocation_epoch=revocation_epoch,
            initial_device_epoch=initial_device_epoch,
            target_asn=target_asn,
            carrier_plan=carrier_plan,
            simulate_optical_jam=simulate_optical_jam,
            threshold=threshold,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v610_registered = True


__all__ = ["register_v610_commands"]
