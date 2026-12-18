"""
Project KDN v6.4.0 — Modular CLI Commands (`kdn.cli.v640_cmds`)
===============================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 158):
  158. `kdn v640-remediation-wave-dispatcher` — Run v6.4.0 Multi-Node
       Air-Gapped Remediation Wave Dispatcher & Targeted OS Delta Re-Cutover
       Verifier across Windows, Linux, and Rooted Android.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v640_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v640_registered", False):
        return

    @cli_group.command("v640-remediation-wave-dispatcher")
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
    @click.option("--simulate-wave-optical-jam", is_flag=True, default=False)
    @click.option("--threshold", type=int, default=2)
    @click.option("--node-id", type=str, default="kdn-field-node-01")
    @click.option("--wave-ttl-seconds", type=int, default=3600)
    def v640_remediation_wave_dispatcher_cmd(
        cutover_epoch: int,
        revocation_epoch: int,
        initial_device_epoch: int,
        target_asn: str,
        carrier_plan: str,
        simulate_health_failure_os: str,
        simulate_wave_optical_jam: bool,
        threshold: int,
        node_id: str,
        wave_ttl_seconds: int,
    ) -> None:
        """Run v6.4.0 Multi-Node Air-Gapped Remediation Wave Dispatcher."""
        from ..platforms.v640_remediation_wave_dispatcher import (
            run_v640_remediation_wave_dispatcher,
        )

        res = run_v640_remediation_wave_dispatcher(
            cutover_epoch=cutover_epoch,
            revocation_epoch=revocation_epoch,
            initial_device_epoch=initial_device_epoch,
            target_asn=target_asn,
            carrier_plan=carrier_plan,
            simulate_health_failure_os=simulate_health_failure_os,
            simulate_wave_optical_jam=simulate_wave_optical_jam,
            threshold=threshold,
            node_id=node_id,
            wave_ttl_seconds=wave_ttl_seconds,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v640_registered = True


__all__ = ["register_v640_commands"]
