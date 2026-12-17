"""
Project KDN v3.4.0 — Modular CLI Commands (`kdn.cli.v340_cmds`)
===============================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 128):
  128. `kdn v340-mesh-propagation` — Simulate multi-peer Ceno/LAN-mesh and
       DTN-mule propagation of a real v3.1.0 Ed25519-signed attestation
       bundle with Byzantine tamper rejection across Windows, Linux, and
       Rooted Android (`su`).
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v340_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v340_registered", False):
        return

    @cli_group.command("v340-mesh-propagation")
    @click.option(
        "--topology",
        type=click.Choice(
            [
                "iran-nin-campus-lan-mesh",
                "total-blackout-dtn-mule-chain",
                "multi-asn-ceno-cache-swarm",
            ]
        ),
        default="iran-nin-campus-lan-mesh",
    )
    @click.option(
        "--target-os",
        type=click.Choice(["windows", "linux", "android-root"]),
        default="linux",
    )
    @click.option(
        "--profile",
        type=click.Choice(
            [
                "iran-nin-tiered-failover",
                "total-blackout-survival-stack",
                "enterprise-multi-carrier-go-nogo",
            ]
        ),
        default="iran-nin-tiered-failover",
    )
    def v340_mesh_propagation_cmd(
        topology: str,
        target_os: str,
        profile: str,
    ) -> None:
        """Simulate multi-peer Ceno/LAN-mesh Ed25519 bundle propagation & rogue quarantine."""
        from ..probe.v340_mesh_propagation_sim import (
            run_v340_mesh_propagation_sim,
        )

        res = run_v340_mesh_propagation_sim(
            topology=topology,
            target_os=target_os,
            profile=profile,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v340_registered = True


__all__ = ["register_v340_commands"]
