"""
Project KDN v3.2.0 — Modular CLI Commands (`kdn.cli.v320_cmds`)
===============================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 126):
  126. `kdn v320-airgap-attestation` — Transport and offline-verify a v3.1.0
       Ed25519-signed Grand Readiness Attestation bundle over Fountain-QR
       optical droplets and Acoustic-FSK WAV audio capsules.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v320_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v320_registered", False):
        return

    @cli_group.command("v320-airgap-attestation")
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
    @click.option(
        "--target-os",
        type=click.Choice(["windows", "linux", "android-root"]),
        default="linux",
    )
    @click.option(
        "--channel",
        type=click.Choice(["both", "fountain-qr", "acoustic-fsk"]),
        default="both",
    )
    @click.option(
        "--acoustic-profile",
        type=click.Choice(["audible", "ultrasound"]),
        default="audible",
    )
    @click.option("--drop-rate", type=float, default=0.25)
    @click.option("--noise-stddev", type=float, default=0.04)
    def v320_airgap_attestation_cmd(
        profile: str,
        target_os: str,
        channel: str,
        acoustic_profile: str,
        drop_rate: float,
        noise_stddev: float,
    ) -> None:
        """Transport & offline-verify a v3.1.0 Ed25519 attestation bundle via Fountain-QR & Acoustic-FSK."""
        from ..probe.v320_airgap_attestation_bridge import (
            run_v320_airgap_attestation_bridge,
        )

        res = run_v320_airgap_attestation_bridge(
            profile=profile,
            target_os=target_os,
            channel=channel,
            acoustic_profile=acoustic_profile,
            drop_rate=drop_rate,
            noise_stddev=noise_stddev,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v320_registered = True


__all__ = ["register_v320_commands"]
