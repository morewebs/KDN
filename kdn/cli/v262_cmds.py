"""
Project KDN v2.62.0 — Modular CLI Commands (`kdn.cli.v262_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 86):
  86. `kdn udp-fingerprint-audit` — Audit AmneziaWG 2.0/3.1 and QUIC v1/v2
      MASQUE wire datagrams against stateful UDP DPI heuristics.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v262_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v262_registered", False):
        return

    @cli_group.command("udp-fingerprint-audit")
    @click.option(
        "--cps-preset",
        type=click.Choice(["quic_initial", "dns_reply", "sip_invite", "stun_binding", "dtls_hello"]),
        default="quic_initial",
        help="AmneziaWG CPS I1-I5 decoy preset to audit",
    )
    @click.option("--num-data-packets", type=int, default=24, help="Number of data datagrams per profile")
    @click.option("--seed", type=int, default=2026, help="Deterministic PRNG seed")
    @click.option("--target-os", type=click.Choice(["windows", "linux", "android-root"]), default="linux")
    def udp_fingerprint_audit_cmd(
        cps_preset: str,
        num_data_packets: int,
        seed: int,
        target_os: str,
    ) -> None:
        """Audit AmneziaWG 2.0/3.1 & QUIC/MASQUE wire datagrams for UDP DPI fingerprint leaks."""
        from ..probe.udp_fingerprint_auditor import audit_udp_carrier_suite

        res = audit_udp_carrier_suite(
            cps_preset=cps_preset,
            num_data_packets=num_data_packets,
            seed=seed,
            target_os=target_os,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v262_registered = True


__all__ = ["register_v262_commands"]
