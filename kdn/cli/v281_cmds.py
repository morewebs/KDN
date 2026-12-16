"""
Project KDN v2.81.0 — Modular CLI Commands (`kdn.cli.v281_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 105):
  105. `kdn pq-reality-audit` — Audit TLS 1.3 X25519MLKEM768 REALITY
       ClientHello ordering, uTLS HRR bugs, 2-segment DPI drops, and
       Xray v26.9.8+ / sing-box / Mihomo / Windows / Linux / Rooted Android
       sidecar compatibility.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v281_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v281_registered", False):
        return

    @cli_group.command("pq-reality-audit")
    @click.option(
        "--scenario",
        type=click.Choice(
            [
                "xray-v26.9.8-strict-pq",
                "dpi-2seg-reassembly-drop",
                "xray-v26.7.28-legacy-mixed",
            ]
        ),
        default="xray-v26.9.8-strict-pq",
    )
    @click.option("--sni", type=str, default="www.microsoft.com")
    @click.option(
        "--target-os",
        type=click.Choice(["windows", "linux", "android-root"]),
        default="linux",
    )
    def pq_reality_audit_cmd(scenario: str, sni: str, target_os: str) -> None:
        """Audit Post-Quantum X25519MLKEM768 REALITY ClientHello & sidecar compatibility."""
        from ..carriers.pq_reality_audit import audit_pq_reality_compatibility

        res = audit_pq_reality_compatibility(
            scenario=scenario,
            sni=sni,
            target_os=target_os,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v281_registered = True


__all__ = ["register_v281_commands"]
