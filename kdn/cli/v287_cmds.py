"""
Project KDN v2.87.0 — Modular CLI Commands (`kdn.cli.v287_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 111):
  111. `kdn active-probe-audit` — Audit & harden ShadowTLS v3, Xray REALITY,
       and Tor WebTunnel active-probe & decoy-certificate resilience with live
       loopback gates and Windows/Linux/Rooted Android plans.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v287_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v287_registered", False):
        return

    @cli_group.command("active-probe-audit")
    @click.option(
        "--scenario",
        type=click.Choice(
            [
                "shadowtls-v3-strict-active-probe",
                "reality-dest-cert-and-shortid-probe",
                "webtunnel-nginx-http2-cve-hardening",
            ]
        ),
        default="shadowtls-v3-strict-active-probe",
    )
    @click.option(
        "--target-os",
        type=click.Choice(["windows", "linux", "android-root"]),
        default="linux",
    )
    def active_probe_audit_cmd(scenario: str, target_os: str) -> None:
        """Audit & harden ShadowTLS v3, REALITY & WebTunnel active-probe immunity."""
        from ..carriers.active_probe_auditor import verify_active_probe

        res = verify_active_probe(scenario=scenario, target_os=target_os)
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v287_registered = True


__all__ = ["register_v287_commands"]
