"""
Project KDN v2.66.0 — Modular CLI Commands (`kdn.cli.v266_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 90):
  90. `kdn sidecar-audit` — Validate synthesized Xray-core (`REALITY`+`XHTTP`),
      sing-box (`VLESS`+`REALITY`+`uTLS`), and AmneziaWG 2.0/3.1 (`awg0.conf`)
      configs offline for schema correctness, sinkhole hygiene, and parity.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v266_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v266_registered", False):
        return

    @cli_group.command("sidecar-audit")
    @click.option("--sni", type=str, default="www.microsoft.com", help="Donor SNI hostname for REALITY synthesis")
    @click.option("--server-host", type=str, default="203.0.113.10", help="Server IP/host for parity check")
    @click.option("--server-port", type=int, default=443, help="Server TCP/UDP port")
    @click.option("--awg-version", type=click.Choice(["awg-2.0", "awg-3.1"]), default="awg-3.1")
    @click.option(
        "--cps-preset",
        type=click.Choice(["quic_initial", "dns_reply", "sip_invite", "stun_binding", "dtls_hello"]),
        default="quic_initial",
    )
    @click.option("--target-os", type=click.Choice(["windows", "linux", "android-root"]), default="linux")
    def sidecar_audit_cmd(
        sni: str,
        server_host: str,
        server_port: int,
        awg_version: str,
        cps_preset: str,
        target_os: str,
    ) -> None:
        """Audit Xray-core, sing-box & AmneziaWG sidecar configs & cross-core parity."""
        from ..carriers.sidecar_auditor import audit_sidecar_parity_suite

        res = audit_sidecar_parity_suite(
            sni=sni,
            server_host=server_host,
            server_port=server_port,
            awg_version=awg_version,
            cps_preset=cps_preset,
            target_os=target_os,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v266_registered = True


__all__ = ["register_v266_commands"]
