"""
Project KDN v2.74.0 — Modular CLI Commands (`kdn.cli.v274_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 98):
  98. `kdn nextgen-carrier-audit` — Offline Next-Gen Covert Carrier Suite
      Auditor covering ShadowTLS v3, AnyTLS, XHTTP v2 Dual-Path, VayDNS v2 /
      NoizDNS + Soar, and Windows/Linux/Rooted Android/Xray/sing-box parity.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v274_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v274_registered", False):
        return

    @cli_group.command("nextgen-carrier-audit")
    @click.option(
        "--target-os",
        type=click.Choice(["windows", "linux", "android-root"]),
        default="linux",
    )
    @click.option(
        "--shadowtls-preset",
        type=str,
        default="strict-icloud-tls13",
        help="ShadowTLS v3 preset to audit",
    )
    @click.option(
        "--anytls-preset",
        type=click.Choice(["default", "aggressive-iran-dpi", "low-overhead-mobile"]),
        default="default",
        help="AnyTLS padding preset to audit",
    )
    @click.option(
        "--xhttp-preset",
        type=str,
        default="cdn-asymmetric-iran",
        help="XHTTP v2 Dual-Path preset to audit",
    )
    @click.option(
        "--vaydns-preset",
        type=str,
        default="iran-nin-survival",
        help="VayDNS v2 / NoizDNS + Soar preset to audit",
    )
    @click.option(
        "--payload-bytes",
        type=int,
        default=512,
        help="Loopback XHTTP dual-path payload size in bytes (128-4096)",
    )
    def nextgen_carrier_audit_cmd(
        target_os: str,
        shadowtls_preset: str,
        anytls_preset: str,
        xhttp_preset: str,
        vaydns_preset: str,
        payload_bytes: int,
    ) -> None:
        """Audit ShadowTLS v3, AnyTLS, XHTTP Dual-Path & VayDNS/NoizDNS+Soar offline."""
        from ..carriers.nextgen_carrier_auditor import audit_nextgen_carriers

        res = audit_nextgen_carriers(
            target_os=target_os,
            shadowtls_preset=shadowtls_preset,
            anytls_preset=anytls_preset,
            xhttp_preset=xhttp_preset,
            vaydns_preset=vaydns_preset,
            payload_bytes=payload_bytes,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v274_registered = True


__all__ = ["register_v274_commands"]
