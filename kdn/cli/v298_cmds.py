"""
Project KDN v2.98.0 — Modular CLI Commands (`kdn.cli.v298_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 122):
  122. `kdn enterprise-tls-vpn-audit` — Audit & harden OpenConnect (`ocserv`),
       SoftEther HTTPS-443, and SSTP TLS 1.3 camouflage hygiene.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v298_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v298_registered", False):
        return

    @cli_group.command("enterprise-tls-vpn-audit")
    @click.option(
        "--scenario",
        type=click.Choice(
            [
                "ocserv-camouflage-dtls-tcp-fallback",
                "softether-https-443-active-probe-hardening",
                "sstp-port443-tls13-meltdown-hardening",
            ]
        ),
        default="ocserv-camouflage-dtls-tcp-fallback",
    )
    @click.option(
        "--target-os",
        type=click.Choice(["windows", "linux", "android-root"]),
        default="linux",
    )
    def enterprise_tls_vpn_audit_cmd(scenario: str, target_os: str) -> None:
        """Audit & harden OpenConnect (ocserv), SoftEther, and SSTP TLS camouflage."""
        from ..carriers.enterprise_tls_vpn_auditor import verify_enterprise_tls_vpn_audit

        res = verify_enterprise_tls_vpn_audit(scenario=scenario, target_os=target_os)
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v298_registered = True


__all__ = ["register_v298_commands"]
