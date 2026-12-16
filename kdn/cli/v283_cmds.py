"""
Project KDN v2.83.0 — Modular CLI Commands (`kdn.cli.v283_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 107):
  107. `kdn finalmask-audit` — Audit Xray-core v26.10.31+ & Hiddify sing-box
       v5+ `finalmask` UDP/TCP header obfuscation chains, run live loopback
       Iran DPI protocol-whitelist gates, and synthesize 3-OS deployment plans.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v283_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v283_registered", False):
        return

    @cli_group.command("finalmask-audit")
    @click.option(
        "--scenario",
        type=click.Choice(
            [
                "iran-udp-whitelist-mkcp-dns",
                "iran-mci-mirage-tcp-sni",
                "iran-ip-block-xdns-udphop",
            ]
        ),
        default="iran-udp-whitelist-mkcp-dns",
    )
    @click.option("--sni", type=str, default="www.microsoft.com")
    @click.option("--dns-cover-domain", type=str, default="cdn.aparat.com")
    @click.option(
        "--target-os",
        type=click.Choice(["windows", "linux", "android-root"]),
        default="linux",
    )
    def finalmask_audit_cmd(
        scenario: str,
        sni: str,
        dns_cover_domain: str,
        target_os: str,
    ) -> None:
        """Audit Xray-core FinalMask UDP/TCP obfuscation & Iran DPI protocol-whitelist gate."""
        from ..carriers.finalmask_auditor import verify_finalmask_chain

        res = verify_finalmask_chain(
            scenario=scenario,
            sni=sni,
            target_os=target_os,
            dns_cover_domain=dns_cover_domain,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v283_registered = True


__all__ = ["register_v283_commands"]
