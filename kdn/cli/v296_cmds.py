"""
Project KDN v2.96.0 — Modular CLI Commands (`kdn.cli.v296_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 120):
  120. `kdn trojan-cdn-audit` — Audit & harden Trojan-GFW, Trojan-Go
       WebSocket+CDN, and sing-box Trojan-Mux active-probe hygiene.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v296_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v296_registered", False):
        return

    @cli_group.command("trojan-cdn-audit")
    @click.option(
        "--scenario",
        type=click.Choice(
            [
                "trojan-gfw-fallback-alpn-hardening",
                "trojan-go-ws-cdn-shadowsocks-stealth",
                "singbox-trojan-h2mux-padding-blackout",
            ]
        ),
        default="trojan-gfw-fallback-alpn-hardening",
    )
    @click.option(
        "--target-os",
        type=click.Choice(["windows", "linux", "android-root"]),
        default="linux",
    )
    def trojan_cdn_audit_cmd(scenario: str, target_os: str) -> None:
        """Audit & harden Trojan-GFW / Trojan-Go & WebSocket-Mux CDN hygiene."""
        from ..carriers.trojan_cdn_auditor import verify_trojan_audit

        res = verify_trojan_audit(scenario=scenario, target_os=target_os)
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v296_registered = True


__all__ = ["register_v296_commands"]
