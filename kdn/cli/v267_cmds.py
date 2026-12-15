"""
Project KDN v2.67.0 — Modular CLI Commands (`kdn.cli.v267_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 91):
  91. `kdn android-module-audit` — Package and audit a flashable Magisk/KernelSU
      `.zip` module offline for ZIP integrity, `netd` fwmark bypass, per-UID
      TPROXY loop exclusion, and sinkhole hygiene.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v267_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v267_registered", False):
        return

    @cli_group.command("android-module-audit")
    @click.option("--kdn-uid", type=int, default=10250, help="KDN app UID to exclude from TPROXY")
    @click.option("--tproxy-port", type=int, default=12345, help="Local TPROXY port")
    @click.option("--dns-port", type=int, default=5353, help="Local DNS redirect port")
    @click.option("--fwmark", type=str, default="0x2000", help="32-bit netd fwmark")
    @click.option("--route-table", type=int, default=200, help="Policy routing table ID")
    @click.option("--hotspot-iface", type=str, default="wlan1", help="Hotspot gateway interface")
    @click.option("--normalize-ttl", type=int, default=64, help="Outbound TTL normalization value")
    @click.option("--target-os", type=click.Choice(["windows", "linux", "android-root"]), default="android-root")
    def android_module_audit_cmd(
        kdn_uid: int,
        tproxy_port: int,
        dns_port: int,
        fwmark: str,
        route_table: int,
        hotspot_iface: str,
        normalize_ttl: int,
        target_os: str,
    ) -> None:
        """Audit Rooted Android Magisk/KernelSU module ZIP & netd/TPROXY policy."""
        from ..platforms.android_module_auditor import audit_android_module_suite

        res = audit_android_module_suite(
            kdn_uid=kdn_uid,
            tproxy_port=tproxy_port,
            dns_port=dns_port,
            fwmark=fwmark,
            route_table=route_table,
            hotspot_iface=hotspot_iface,
            normalize_ttl=normalize_ttl,
            target_os=target_os,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v267_registered = True


__all__ = ["register_v267_commands"]
