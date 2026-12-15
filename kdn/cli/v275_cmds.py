"""
Project KDN v2.75.0 — Modular CLI Commands (`kdn.cli.v275_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 99):
  99. `kdn dpi-recon-audit` — Offline Active DPI Recon, `blockcheck` Desync &
      Multi-CDN Edge Hygiene Auditor covering PCAP-free DPI classification,
      `blockcheck` desync winner ranking, Multi-CDN stall-resistant edge
      filtering, OONI per-ASN drift correlation, and 3-OS rule parity.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v275_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v275_registered", False):
        return

    @cli_group.command("dpi-recon-audit")
    @click.option(
        "--target-os",
        type=click.Choice(["windows", "linux", "android-root"]),
        default="linux",
    )
    @click.option("--asn", type=str, default="AS197207", help="Target ASN context")
    @click.option(
        "--dpi-scenario",
        type=click.Choice([
            "mci-rst-injection",
            "irancell-tls-frag-block",
            "filternet-graylist-throttle",
            "tci-dns-http-sinkhole",
            "nin-protocol-whitelist",
            "open-unfiltered",
        ]),
        default="mci-rst-injection",
    )
    @click.option(
        "--blockcheck-scenario",
        type=click.Choice([
            "stateless-sni-dpi",
            "stateful-reassembly-dpi",
            "mci-rst-hop-sensitive",
            "http-host-blockpage",
            "quic-initial-dpi",
            "open-unfiltered",
        ]),
        default="stateful-reassembly-dpi",
    )
    @click.option(
        "--cdn-scenario",
        type=click.Choice([
            "iran-nov2026-cf-throttle",
            "mixed-cloudflare-clean",
            "asiatech-cf-timeout",
            "multi-cdn-healthy",
            "total-cdn-blackout",
        ]),
        default="iran-nov2026-cf-throttle",
    )
    @click.option("--ooni-scenario", type=str, default="iran-multi-asn")
    @click.option("--target-sni", type=str, default="blocked.example.com")
    @click.option("--cdn-sni", type=str, default="speed.cloudflare.com")
    def dpi_recon_audit_cmd(
        target_os: str,
        asn: str,
        dpi_scenario: str,
        blockcheck_scenario: str,
        cdn_scenario: str,
        ooni_scenario: str,
        target_sni: str,
        cdn_sni: str,
    ) -> None:
        """Audit DPI classifier, blockcheck desync, Multi-CDN hygiene & OONI correlation offline."""
        from ..probe.dpi_recon_auditor import audit_dpi_recon_pipeline

        res = audit_dpi_recon_pipeline(
            target_os=target_os,
            asn=asn,
            dpi_scenario=dpi_scenario,
            blockcheck_scenario=blockcheck_scenario,
            cdn_scenario=cdn_scenario,
            ooni_scenario=ooni_scenario,
            target_sni=target_sni,
            cdn_sni=cdn_sni,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v275_registered = True


__all__ = ["register_v275_commands"]
