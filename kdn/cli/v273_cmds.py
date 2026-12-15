"""
Project KDN v2.73.0 — Modular CLI Commands (`kdn.cli.v273_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 97):
  97. `kdn ech-dns-audit` — Offline ECH / DoH Type-65 & Encrypted DNS Racer
      Anti-Blocking Auditor covering RFC 9849 `0xfe0d` wire SNI blindness and
      AEAD tamper rejection, DoH/DoT/DoQ/Chinvat DPI trap races, SplitHTTP-ECH
      inner-SNI recovery, Iran/Russia censorship matrices, and cross-OS parity.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v273_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v273_registered", False):
        return

    @cli_group.command("ech-dns-audit")
    @click.option(
        "--inner-sni",
        type=str,
        default="blocked-news.org",
        help="Protected inner SNI hostname hidden inside ECH ClientHello",
    )
    @click.option(
        "--public-name",
        type=str,
        default="cloudflare-ech.com",
        help="Outer decoy SNI visible to DPI middleboxes",
    )
    @click.option(
        "--ech-scenario",
        type=click.Choice([
            "iran-dns-type65-stripped",
            "russia-tspu-ech-dropped",
            "doh-blocked-chinvat-rescue",
        ]),
        default="iran-dns-type65-stripped",
        help="ECH censorship scenario to evaluate",
    )
    @click.option(
        "--dns-scenario",
        type=click.Choice([
            "russia-aug2026-doh-dot-block",
            "iran-filternet-isp-selective",
        ]),
        default="russia-aug2026-doh-dot-block",
        help="Encrypted DNS Racer scenario to evaluate",
    )
    @click.option(
        "--target-os",
        type=click.Choice(["windows", "linux", "android-root"]),
        default="linux",
    )
    @click.option(
        "--payload-bytes",
        type=int,
        default=512,
        help="Loopback SplitHTTP-ECH payload size in bytes (64-4096)",
    )
    def ech_dns_audit_cmd(
        inner_sni: str,
        public_name: str,
        ech_scenario: str,
        dns_scenario: str,
        target_os: str,
        payload_bytes: int,
    ) -> None:
        """Audit RFC 9849 ECH, DoH Type-65 & Encrypted DNS Racer Anti-Blocking offline."""
        from ..evasion.ech_dns_auditor import audit_ech_dns_pipeline

        res = audit_ech_dns_pipeline(
            inner_sni=inner_sni,
            public_name=public_name,
            ech_scenario=ech_scenario,
            dns_scenario=dns_scenario,
            target_os=target_os,
            payload_bytes=payload_bytes,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v273_registered = True


__all__ = ["register_v273_commands"]
