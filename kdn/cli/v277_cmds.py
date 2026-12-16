"""
Project KDN v2.77.0 — Modular CLI Commands (`kdn.cli.v277_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 101):
  101. `kdn mesh-crypto-audit` — Offline Off-Grid DTN Mesh, Store-and-Forward
       Spool & Zero-Fingerprint Crypto Handshake Auditor covering Noise_NK+PSK
       AEAD & ReplayWindow, PSK hardening & ClientAuthRegistry revocation,
       encrypted DTN mule spooling, authenticated UDP mesh beacon discovery,
       and Windows/Linux/Rooted Android off-grid readiness parity.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v277_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v277_registered", False):
        return

    @cli_group.command("mesh-crypto-audit")
    @click.option(
        "--target-os",
        type=click.Choice(["windows", "linux", "android-root"]),
        default="linux",
    )
    @click.option(
        "--mesh-transport",
        type=click.Choice(["udp-lan-beacon", "wifi-direct-p2p", "adb-usb-bridge"]),
        default="udp-lan-beacon",
    )
    @click.option("--bundle-count", type=int, default=3)
    @click.option("--payload-bytes", type=int, default=512)
    @click.option("--replay-window-size", type=int, default=64)
    @click.option("--psk-label", type=str, default="kdn-audit-ephemeral-psk-v277")
    def mesh_crypto_audit_cmd(
        target_os: str,
        mesh_transport: str,
        bundle_count: int,
        payload_bytes: int,
        replay_window_size: int,
        psk_label: str,
    ) -> None:
        """Audit off-grid DTN mesh spool, UDP beacon discovery & Noise_NK+PSK crypto offline."""
        from ..carriers.mesh_crypto_auditor import audit_mesh_crypto_suite

        res = audit_mesh_crypto_suite(
            target_os=target_os,
            mesh_transport=mesh_transport,
            bundle_count=bundle_count,
            payload_bytes=payload_bytes,
            replay_window_size=replay_window_size,
            psk_label=psk_label,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v277_registered = True


__all__ = ["register_v277_commands"]
