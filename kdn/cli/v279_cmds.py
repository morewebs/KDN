"""
Project KDN v2.79.0 — Modular CLI Commands (`kdn.cli.v279_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 103):
  103. `kdn export-readiness-bundle` — Export or offline-verify an HMAC-SHA256-
       signed Pre-Blackout Deployment Bundle `.zip` with `ATTESTATION.json`.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Optional

import click


def register_v279_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v279_registered", False):
        return

    @cli_group.command("export-readiness-bundle")
    @click.option(
        "--target-os",
        type=click.Choice(["windows", "linux", "android-root"]),
        default="linux",
    )
    @click.option("--out-zip", type=str, default=None, help="Optional output path to write the signed .zip bundle.")
    @click.option("--verify-zip", type=str, default=None, help="Verify an existing signed readiness .zip bundle offline.")
    @click.option("--signing-key", type=str, default="kdn-v279-default-attestation-key")
    @click.option("--block-dot-853/--allow-dot-853", default=True)
    @click.option("--block-webrtc-stun/--allow-webrtc-stun", default=True)
    @click.option("--require-go/--allow-non-go", default=False)
    def export_readiness_bundle_cmd(
        target_os: str,
        out_zip: Optional[str],
        verify_zip: Optional[str],
        signing_key: str,
        block_dot_853: bool,
        block_webrtc_stun: bool,
        require_go: bool,
    ) -> None:
        """Export or verify a signed Pre-Blackout Deployment Bundle (.zip)."""
        from ..probe.readiness_bundle_exporter import (
            export_readiness_bundle,
            verify_readiness_bundle,
        )

        if verify_zip:
            zip_bytes = Path(verify_zip).read_bytes()
            res = verify_readiness_bundle(
                zip_bytes,
                signing_key=signing_key,
                require_go_verdict=require_go,
            )
            click.echo(json.dumps(res, indent=2))
            return

        res = export_readiness_bundle(
            target_os=target_os,
            signing_key=signing_key,
            block_dot_853=block_dot_853,
            block_webrtc_stun=block_webrtc_stun,
            require_go_verdict=require_go,
            output_zip_path=out_zip,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v279_registered = True


__all__ = ["register_v279_commands"]
