"""
Project KDN v4.3.0 — Modular CLI Commands (`kdn.cli.v430_cmds`)
===============================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 137):
  137. `kdn v430-multiturn-ledger-bundle` — Run bounded multi-turn local-LLM
       recovery loop, export Ed25519-signed drill-ledger snapshot `.zip`, and
       verify cross-host fleet diff.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v430_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v430_registered", False):
        return

    @cli_group.command("v430-multiturn-ledger-bundle")
    @click.option(
        "--backend",
        type=click.Choice(["ollama", "vllm", "llamacpp"]),
        default="ollama",
    )
    @click.option("--model", type=str, default=None)
    @click.option("--endpoint", type=str, default=None)
    @click.option(
        "--scenario",
        type=click.Choice(
            [
                "iran-phased-nin-blackout-drill",
                "russia-tspu-pq-dpi-drill",
                "cellular-udp-throttle-sni-lockdown-drill",
                "total-rf-airgap-mesh-drill",
            ]
        ),
        default="iran-phased-nin-blackout-drill",
    )
    @click.option(
        "--target-os",
        type=click.Choice(["windows", "linux", "android-root"]),
        default="linux",
    )
    @click.option("--max-turns", type=int, default=4)
    @click.option("--max-tool-calls", type=int, default=8)
    @click.option("--live-probe", is_flag=True, default=False)
    @click.option("--allow-lan", is_flag=True, default=False)
    @click.option("--host-id", type=str, default="kdn-node-primary")
    @click.option("--peer-host-id", type=str, default="kdn-node-canary")
    @click.option("--ledger-path", type=str, default=":memory:")
    def v430_multiturn_ledger_bundle_cmd(
        backend: str,
        model: str | None,
        endpoint: str | None,
        scenario: str,
        target_os: str,
        max_turns: int,
        max_tool_calls: int,
        live_probe: bool,
        allow_lan: bool,
        host_id: str,
        peer_host_id: str,
        ledger_path: str,
    ) -> None:
        """Run v4.3.0 multi-turn local-LLM recovery loop & Ed25519 ledger fleet-diff bundle."""
        from ..mcp.v430_multiturn_ledger_bundle import run_v430_multiturn_ledger_bundle

        res = run_v430_multiturn_ledger_bundle(
            backend=backend,
            model=model,
            endpoint=endpoint,
            scenario=scenario,
            target_os=target_os,
            max_turns=max_turns,
            max_tool_calls=max_tool_calls,
            live_probe=live_probe,
            allow_lan=allow_lan,
            host_id=host_id,
            peer_host_id=peer_host_id,
            ledger_path=ledger_path,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v430_registered = True


__all__ = ["register_v430_commands"]
