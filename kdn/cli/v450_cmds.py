"""
Project KDN v4.5.0 — Modular CLI Commands (`kdn.cli.v450_cmds`)
===============================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 139):
  139. `kdn v450-fleet-ledger-store` — Run persistent cross-host Ed25519 fleet
       ledger SQLite storage, longitudinal per-ASN / per-OS drift detection,
       signed bundle verification, and MCP 2026-07-28 SSE remediation.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v450_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v450_registered", False):
        return

    @cli_group.command("v450-fleet-ledger-store")
    @click.option(
        "--backend",
        type=click.Choice(["ollama", "vllm", "llamacpp"]),
        default="ollama",
    )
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
    @click.option("--rounds", type=int, default=3)
    @click.option("--ledger-path", type=str, default=":memory:")
    @click.option("--simulate-asn-drift/--no-asn-drift", default=True)
    @click.option("--include-rogue-node/--no-rogue-node", default=True)
    @click.option("--auto-remediate/--no-auto-remediate", default=True)
    def v450_fleet_ledger_store_cmd(
        backend: str,
        scenario: str,
        rounds: int,
        ledger_path: str,
        simulate_asn_drift: bool,
        include_rogue_node: bool,
        auto_remediate: bool,
    ) -> None:
        """Run v4.5.0 persistent fleet ledger SQLite store, drift detector & MCP SSE remediation."""
        from ..mcp.v450_fleet_ledger_store_sse import run_v450_fleet_ledger_store

        res = run_v450_fleet_ledger_store(
            backend=backend,
            scenario=scenario,
            rounds=rounds,
            ledger_path=ledger_path,
            simulate_asn_drift=simulate_asn_drift,
            include_rogue_node=include_rogue_node,
            auto_remediate=auto_remediate,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v450_registered = True


__all__ = ["register_v450_commands"]
