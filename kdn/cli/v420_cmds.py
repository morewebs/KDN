"""
Project KDN v4.2.0 — Modular CLI Commands (`kdn.cli.v420_cmds`)
===============================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 136):
  136. `kdn v420-live-llm-sse-ledger` — Run Live Ollama / vLLM HTTP endpoint
       adapter with loopback SSRF guard, MCP 2026-07-28 SSE progress stream,
       and persistent WAL-mode hash-chained SQLite drill ledger.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v420_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v420_registered", False):
        return

    @cli_group.command("v420-live-llm-sse-ledger")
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
    @click.option("--live-probe", is_flag=True, default=False)
    @click.option("--allow-lan", is_flag=True, default=False)
    @click.option("--ledger-path", type=str, default=":memory:")
    def v420_live_llm_sse_ledger_cmd(
        backend: str,
        model: str | None,
        endpoint: str | None,
        scenario: str,
        target_os: str,
        live_probe: bool,
        allow_lan: bool,
        ledger_path: str,
    ) -> None:
        """Run v4.2.0 Live Local-LLM adapter, MCP SSE progress & SQLite drill ledger."""
        from ..mcp.v420_live_llm_sse_ledger import run_v420_live_llm_sse_ledger

        res = run_v420_live_llm_sse_ledger(
            backend=backend,
            model=model,
            endpoint=endpoint,
            scenario=scenario,
            target_os=target_os,
            live_probe=live_probe,
            allow_lan=allow_lan,
            ledger_path=ledger_path,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v420_registered = True


__all__ = ["register_v420_commands"]
