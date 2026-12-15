"""
Project KDN v2.65.0 — Modular CLI Commands (`kdn.cli.v265_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 89):
  89. `kdn agent-bench` — Audit all registered KDN MCP tool schemas (OpenAI/vLLM
      & Ollama parity) and benchmark offline multi-regime blackout agent
      tool-call routing and fallback safety.
"""

from __future__ import annotations

import json
from typing import Any, Optional

import click


def register_v265_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v265_registered", False):
        return

    @cli_group.command("agent-bench")
    @click.option(
        "--format",
        "protocol_format",
        type=click.Choice(["openai", "ollama", "both"]),
        default="both",
        help="Tool-call wire format to benchmark (OpenAI JSON-string args, Ollama dict args, or both)",
    )
    @click.option(
        "--scenarios",
        type=str,
        default=None,
        help="Optional comma-separated subset of scenario IDs to run",
    )
    @click.option(
        "--target-os",
        type=click.Choice(["windows", "linux", "android-root"]),
        default="linux",
        help="Target OS for agent workflow command plan",
    )
    def agent_bench_cmd(
        protocol_format: str,
        scenarios: Optional[str],
        target_os: str,
    ) -> None:
        """Audit MCP tool schemas & benchmark offline Local AI blackout agent routing."""
        from ..mcp.agent_bench import run_agent_triage_benchmark_sync

        scenario_ids = [s.strip() for s in scenarios.split(",") if s.strip()] if scenarios else None
        res = run_agent_triage_benchmark_sync(
            protocol_format=protocol_format,
            scenario_ids=scenario_ids,
            target_os=target_os,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v265_registered = True


__all__ = ["register_v265_commands"]
