"""
Project KDN v4.1.0 — Modular CLI Commands (`kdn.cli.v410_cmds`)
===============================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 135):
  135. `kdn v410-discovery-llm-eval` — Generate /.well-known/mcp.json &
       SEP-2127 discovery manifests, audit Ollama/vLLM tool schemas, run a
       multi-step JSON-RPC 2.0 tool-call loopback eval, and diff signed
       HMAC-SHA256 v4.0.0 blackout drill transcripts.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v410_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v410_registered", False):
        return

    @cli_group.command("v410-discovery-llm-eval")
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
    @click.option(
        "--target-os",
        type=click.Choice(["windows", "linux", "android-root"]),
        default="linux",
    )
    @click.option("--base-url", type=str, default=None)
    def v410_discovery_llm_eval_cmd(
        backend: str,
        scenario: str,
        target_os: str,
        base_url: str | None,
    ) -> None:
        """Run v4.1.0 MCP discovery, Local-LLM loopback eval & signed drill diff."""
        from ..mcp.v410_discovery_llm_eval import run_v410_discovery_llm_eval

        res = run_v410_discovery_llm_eval(
            backend=backend,
            scenario=scenario,
            target_os=target_os,
            base_url=base_url,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v410_registered = True


__all__ = ["register_v410_commands"]
