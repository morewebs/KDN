"""
Project KDN v2.51.0 — Modular CLI Commands (`kdn.cli.v251_cmds`)
================================================================

Registers 2 new CLI subcommands (bringing total CLI subcommands to 75):
  74. `kdn core-bridge`       — Real-Core Subprocess Bridge & SOCKS5 Chainer
  75. `kdn bandit-drift-eval` — 4-Phase Non-Stationary Censor Drift Benchmark
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

import click


def register_v251_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v251_registered", False):
        return

    @cli_group.command("core-bridge")
    @click.option("--mode", type=click.Choice(["live_test", "plan"]), default="live_test")
    @click.option("--payload-bytes", type=int, default=8192)
    @click.option("--target-os", type=click.Choice(["linux", "windows", "android-root"]), default="linux")
    @click.option("--listen-port", type=int, default=1080)
    def core_bridge_cmd(
        mode: str,
        payload_bytes: int,
        target_os: str,
        listen_port: int,
    ) -> None:
        """Run or plan the Real-Core Subprocess Bridge (upstream SOCKS5 chaining + crash failover)."""
        from ..router.core_process_bridge import (
            build_core_bridge_os_plan,
            run_core_process_bridge_test,
        )

        if mode == "plan":
            res: Any = {
                "ok": True,
                "os_plan": build_core_bridge_os_plan(target_os=target_os, listen_port=listen_port),
            }
        else:
            res = asyncio.run(
                run_core_process_bridge_test(payload_bytes=payload_bytes, target_os=target_os)
            )
        click.echo(json.dumps(res, indent=2))

    @cli_group.command("bandit-drift-eval")
    @click.option("--steps-per-phase", type=int, default=50)
    @click.option("--gamma", type=float, default=0.92)
    @click.option("--epsilon", type=float, default=0.10)
    @click.option("--seed", type=int, default=2026)
    def bandit_drift_eval_cmd(
        steps_per_phase: int,
        gamma: float,
        epsilon: float,
        seed: int,
    ) -> None:
        """Run the controlled 4-phase non-stationary censor drift & 6-policy baseline benchmark."""
        from ..probe.bandit_drift_eval import run_bandit_drift_eval

        res = run_bandit_drift_eval(
            steps_per_phase=steps_per_phase,
            gamma=gamma,
            epsilon=epsilon,
            seed=seed,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v251_registered = True


__all__ = ["register_v251_commands"]
