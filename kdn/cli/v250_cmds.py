"""
Project KDN v2.50.0 — Modular CLI Commands (`kdn.cli.v250_cmds`)
================================================================

Registers 2 new CLI subcommands (bringing total CLI subcommands to 73):
  72. `kdn supervised-proxy` — Live Multi-Core Supervised Proxy Daemon & OS plans
  73. `kdn interop-check`    — Real-Binary Upstream Interop Harness
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

import click


def register_v250_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v250_registered", False):
        return

    @cli_group.command("supervised-proxy")
    @click.option("--mode", type=click.Choice(["live_test", "plan"]), default="live_test")
    @click.option("--payload-bytes", type=int, default=8192)
    @click.option("--target-os", type=click.Choice(["linux", "windows", "android-root"]), default="linux")
    @click.option("--listen-port", type=int, default=1080)
    def supervised_proxy_cmd(
        mode: str,
        payload_bytes: int,
        target_os: str,
        listen_port: int,
    ) -> None:
        """Run or plan the Multi-Core Supervised Proxy Daemon (SOCKS5 + HTTP CONNECT + SQLite WAL)."""
        from ..router.supervised_proxy_daemon import (
            build_supervised_daemon_os_plan,
            run_supervised_proxy_daemon_test,
        )

        if mode == "plan":
            res: Any = {
                "ok": True,
                "os_plan": build_supervised_daemon_os_plan(target_os=target_os, listen_port=listen_port),
            }
        else:
            res = asyncio.run(
                run_supervised_proxy_daemon_test(payload_bytes=payload_bytes, target_os=target_os)
            )
        click.echo(json.dumps(res, indent=2))

    @cli_group.command("interop-check")
    @click.option(
        "--cores",
        default="xray,sing-box,hysteria2,kdn-dns-fallback",
        help="Comma-separated list of cores to validate",
    )
    def interop_check_cmd(cores: str) -> None:
        """Validate real installed xray, sing-box, and hysteria binaries on the host."""
        from ..router.supervised_proxy_daemon import RealBinaryInteropHarness

        core_list = [c.strip() for c in cores.split(",") if c.strip()]
        res = RealBinaryInteropHarness().run(cores=core_list)
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v250_registered = True


__all__ = ["register_v250_commands"]
