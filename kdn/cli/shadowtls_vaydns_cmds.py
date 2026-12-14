"""
Modular CLI Commands for ShadowTLS v3 and VayDNS v2 / NoizDNS + Soar
(`kdn.cli.shadowtls_vaydns_cmds`)
====================================================================

Registers 4 deterministic `--json` CLI subcommands (bringing KDN to 66 CLI
subcommands) without bloating `kdn/cli/main.py`:
  - `kdn shadowtls-v3`
  - `kdn shadowtls-failover-test`
  - `kdn vaydns-noiz`
  - `kdn vaydns-failover-test`
"""

from __future__ import annotations

import asyncio
from typing import Any

import click

from .main import _emit


def _normalize_platform(raw_os: str) -> str:
    norm = raw_os.lower().strip()
    return "android" if norm in ("android", "android-root") else norm


@click.command("shadowtls-v3")
@click.option(
    "--mode",
    type=click.Choice(["test", "synth"], case_sensitive=False),
    default="test",
    show_default=True,
)
@click.option(
    "--preset",
    type=click.Choice(
        ["strict-icloud-tls13", "iran-nin-microsoft-edge", "wildcard-cdn-flex"],
        case_sensitive=False,
    ),
    default="strict-icloud-tls13",
    show_default=True,
)
@click.option("--sni", default="gateway.icloud.com", show_default=True)
@click.option("--strict/--no-strict", default=True, show_default=True)
@click.option(
    "--wildcard-sni",
    type=click.Choice(["off", "authed", "all"], case_sensitive=False),
    default="off",
    show_default=True,
)
@click.option("--listen-port", type=int, default=8443, show_default=True)
@click.option(
    "--target-os",
    type=click.Choice(["windows", "linux", "android-root"], case_sensitive=False),
    default="linux",
    show_default=True,
)
@click.pass_context
def cmd_shadowtls_v3(
    ctx: click.Context,
    mode: str,
    preset: str,
    sni: str,
    strict: bool,
    wildcard_sni: str,
    listen_port: int,
    target_os: str,
) -> None:
    """Run KDN-ShadowTLS v3 live TLS 1.3 handshake-hijack test or synthesize sing-box 1.12+ bundle."""
    from ..carriers.shadowtls_v3 import (
        run_live_shadowtls_v3_test,
        synthesize_shadowtls_v3_bundle,
    )

    plat = _normalize_platform(target_os)
    if mode.lower() == "synth":
        res = synthesize_shadowtls_v3_bundle(
            preset=preset.lower(),
            sni=sni,
            platform=plat,
            wildcard_sni=wildcard_sni.lower(),
            strict_mode=strict,
            listen_port=listen_port,
        )
    else:
        res = asyncio.run(
            run_live_shadowtls_v3_test(
                preset=preset.lower(),
                sni=sni,
                strict_mode=strict,
                wildcard_sni=wildcard_sni.lower(),
                platform=plat,
            )
        )
    _emit(res, ctx.obj["json"], title=f"KDN ShadowTLS v3 ({mode.lower()})")


@click.command("shadowtls-failover-test")
@click.option(
    "--mode",
    type=click.Choice(["live_test", "failover_drill", "bandit_drill"], case_sensitive=False),
    default="live_test",
    show_default=True,
)
@click.option(
    "--primary-carrier",
    type=click.Choice(["fakehttp", "anytls"], case_sensitive=False),
    default="fakehttp",
    show_default=True,
)
@click.option(
    "--preset",
    type=click.Choice(
        ["strict-icloud-tls13", "iran-nin-microsoft-edge", "wildcard-cdn-flex"],
        case_sensitive=False,
    ),
    default="strict-icloud-tls13",
    show_default=True,
)
@click.option("--sni", default="gateway.icloud.com", show_default=True)
@click.option(
    "--target-os",
    type=click.Choice(["windows", "linux", "android-root"], case_sensitive=False),
    default="linux",
    show_default=True,
)
@click.pass_context
def cmd_shadowtls_failover_test(
    ctx: click.Context,
    mode: str,
    primary_carrier: str,
    preset: str,
    sni: str,
    target_os: str,
) -> None:
    """Run autonomous ShadowTLS v3 active-probe/TLS-downgrade failover verification."""
    m = mode.lower()
    raw_os = target_os.lower()
    plat = _normalize_platform(raw_os)
    if m == "failover_drill":
        from ..router.failover_daemon import run_failover_drill

        res = run_failover_drill(scenario="active-probe-tls-downgrade-escalation")
    elif m == "bandit_drill":
        from ..router.bandit_selector import run_live_bandit_simulation

        res = asyncio.run(
            run_live_bandit_simulation(
                scenario="active-probe-tls-downgrade-drift",
                target_os=raw_os,
            )
        )
    else:
        from ..router.shadowtls_failover import run_live_shadowtls_v3_failover_test

        res = asyncio.run(
            run_live_shadowtls_v3_failover_test(
                primary_carrier=primary_carrier.lower(),
                platform=plat,
                preset=preset.lower(),
                sni=sni,
            )
        )
    _emit(res, ctx.obj["json"], title=f"KDN ShadowTLS v3 Failover ({m})")


@click.command("vaydns-noiz")
@click.option(
    "--mode",
    type=click.Choice(["test", "synth"], case_sensitive=False),
    default="test",
    show_default=True,
)
@click.option(
    "--preset",
    type=click.Choice(
        ["iran-nin-survival", "noiz-max-stealth", "soar-tcp53-resilient"],
        case_sensitive=False,
    ),
    default="iran-nin-survival",
    show_default=True,
)
@click.option("--tunnel-domain", default="t.kdn.local", show_default=True)
@click.option("--resolver-ip", default="178.22.122.100", show_default=True)
@click.option("--port", type=int, default=53, show_default=True)
@click.option(
    "--target-os",
    type=click.Choice(["windows", "linux", "android-root"], case_sensitive=False),
    default="linux",
    show_default=True,
)
@click.pass_context
def cmd_vaydns_noiz(
    ctx: click.Context,
    mode: str,
    preset: str,
    tunnel_domain: str,
    resolver_ip: str,
    port: int,
    target_os: str,
) -> None:
    """Run KDN-VayDNS v2 / NoizDNS + Soar 9-RR live self-test or synthesize OS deployment bundle."""
    from ..carriers.vaydns_noiz import (
        run_live_vaydns_noiz_self_test,
        synthesize_vaydns_noiz_bundle,
    )

    plat = _normalize_platform(target_os)
    if mode.lower() == "synth":
        res = synthesize_vaydns_noiz_bundle(
            preset=preset.lower(),
            platform=plat,
            tunnel_domain=tunnel_domain,
            resolver_ip=resolver_ip,
            port=port,
        )
    else:
        res = asyncio.run(
            run_live_vaydns_noiz_self_test(
                preset=preset.lower(),
                platform=plat,
            )
        )
    _emit(res, ctx.obj["json"], title=f"KDN VayDNS v2 / NoizDNS ({mode.lower()})")


@click.command("vaydns-failover-test")
@click.option(
    "--mode",
    type=click.Choice(["live_test", "failover_drill", "bandit_drill"], case_sensitive=False),
    default="live_test",
    show_default=True,
)
@click.option(
    "--primary-carrier",
    type=click.Choice(["fakehttp", "dns-txt"], case_sensitive=False),
    default="fakehttp",
    show_default=True,
)
@click.option(
    "--preset",
    type=click.Choice(
        ["iran-nin-survival", "mci-udp53-blackout", "noiz-max-stealth"],
        case_sensitive=False,
    ),
    default="iran-nin-survival",
    show_default=True,
)
@click.option("--tunnel-domain", default="t.kdn.local", show_default=True)
@click.option("--inject-udp53-blackout/--no-udp53-blackout", default=True, show_default=True)
@click.option(
    "--target-os",
    type=click.Choice(["windows", "linux", "android-root"], case_sensitive=False),
    default="linux",
    show_default=True,
)
@click.pass_context
def cmd_vaydns_failover_test(
    ctx: click.Context,
    mode: str,
    primary_carrier: str,
    preset: str,
    tunnel_domain: str,
    inject_udp53_blackout: bool,
    target_os: str,
) -> None:
    """Run autonomous VayDNS v2 / NoizDNS + Soar DNS-only blackout failover verification."""
    m = mode.lower()
    raw_os = target_os.lower()
    if m == "failover_drill":
        from ..router.failover_daemon import run_failover_drill

        res = run_failover_drill(scenario="dns-only-rr-block-and-udp53-blackout")
    elif m == "bandit_drill":
        from ..router.bandit_selector import run_live_bandit_simulation

        res = asyncio.run(
            run_live_bandit_simulation(
                scenario="dns-only-rr-block-udp53-drift",
                target_os=raw_os,
            )
        )
    else:
        from ..router.vaydns_failover import run_live_vaydns_noiz_failover_test

        res = asyncio.run(
            run_live_vaydns_noiz_failover_test(
                primary_carrier=primary_carrier.lower(),
                platform=raw_os,
                preset=preset.lower(),
                tunnel_domain=tunnel_domain,
                inject_udp53_blackout=inject_udp53_blackout,
            )
        )
    _emit(res, ctx.obj["json"], title=f"KDN VayDNS v2 / NoizDNS Failover ({m})")


def register_shadowtls_vaydns_commands(cli_group: Any) -> None:
    """Idempotently attach ShadowTLS v3 and VayDNS v2 subcommands onto the root Click CLI."""
    for cmd in (
        cmd_shadowtls_v3,
        cmd_shadowtls_failover_test,
        cmd_vaydns_noiz,
        cmd_vaydns_failover_test,
    ):
        if cmd.name not in cli_group.commands:
            cli_group.add_command(cmd)
