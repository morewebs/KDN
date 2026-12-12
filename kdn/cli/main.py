"""KDN Agent-Drivable CLI (`kdn.cli.main`)."""

from __future__ import annotations

import asyncio
import json
import sys
from typing import Optional, Tuple

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from kdn import __version__
from kdn.apps import HTTPConnectProxyServer, KDNExitDispatcher, SOCKS5ProxyServer
from kdn.carriers import (
    DNSCarrierClient,
    DNSCarrierConfig,
    DNSCarrierServer,
    DNSResolverScanner,
    FakeHTTPCarrierClient,
    FakeHTTPCarrierServer,
    FakeHTTPConfig,
    SplitHTTPCarrierClient,
    SplitHTTPCarrierServer,
    SplitHTTPConfig,
    encode_qname,
)
from kdn.crypto import KeyPair
from kdn.evasion import TLSFragmenter
from kdn.mcp.server import KDNMCPServer, _build_synthetic_client_hello
from kdn.platforms import detect_host_environment
from kdn.probe import BlackoutAutopsyProbe
from kdn.router import MultiRouteBonder


console = Console()


def _emit(data: dict, as_json: bool, title: str = "KDN") -> None:
    if as_json:
        click.echo(json.dumps(data, indent=2))
    else:
        console.print(Panel.fit(json.dumps(data, indent=2), title=f"[bold cyan]{title}[/bold cyan]"))


@click.group()
@click.version_option(__version__, prog_name="kdn")
@click.option("--json", "as_json", is_flag=True, help="Emit pure machine-readable JSON for Local AI agents.")
@click.pass_context
def cli(ctx: click.Context, as_json: bool) -> None:
    """Project KDN — Extreme Low-Level Blackout Bypass, Covert Multi-Route & Mesh Engine."""
    ctx.ensure_object(dict)
    ctx.obj["json"] = as_json


@cli.command("env")
@click.pass_context
def cmd_env(ctx: click.Context) -> None:
    """Inspect OS, Android root (Magisk/KernelSU), and kernel networking binaries."""
    _emit(detect_host_environment(), ctx.obj["json"], title="KDN Host Environment")


@cli.command("keygen")
@click.option("--seed", default=None, help="Optional deterministic seed phrase for X25519 keypair.")
@click.pass_context
def cmd_keygen(ctx: click.Context, seed: Optional[str]) -> None:
    """Generate an X25519 keypair for a KDN Exit Server or Mesh Node."""
    kp = KeyPair.from_seed(seed) if seed else KeyPair.generate()
    _emit(
        {"public_key_hex": kp.public_hex, "private_key_hex": kp.private_hex, "deterministic": bool(seed)},
        ctx.obj["json"],
        title="KDN X25519 KeyPair",
    )


@cli.command("probe")
@click.option("--timeout", default=2.0, type=float)
@click.option("--simulate", type=click.Choice(["nin-blackout", "dns-only", "dpi-sni", "total-cut", "open"]), default=None)
@click.pass_context
def cmd_probe(ctx: click.Context, timeout: float, simulate: Optional[str]) -> None:
    """Run the Blackout Autopsy Probe and synthesize an optimal bypass plan."""
    res = asyncio.run(BlackoutAutopsyProbe.run(timeout=timeout, offline_simulation=simulate))
    _emit(res, ctx.obj["json"], title=f"Blackout Autopsy — Regime: {res['regime']}")


@cli.command("dns-scan")
@click.option("--tunnel-domain", default=None)
@click.option("--resolver", "resolvers", multiple=True)
@click.option("--timeout", default=1.5, type=float)
@click.pass_context
def cmd_dns_scan(ctx: click.Context, tunnel_domain: Optional[str], resolvers: Tuple[str, ...], timeout: float) -> None:
    """Scan recursive DNS resolvers for VayDNS/DNSTT multi-resolver striping."""
    cands = (
        [(r.rsplit(":", 1)[0], int(r.rsplit(":", 1)[1])) if ":" in r else (r, 53) for r in resolvers]
        if resolvers
        else DNSResolverScanner.IRAN_DEFAULT_CANDIDATES
    )
    results = asyncio.run(DNSResolverScanner.scan(cands, tunnel_domain=tunnel_domain, timeout=timeout))
    if ctx.obj["json"]:
        click.echo(json.dumps({"tested": len(results), "results": results}, indent=2))
        return
    tbl = Table(title="KDN Recursive DNS Resolver Pool Scan")
    tbl.add_column("Resolver", style="cyan")
    tbl.add_column("Alive")
    tbl.add_column("Delegated")
    tbl.add_column("TXT OK")
    tbl.add_column("RTT (ms)", justify="right")
    for r in results:
        tbl.add_row(
            f"{r['ip']}:{r['port']}",
            "[green]YES[/green]" if r["alive"] else "[red]NO[/red]",
            "[green]YES[/green]" if r["tunnel_delegated"] else "-",
            "[green]YES[/green]" if r["txt_ok"] else "-",
            str(r["rtt_ms"] or "-"),
        )
    console.print(tbl)


@cli.command("craft-tls")
@click.option("--sni", default="cloudflare.com")
@click.option("--strategy", type=click.Choice(["sni-split", "tls-record-split", "random-chunks"]), default="sni-split")
@click.option("--min-len", default=4, type=int)
@click.option("--max-len", default=20, type=int)
@click.pass_context
def cmd_craft_tls(ctx: click.Context, sni: str, strategy: str, min_len: int, max_len: int) -> None:
    """Preview TLS ClientHello SNI byte-boundary or TLS-record fragmentation plan."""
    ch = _build_synthetic_client_hello(sni)
    plan = TLSFragmenter(strategy=strategy, min_len=min_len, max_len=max_len).plan_fragments(ch)
    _emit(
        {
            "sni_detected": plan.sni_detected,
            "strategy": plan.strategy,
            "original_bytes": len(ch),
            "fragment_count": len(plan.chunks),
            "chunk_sizes": [len(c) for c in plan.chunks],
            "delays_ms": plan.delays_ms,
        },
        ctx.obj["json"],
        title="KDN TLS ClientHello Fragment Plan",
    )


@cli.command("craft-dns")
@click.option("--payload", required=True)
@click.option("--domain", default="t.kdn.local")
@click.pass_context
def cmd_craft_dns(ctx: click.Context, payload: str, domain: str) -> None:
    """Encode payload into a cache-busted VayDNS/DNSTT QNAME and check 101B clamp."""
    qname = encode_qname(payload.encode("utf-8"), domain, msg_type="d")
    _emit(
        {"qname": qname, "wire_length": len(qname) + 2, "within_vaydns_101b_clamp": (len(qname) + 2) <= 101},
        ctx.obj["json"],
        title="KDN DNS QNAME Encoder",
    )


@cli.command("os-hook")
@click.option("--os", "target_os", type=click.Choice(["linux", "windows", "android-root"]), required=True)
@click.option(
    "--op",
    type=click.Choice([
        "tproxy", "chinvat", "mss_ttl",
        "win_proxy", "windivert", "win_nrpt",
        "android_uid_tproxy", "android_hotspot_gateway", "android_wifi_p2p_adb",
    ]),
    required=True,
)
@click.option("--apply", "do_apply", is_flag=True)
@click.pass_context
def cmd_os_hook(ctx: click.Context, target_os: str, op: str, do_apply: bool) -> None:
    """Generate or apply Linux, Windows, or Rooted Android kernel networking hooks."""
    res = asyncio.run(
        KDNMCPServer().dispatch_tool(
            "kdn_os_hook_plan",
            {"target_os": target_os, "operation": op, "dry_run": not do_apply},
        )
    )
    _emit(res, ctx.obj["json"], title=f"OS Hook Plan ({target_os} / {op})")


@cli.command("server")
@click.option("--carrier", type=click.Choice(["fakehttp", "dns", "splithttp"]), default="fakehttp")
@click.option("--host", default="0.0.0.0")
@click.option("--port", default=8080, type=int)
@click.option("--seed", default="kdn-demo-server")
@click.option("--tunnel-domain", default="t.kdn.local")
@click.option("--allow-ssh-exec", is_flag=True)
def cmd_server(carrier: str, host: str, port: int, seed: str, tunnel_domain: str, allow_ssh_exec: bool) -> None:
    """Start a KDN Exit Server (FakeHTTP, Multi-Resolver DNS, or SplitHTTP)."""
    kp = KeyPair.from_seed(seed)
    dispatcher = KDNExitDispatcher(allow_tcp_egress=True, allow_ssh_exec=allow_ssh_exec)

    async def _run() -> None:
        if carrier == "fakehttp":
            srv = FakeHTTPCarrierServer(FakeHTTPConfig(host=host, port=port), kp, dispatcher.handle_stream)
        elif carrier == "dns":
            srv = DNSCarrierServer(host, port, tunnel_domain, kp, dispatcher.handle_stream)
        else:
            srv = SplitHTTPCarrierServer(SplitHTTPConfig(host=host, port=port), kp, dispatcher.handle_stream)
        await srv.start()
        console.print(f"[bold green]KDN Exit Server ({carrier}) listening on {host}:{port}[/bold green]\nPublic Key: [cyan]{kp.public_hex}[/cyan]")
        try:
            while True:
                await asyncio.sleep(3600)
        finally:
            await srv.stop()

    asyncio.run(_run())


@cli.command("up")
@click.option("--carrier", type=click.Choice(["fakehttp", "dns", "splithttp"]), default="fakehttp")
@click.option("--remote-host", default="127.0.0.1")
@click.option("--remote-port", default=8080, type=int)
@click.option("--server-pubkey", required=True)
@click.option("--spoof-host", default="cdn.aparat.com")
@click.option("--tunnel-domain", default="t.kdn.local")
@click.option("--socks-port", default=1080, type=int)
@click.option("--http-port", default=8118, type=int)
def cmd_up(
    carrier: str,
    remote_host: str,
    remote_port: int,
    server_pubkey: str,
    spoof_host: str,
    tunnel_domain: str,
    socks_port: int,
    http_port: int,
) -> None:
    """Connect to a KDN Exit Server and expose local SOCKS5 + HTTP CONNECT proxies."""
    pub = bytes.fromhex(server_pubkey)

    async def _run() -> None:
        if carrier == "fakehttp":
            client = FakeHTTPCarrierClient(FakeHTTPConfig(host=remote_host, port=remote_port, spoof_host=spoof_host), pub)
        elif carrier == "dns":
            client = DNSCarrierClient(DNSCarrierConfig(tunnel_domain=tunnel_domain, resolvers=[(remote_host, remote_port)]), pub)
        else:
            client = SplitHTTPCarrierClient(SplitHTTPConfig(host=remote_host, port=remote_port, spoof_host=spoof_host), pub)
        sess = await client.connect()
        bonder = MultiRouteBonder(policy="fastest")
        bonder.add_route(sess)
        bonder.start_health_monitor()
        socks = SOCKS5ProxyServer(bonder, host="127.0.0.1", port=socks_port)
        http_p = HTTPConnectProxyServer(bonder, host="127.0.0.1", port=http_port)
        await socks.start()
        await http_p.start()
        console.print(
            f"[bold green]KDN Tunnel UP via {carrier}[/bold green]\n"
            f"SOCKS5 Proxy:       [cyan]socks5h://127.0.0.1:{socks.bound_port}[/cyan]\n"
            f"HTTP CONNECT Proxy: [cyan]http://127.0.0.1:{http_p.bound_port}[/cyan]"
        )
        try:
            while True:
                await asyncio.sleep(3600)
        finally:
            await socks.stop()
            await http_p.stop()
            await bonder.close_all()

    asyncio.run(_run())


@cli.command("mcp")
def cmd_mcp() -> None:
    """Launch the KDN Model Context Protocol (MCP) JSON-RPC 2.0 server over stdio."""
    asyncio.run(KDNMCPServer().serve_stdio())


@cli.command("gui")
@click.option("--host", default="127.0.0.1")
@click.option("--port", default=7337, type=int)
def cmd_gui(host: str, port: int) -> None:
    """Launch the local KDN Experimentation GUI Workbench (FastAPI + Web UI)."""
    import uvicorn
    from kdn.gui.app import app

    console.print(f"[bold cyan]KDN Experimentation Workbench listening at http://{host}:{port}[/bold cyan]")
    uvicorn.run(app, host=host, port=port, log_level="warning")


@cli.command("selftest")
@click.pass_context
def cmd_selftest(ctx: click.Context) -> None:
    """Run live encrypted loopback self-tests across FakeHTTP and 3-hop KDN-Mesh."""
    res = asyncio.run(KDNMCPServer().dispatch_tool("kdn_self_test_loopback", {}))
    _emit(res, ctx.obj["json"], title="KDN Live Loopback Self-Test")
    if not res.get("all_passed"):
        sys.exit(1)


if __name__ == "__main__":
    cli()
