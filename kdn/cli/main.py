"""
KDN Agent-Drivable CLI (`kdn.cli.main`)
=======================================

Designed for dual use:
- **Human Operators**: Rich tables, color-coded blackout regimes, interactive commands.
- **Local AI Agents**: Global `--json` flag emitting pure deterministic JSON on stdout
  with clean exit codes so any local LLM tool-runner can drive KDN reliably.
"""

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
    AmneziaUDPCarrierClient,
    AmneziaUDPCarrierServer,
    AmneziaUDPConfig,
    DNSCarrierClient,
    DNSCarrierConfig,
    DNSCarrierServer,
    DNSResolverScanner,
    FakeHTTPCarrierClient,
    FakeHTTPCarrierServer,
    FakeHTTPConfig,
    QUICMasqueCarrierClient,
    QUICMasqueCarrierServer,
    QUICMasqueConfig,
    SplitHTTPCarrierClient,
    SplitHTTPCarrierServer,
    SplitHTTPConfig,
    encode_qname,
)
from kdn.crypto import KeyPair
from kdn.evasion import TLSFragmenter
from kdn.mcp.server import KDNMCPServer, _build_synthetic_client_hello
from kdn.platforms import (
    MagiskModuleConfig,
    build_exact_fwmark_bypass_commands,
    normalize_fwmark_32bit,
    resolve_termux_ca_bundle,
    write_magisk_module,
    AndroidRootPlatformDriver,
    LinuxPlatformDriver,
    WindowsPlatformDriver,
    detect_host_environment,
    execute_plan,
)
from kdn.probe import (
    ALL_BENCH_CARRIERS,
    AdaptiveDNSBenchmarker,
    BlackoutAutopsyProbe,
    CarrierBenchmarkHarness,
    EvasionMatrixRunner,
    scan_sni_candidates,
)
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
    info = detect_host_environment()
    _emit(info, ctx.obj["json"], title="KDN Host Environment")


@cli.command("keygen")
@click.option("--seed", default=None, help="Optional deterministic seed phrase for X25519 keypair.")
@click.pass_context
def cmd_keygen(ctx: click.Context, seed: Optional[str]) -> None:
    """Generate an X25519 keypair for a KDN Exit Server or Mesh Node."""
    kp = KeyPair.from_seed(seed) if seed else KeyPair.generate()
    _emit(
        {
            "public_key_hex": kp.public_hex,
            "private_key_hex": kp.private_hex,
            "deterministic": bool(seed),
        },
        ctx.obj["json"],
        title="KDN X25519 KeyPair",
    )


@cli.command("probe")
@click.option("--timeout", default=2.0, type=float, help="Per-probe timeout in seconds.")
@click.option(
    "--simulate",
    type=click.Choice(["nin-blackout", "dns-only", "dpi-sni", "total-cut", "open"]),
    default=None,
    help="Simulate a censorship regime offline for testing/training.",
)
@click.pass_context
def cmd_probe(ctx: click.Context, timeout: float, simulate: Optional[str]) -> None:
    """Run the Blackout Autopsy Probe and synthesize an optimal bypass plan."""
    res = asyncio.run(BlackoutAutopsyProbe.run(timeout=timeout, offline_simulation=simulate))
    _emit(res, ctx.obj["json"], title=f"Blackout Autopsy — Regime: {res['regime']}")


@cli.command("dns-scan")
@click.option("--tunnel-domain", default=None, help="Authoritative KDN tunnel zone (e.g., t.example.com).")
@click.option("--resolver", "resolvers", multiple=True, help="Candidate resolver IP[:port] (repeatable).")
@click.option("--timeout", default=1.5, type=float)
@click.pass_context
def cmd_dns_scan(ctx: click.Context, tunnel_domain: Optional[str], resolvers: Tuple[str, ...], timeout: float) -> None:
    """Scan recursive DNS resolvers for VayDNS/DNSTT multi-resolver striping."""
    if resolvers:
        cands = [(r.rsplit(":", 1)[0], int(r.rsplit(":", 1)[1])) if ":" in r else (r, 53) for r in resolvers]
    else:
        cands = DNSResolverScanner.IRAN_DEFAULT_CANDIDATES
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
@click.option("--sni", default="cloudflare.com", help="Target SNI hostname to inspect & fragment.")
@click.option(
    "--strategy",
    type=click.Choice(["sni-split", "tls-record-split", "random-chunks"]),
    default="sni-split",
)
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
@click.option("--payload", required=True, help="UTF-8 payload to pack into RFC 1035 Base32 QNAME.")
@click.option("--domain", default="t.kdn.local", help="Authoritative tunnel domain.")
@click.pass_context
def cmd_craft_dns(ctx: click.Context, payload: str, domain: str) -> None:
    """Encode payload into a cache-busted VayDNS/DNSTT QNAME and check 101B clamp."""
    qname = encode_qname(payload.encode("utf-8"), domain, msg_type="d")
    _emit(
        {
            "qname": qname,
            "wire_length": len(qname) + 2,
            "within_vaydns_101b_clamp": (len(qname) + 2) <= 101,
        },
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
@click.option("--apply", "do_apply", is_flag=True, help="Execute commands live (default is safe dry-run).")
@click.pass_context
def cmd_os_hook(ctx: click.Context, target_os: str, op: str, do_apply: bool) -> None:
    """Generate or apply Linux, Windows, or Rooted Android kernel networking hooks."""
    mcp = KDNMCPServer()
    res = asyncio.run(
        mcp.dispatch_tool(
            "kdn_os_hook_plan",
            {"target_os": target_os, "operation": op, "dry_run": not do_apply},
        )
    )
    _emit(res, ctx.obj["json"], title=f"OS Hook Plan ({target_os} / {op})")


@cli.command("server")
@click.option("--carrier", type=click.Choice(["fakehttp", "dns", "splithttp", "amnezia-udp", "quic-masque"]), default="fakehttp")
@click.option("--host", default="0.0.0.0")
@click.option("--port", default=8080, type=int)
@click.option("--seed", default="kdn-demo-server", help="Deterministic X25519 key seed phrase.")
@click.option("--tunnel-domain", default="t.kdn.local", help="Authoritative domain for DNS carrier.")
@click.option("--allow-ssh-exec", is_flag=True, help="Enable native KDN ssh-exec subsystem.")
def cmd_server(
    carrier: str,
    host: str,
    port: int,
    seed: str,
    tunnel_domain: str,
    allow_ssh_exec: bool,
) -> None:
    """Start a KDN Exit Server (FakeHTTP, Multi-Resolver DNS, or SplitHTTP)."""
    kp = KeyPair.from_seed(seed)
    dispatcher = KDNExitDispatcher(allow_tcp_egress=True, allow_ssh_exec=allow_ssh_exec)

    async def _run() -> None:
        if carrier == "fakehttp":
            srv = FakeHTTPCarrierServer(FakeHTTPConfig(host=host, port=port), kp, dispatcher.handle_stream)
        elif carrier == "dns":
            srv = DNSCarrierServer(host, port, tunnel_domain, kp, dispatcher.handle_stream)
        elif carrier == "amnezia-udp":
            srv = AmneziaUDPCarrierServer(AmneziaUDPConfig(host=host, port=port), kp, dispatcher.handle_stream)
        elif carrier == "quic-masque":
            srv = QUICMasqueCarrierServer(QUICMasqueConfig(host=host, port=port), kp, dispatcher.handle_stream)
        else:
            srv = SplitHTTPCarrierServer(SplitHTTPConfig(host=host, port=port), kp, dispatcher.handle_stream)
        await srv.start()
        console.print(
            f"[bold green]KDN Exit Server ({carrier}) listening on {host}:{port}[/bold green]\n"
            f"Server Public Key (hex): [cyan]{kp.public_hex}[/cyan]"
        )
        try:
            while True:
                await asyncio.sleep(3600)
        finally:
            await srv.stop()

    asyncio.run(_run())


def _parse_host_port_list(items: Tuple[str, ...], default_port: int = 53) -> List[Tuple[str, int]]:
    out: List[Tuple[str, int]] = []
    for raw in items:
        s = raw.strip()
        if not s:
            continue
        if ":" in s:
            h, p = s.rsplit(":", 1)
            out.append((h.strip(), int(p)))
        else:
            out.append((s, default_port))
    return out


def _build_carrier_client(
    carrier: str,
    remote_host: str,
    remote_port: int,
    pub: bytes,
    spoof_host: str,
    tunnel_domain: str,
    dns_resolvers: Optional[List[Tuple[str, int]]] = None,
    chinvat_relays: Optional[List[Tuple[str, int]]] = None,
    dns_record_type: str = "TXT",
    auto_aaaa_fallback: bool = True,
):
    if carrier == "fakehttp":
        return FakeHTTPCarrierClient(
            FakeHTTPConfig(host=remote_host, port=remote_port, spoof_host=spoof_host), pub
        )
    if carrier == "dns":
        res_list: List[Tuple[str, int]] = [(remote_host, remote_port)]
        for ip, port in (dns_resolvers or []):
            if (ip, port) not in res_list:
                res_list.append((ip, port))
        return DNSCarrierClient(
            DNSCarrierConfig(
                tunnel_domain=tunnel_domain,
                resolvers=res_list,
                chinvat_resolvers=list(chinvat_relays or []),
                record_type=dns_record_type,
                auto_aaaa_fallback=auto_aaaa_fallback,
            ),
            pub,
        )
    if carrier == "amnezia-udp":
        return AmneziaUDPCarrierClient(
            AmneziaUDPConfig(host=remote_host, port=remote_port), pub
        )
    if carrier == "quic-masque":
        return QUICMasqueCarrierClient(
            QUICMasqueConfig(host=remote_host, port=remote_port), pub
        )
    return SplitHTTPCarrierClient(
        SplitHTTPConfig(host=remote_host, port=remote_port, spoof_host=spoof_host), pub
    )


@cli.command("up")
@click.option("--carrier", type=click.Choice(["fakehttp", "dns", "splithttp", "amnezia-udp", "quic-masque"]), default="fakehttp")
@click.option("--remote-host", default="127.0.0.1")
@click.option("--remote-port", default=8080, type=int)
@click.option("--server-pubkey", required=True, help="Hex-encoded X25519 server public key.")
@click.option("--spoof-host", default="cdn.aparat.com", help="Whitelisted domestic Host header.")
@click.option("--tunnel-domain", default="t.kdn.local")
@click.option("--socks-port", default=1080, type=int)
@click.option("--http-port", default=8118, type=int)
@click.option("--auto-failover", is_flag=True, help="Enable SelfHealingFailoverDaemon + LiveFailoverRuntime circuit-breaker failover.")
@click.option("--backup-carrier", "backup_carriers", multiple=True, help="Backup carrier spec 'carrier:host:port' (repeatable, e.g. amnezia-udp:127.0.0.1:8443).")
@click.option("--failover-policy", type=click.Choice(["failover", "fastest", "stealth"]), default="failover")
@click.option("--probe-interval", default=5.0, type=float, help="Health-probe interval in seconds when --auto-failover is enabled.")
@click.option("--failure-threshold", default=2, type=int, help="Consecutive misses before tripping a carrier circuit breaker.")
@click.option("--dns-resolver", "dns_resolvers", multiple=True, help="Additional recursive DNS resolver 'ip[:port]' for VayDNS multi-resolver striping.")
@click.option("--chinvat-relay", "chinvat_relays", multiple=True, help="Standby Chinvat domestic stealth DNS NAT relay 'ip[:port]' (e.g., vps:2053).")
@click.option("--dns-record-type", type=click.Choice(["TXT", "AAAA"]), default="TXT", help="Initial DNS downstream record encoding.")
@click.option("--auto-aaaa-fallback/--no-auto-aaaa-fallback", default=True, help="Auto-downgrade TXT -> polymorphic AAAA when ISP blocks TXT.")
def cmd_up(
    carrier: str,
    remote_host: str,
    remote_port: int,
    server_pubkey: str,
    spoof_host: str,
    tunnel_domain: str,
    socks_port: int,
    http_port: int,
    auto_failover: bool,
    backup_carriers: tuple,
    failover_policy: str,
    probe_interval: float,
    failure_threshold: int,
    dns_resolvers: tuple,
    chinvat_relays: tuple,
    dns_record_type: str,
    auto_aaaa_fallback: bool,
) -> None:
    """Connect to a KDN Exit Server and expose local SOCKS5 + HTTP CONNECT proxies (with optional --auto-failover)."""
    from ..router import BackupCarrierSpec, FailoverDaemonConfig, LiveFailoverRuntime

    pub = bytes.fromhex(server_pubkey)
    parsed_dns_resolvers = _parse_host_port_list(dns_resolvers, default_port=53)
    parsed_chinvat_relays = _parse_host_port_list(chinvat_relays, default_port=2053)

    async def _run() -> None:
        primary_client = _build_carrier_client(
            carrier,
            remote_host,
            remote_port,
            pub,
            spoof_host,
            tunnel_domain,
            dns_resolvers=parsed_dns_resolvers,
            chinvat_relays=parsed_chinvat_relays,
            dns_record_type=dns_record_type,
            auto_aaaa_fallback=auto_aaaa_fallback,
        )
        primary_sess = await primary_client.connect()

        if auto_failover or backup_carriers:
            sessions = [(carrier, primary_sess)]
            for raw_spec in backup_carriers:
                spec = BackupCarrierSpec.parse(raw_spec, default_host=remote_host)
                b_cli = _build_carrier_client(
                    spec.carrier,
                    spec.host,
                    spec.port,
                    pub,
                    spoof_host,
                    tunnel_domain,
                    dns_resolvers=parsed_dns_resolvers,
                    chinvat_relays=parsed_chinvat_relays,
                    dns_record_type=dns_record_type,
                    auto_aaaa_fallback=auto_aaaa_fallback,
                )
                b_sess = await b_cli.connect()
                sessions.append((spec.carrier, b_sess))

            rt_cfg = FailoverDaemonConfig(
                policy=failover_policy,
                probe_interval_sec=probe_interval,
                failure_threshold=failure_threshold,
            )
            runtime = LiveFailoverRuntime(sessions=sessions, config=rt_cfg)
            runtime.start()
            router_handle = runtime
            mode_label = f"AUTO-FAILOVER ({', '.join(n for n, _ in sessions)})"
        else:
            bonder = MultiRouteBonder(policy="fastest")
            bonder.add_route(primary_sess)
            bonder.start_health_monitor()
            runtime = None
            router_handle = bonder
            mode_label = carrier

        socks = SOCKS5ProxyServer(router_handle, host="127.0.0.1", port=socks_port)
        http_p = HTTPConnectProxyServer(router_handle, host="127.0.0.1", port=http_port)
        await socks.start()
        await http_p.start()
        console.print(
            f"[bold green]KDN Tunnel UP via {mode_label}[/bold green]\n"
            f"SOCKS5 Proxy:       [cyan]socks5h://127.0.0.1:{socks.bound_port}[/cyan]\n"
            f"HTTP CONNECT Proxy: [cyan]http://127.0.0.1:{http_p.bound_port}[/cyan]"
        )
        try:
            while True:
                await asyncio.sleep(3600)
        finally:
            await socks.stop()
            await http_p.stop()
            if runtime is not None:
                await runtime.stop(close_sessions=True)
            else:
                await router_handle.close_all()

    asyncio.run(_run())


@cli.command("mcp")
def cmd_mcp() -> None:
    """Launch the KDN Model Context Protocol (MCP) JSON-RPC 2.0 server over stdio."""
    server = KDNMCPServer()
    asyncio.run(server.serve_stdio())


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
    mcp = KDNMCPServer()
    res = asyncio.run(mcp.dispatch_tool("kdn_self_test_loopback", {}))
    _emit(res, ctx.obj["json"], title="KDN Live Loopback Self-Test")
    if not res.get("all_passed"):
        sys.exit(1)




@cli.command("bench")
@click.option(
    "--carrier",
    "carriers",
    multiple=True,
    type=click.Choice(list(ALL_BENCH_CARRIERS)),
    help="Specific carrier(s) to benchmark (defaults to all 6).",
)
@click.option("--bytes", "payload_bytes", default=4096, type=int, help="Payload size per carrier.")
@click.pass_context
def cmd_bench(ctx: click.Context, carriers: Tuple[str, ...], payload_bytes: int) -> None:
    """Benchmark live handshake, RTT, and encrypted throughput across KDN carriers."""
    selected = list(carriers) if carriers else None
    report = asyncio.run(CarrierBenchmarkHarness.run(carriers=selected, payload_bytes=payload_bytes))
    _emit(report, ctx.obj["json"], title="KDN Live Carrier Benchmark")
    if not report.get("all_passed"):
        sys.exit(1)


@cli.command("magisk-build")
@click.option("--out", "out_dir", required=True, help="Directory to write Magisk / KernelSU module files.")
@click.option("--kdn-uid", default=10250, type=int)
@click.option("--tproxy-port", default=12345, type=int)
@click.option("--dns-port", default=5353, type=int)
@click.option("--hotspot-iface", default="wlan1")
@click.option("--no-hotspot", is_flag=True, help="Disable Wi-Fi Hotspot Censorship-Bypass Gateway.")
@click.pass_context
def cmd_magisk_build(
    ctx: click.Context,
    out_dir: str,
    kdn_uid: int,
    tproxy_port: int,
    dns_port: int,
    hotspot_iface: str,
    no_hotspot: bool,
) -> None:
    """Generate a ready-to-flash Rooted Android Magisk / KernelSU module."""
    cfg = MagiskModuleConfig(
        kdn_uid=kdn_uid,
        tproxy_port=tproxy_port,
        dns_port=dns_port,
        hotspot_iface=hotspot_iface,
        enable_hotspot_gateway=not no_hotspot,
    )
    written = write_magisk_module(out_dir, cfg)
    _emit({"output_dir": out_dir, "files": written}, ctx.obj["json"], title="KDN Magisk / KernelSU Module")


@cli.command("scan-snis")
@click.option("--host", "target_host", required=True, help="Target server or CDN IP/hostname.")
@click.option("--port", "target_port", default=443, type=int)
@click.option("--sni", "candidates", multiple=True, help="Candidate SNI hostname(s) (repeatable; defaults to curated list).")
@click.option("--concurrency", default=16, type=int)
@click.option("--timeout", default=3.0, type=float)
@click.pass_context
def cmd_scan_snis(
    ctx: click.Context,
    target_host: str,
    target_port: int,
    candidates: Tuple[str, ...],
    concurrency: int,
    timeout: float,
) -> None:
    """Zero-root async probe for DPI-passing fake_sni candidates (ClientHello -> ServerHello)."""
    cand_list = list(candidates) if candidates else None
    results = asyncio.run(
        scan_sni_candidates(
            target_host=target_host,
            target_port=target_port,
            candidates=cand_list,
            concurrency=concurrency,
            timeout=timeout,
        )
    )
    passed = [r.sni for r in results if r.passed]
    _emit(
        {
            "target_host": target_host,
            "target_port": target_port,
            "tested": len(results),
            "passed_count": len(passed),
            "passed_snis": passed,
            "results": [r.to_dict() for r in results],
        },
        ctx.obj["json"],
        title="KDN Zero-Root SNI Candidate Scan",
    )


@cli.command("matrix")
@click.option("--target", default="simulation://iran-filternet", help="Target descriptor for the evasion matrix.")
@click.pass_context
def cmd_matrix(ctx: click.Context, target: str) -> None:
    """Run the KDN Evasion Strategy Matrix (wrong-SEQ, low-TTL, hybrid, passive SNI-split)."""
    runner = EvasionMatrixRunner()
    report = asyncio.run(runner.run(target=target))
    _emit(report.to_dict(), ctx.obj["json"], title="KDN Evasion Strategy Matrix")


@cli.command("android-netd")
@click.option("--table", "active_table", default="wlan0", help="Active Android egress routing table (e.g. wlan0, rmnet_data0).")
@click.option("--fwmark", default="0x2000", help="32-bit unsigned fwmark hex or decimal.")
@click.option("--pref", default=8900, type=int, help="ip rule priority preempting Android netd.")
@click.option("--nfqueue", "nfqueue_num", default=200, type=int, help="NFQUEUE queue number to exclude marked packets from.")
@click.pass_context
def cmd_android_netd(
    ctx: click.Context,
    active_table: str,
    fwmark: str,
    pref: int,
    nfqueue_num: int,
) -> None:
    """Generate Rooted Android netd exact-fwmark bypass commands and detect Termux CA bundle."""
    fwmark_int, fwmark_hex = normalize_fwmark_32bit(fwmark)
    cmds = build_exact_fwmark_bypass_commands(
        fwmark=fwmark_int,
        active_table=active_table,
        pref=pref,
        nfqueue_num=nfqueue_num,
    )
    _emit(
        {
            "active_table": active_table,
            "fwmark_int": fwmark_int,
            "fwmark_hex": fwmark_hex,
            "termux_ca_bundle": resolve_termux_ca_bundle(),
            "commands": cmds,
        },
        ctx.obj["json"],
        title="KDN Android netd Exact-fwmark Bypass",
    )



@cli.command("masque-craft")
@click.option("--version", "quic_version", type=click.Choice(["v1", "v2"]), default="v2", help="QUIC wire version (v1 RFC 9000 or v2 RFC 9369).")
@click.option("--authority", default="cloudflare-dns.com", help="MASQUE :authority header.")
@click.option("--target-host", default="1.1.1.1", help="CONNECT-UDP target host.")
@click.option("--target-port", default=443, type=int, help="CONNECT-UDP target port.")
@click.option("--payload", "payload_text", default="KDN-MASQUE-PROBE", help="Inner payload text.")
@click.option("--min-bytes", "min_initial_bytes", default=1200, type=int, help="Minimum QUIC Initial datagram size (RFC 9000 §14.1).")
@click.option("--no-grease", is_flag=True, help="Disable RFC 9297 GREASE capsule injection.")
@click.pass_context
def cmd_masque_craft(
    ctx: click.Context,
    quic_version: str,
    authority: str,
    target_host: str,
    target_port: int,
    payload_text: str,
    min_initial_bytes: int,
    no_grease: bool,
) -> None:
    """Craft & inspect a QUIC v1/v2 Initial datagram + RFC 9298 MASQUE CONNECT-UDP capsule."""
    mcp = KDNMCPServer()
    res = asyncio.run(
        mcp.dispatch_tool(
            "kdn_craft_quic_masque",
            {
                "quic_version": quic_version,
                "authority": authority,
                "target_host": target_host,
                "target_port": target_port,
                "payload_text": payload_text,
                "min_initial_bytes": min_initial_bytes,
                "grease_capsules": not no_grease,
            },
        )
    )
    _emit(res, ctx.obj["json"], title=f"KDN QUIC/{quic_version.upper()} MASQUE CONNECT-UDP")



@cli.command("dns-bench")
@click.option("--tunnel-domain", default="t.kdn.local", help="Authoritative KDN tunnel zone.")
@click.option("--resolver", "resolvers", multiple=True, help="Candidate resolver IP[:port] (repeatable).")
@click.option("--burst", "burst_count", default=6, type=int, help="Concurrent burst probes per resolver.")
@click.option("--timeout", default=1.5, type=float)
@click.pass_context
def cmd_dns_bench(
    ctx: click.Context,
    tunnel_domain: str,
    resolvers: Tuple[str, ...],
    burst_count: int,
    timeout: float,
) -> None:
    """Adaptive DNS resolver benchmarker & Chinvat/VayDNS MTU/concurrency optimizer."""
    cands = (
        [(r.rsplit(":", 1)[0], int(r.rsplit(":", 1)[1])) if ":" in r else (r, 53) for r in resolvers]
        if resolvers
        else None
    )
    plan = asyncio.run(
        AdaptiveDNSBenchmarker.benchmark_pool(
            candidates=cands,
            tunnel_domain=tunnel_domain,
            timeout=timeout,
            burst_count=burst_count,
        )
    )
    _emit(plan.to_dict(), ctx.obj["json"], title="KDN Adaptive DNS Resolver Optimizer")



@cli.command("xray-synth")
@click.option("--server", "server_host", default="203.0.113.10", help="Exit server IP or hostname.")
@click.option("--port", "server_port", default=443, type=int, help="Exit server port.")
@click.option("--sni", default="www.microsoft.com", help="REALITY camouflage SNI target.")
@click.option(
    "--mode",
    type=click.Choice(["reality-xhttp", "reality-vision", "singbox-reality"]),
    default="reality-xhttp",
    help="Sidecar protocol profile.",
)
@click.option(
    "--xhttp-mode",
    type=click.Choice(["auto", "packet-up", "stream-up", "stream-one"]),
    default="packet-up",
    help="XHTTP transport mode.",
)
@click.option("--fingerprint", default="chrome", help="uTLS browser fingerprint.")
@click.option("--fragment/--no-fragment", "enable_tls_fragment", default=True, help="Enable TLS ClientHello fragment dialer.")
@click.option("--tun/--no-tun", "enable_tun", default=False, help="Include sing-box TUN inbound for system-wide routing.")
@click.option("--seed", default=None, help="Optional deterministic seed for reproducible X25519 keys.")
@click.option("--out-dir", default=None, help="Optional directory to export JSON configs and vless:// URI.")
@click.pass_context
def cmd_xray_synth(
    ctx: click.Context,
    server_host: str,
    server_port: int,
    sni: str,
    mode: str,
    xhttp_mode: str,
    fingerprint: str,
    enable_tls_fragment: bool,
    enable_tun: bool,
    seed: Optional[str],
    out_dir: Optional[str],
) -> None:
    """Synthesize Xray-core (REALITY + XHTTP/Vision) & sing-box sidecar configs and vless:// URI."""
    from ..carriers.xray_bridge import (
        SidecarProfile,
        XraySingboxBridge,
        generate_reality_identity,
    )

    profile = SidecarProfile(
        server_host=server_host,
        server_port=server_port,
        sni=sni,
        mode=mode,
        xhttp_mode=xhttp_mode,
        fingerprint=fingerprint,
        enable_tls_fragment=enable_tls_fragment,
        enable_tun=enable_tun,
    )
    ident = generate_reality_identity(seed=seed)
    bundle = XraySingboxBridge.synthesize_bundle(profile=profile, identity=ident)
    out = bundle.to_dict()
    if out_dir:
        out["exported_files"] = XraySingboxBridge.export_bundle_to_dir(bundle, out_dir)
    _emit(out, ctx.obj["json"], title=f"KDN Sidecar Synthesizer ({mode})")



@cli.command("windivert-live")
@click.option(
    "--mode",
    type=click.Choice(["wrong-seq", "low-ttl", "hybrid", "sni-split"]),
    default="wrong-seq",
    help="WinDivert DPI evasion injection mode.",
)
@click.option("--ports", default="443,8443,2053", help="Comma-separated outbound TCP destination ports.")
@click.option("--fake-sni", default="cdn.aparat.com", help="Benign domestic decoy SNI hostname.")
@click.option("--fake-ttl", default=3, type=int, help="TTL for decoy packets.")
@click.option("--profile", type=click.Choice(["firefox", "chrome", "legacy"]), default="firefox")
@click.option("--simulate/--live", default=True, help="Run cross-platform loopback simulation (default) or live Windows WinDivert.")
@click.pass_context
def cmd_windivert_live(
    ctx: click.Context,
    mode: str,
    ports: str,
    fake_sni: str,
    fake_ttl: int,
    profile: str,
    simulate: bool,
) -> None:
    """Windows WinDivert live packet-splitting & wrong-SEQ DPI evasion engine."""
    from ..evasion.windivert_live import (
        PyDivertTransport,
        WinDivertLiveConfig,
        WinDivertLiveEngine,
        build_windivert_filter,
        run_windivert_simulation,
    )

    port_tuple = tuple(int(x.strip()) for x in ports.split(",") if x.strip())
    cfg = WinDivertLiveConfig(
        mode=mode,
        target_ports=port_tuple,
        fake_sni=fake_sni,
        fake_ttl=fake_ttl,
        profile=profile,
    )
    if simulate:
        out = run_windivert_simulation(cfg)
        _emit(out, ctx.obj["json"], title=f"KDN WinDivert Live Simulation ({mode})")
        return

    filter_expr = build_windivert_filter(cfg)
    engine = WinDivertLiveEngine(cfg)
    with PyDivertTransport(filter_expr) as transport:
        stats = engine.run(transport, sleep_delays=True)
    _emit(stats.to_dict(), ctx.obj["json"], title="KDN WinDivert Live Capture")


@cli.command("magisk-zip")
@click.option("--out-zip", default="kdn-magisk-v1.9.0.zip", help="Output path for flashable Magisk/KernelSU .zip archive.")
@click.option("--uid", "kdn_uid", default=10250, type=int, help="Android UID excluded from TPROXY loop.")
@click.option("--tproxy-port", default=12345, type=int)
@click.option("--dns-port", default=5353, type=int)
@click.option("--hotspot-iface", default="wlan1")
@click.option("--hotspot/--no-hotspot", "enable_hotspot", default=True)
@click.option("--verify-only", is_flag=True, default=False, help="Verify an existing Magisk .zip without rebuilding.")
@click.pass_context
def cmd_magisk_zip(
    ctx: click.Context,
    out_zip: str,
    kdn_uid: int,
    tproxy_port: int,
    dns_port: int,
    hotspot_iface: str,
    enable_hotspot: bool,
    verify_only: bool,
) -> None:
    """Package and auto-verify a flashable Rooted Android Magisk/KernelSU .zip module."""
    from ..platforms.android_magisk import (
        MagiskModuleConfig,
        package_magisk_zip,
        verify_magisk_zip,
    )

    if verify_only:
        out = verify_magisk_zip(out_zip)
        _emit(out, ctx.obj["json"], title="KDN Magisk/KernelSU ZIP Verifier")
        return

    cfg = MagiskModuleConfig(
        kdn_uid=kdn_uid,
        tproxy_port=tproxy_port,
        dns_port=dns_port,
        hotspot_iface=hotspot_iface,
        enable_hotspot_gateway=enable_hotspot,
    )
    out = package_magisk_zip(out_zip, cfg)
    _emit(out, ctx.obj["json"], title="KDN Magisk/KernelSU Flashable ZIP Packager")



@cli.command("daemon")
@click.option(
    "--scenario",
    type=click.Choice([
        "iran-nin-escalation",
        "udp-quic-throttle",
        "dns-txt-block",
        "recovery-flap-guard",
        "total-blackout",
    ]),
    default="iran-nin-escalation",
    help="Deterministic blackout failover drill scenario.",
)
@click.option(
    "--policy",
    type=click.Choice(["failover", "fastest", "stealth"]),
    default="failover",
    help="Multi-route circuit-breaker selection policy.",
)
@click.option("--failure-threshold", default=2, type=int, help="Consecutive misses before tripping OPEN.")
@click.option("--cooldown", "cooldown_sec", default=30.0, type=float, help="Seconds before OPEN -> HALF_OPEN.")
@click.pass_context
def cmd_daemon(
    ctx: click.Context,
    scenario: str,
    policy: str,
    failure_threshold: int,
    cooldown_sec: float,
) -> None:
    """Run the Self-Healing Multi-Route Failover Daemon & Circuit-Breaker Watchdog drill."""
    from ..router.failover_daemon import FailoverDaemonConfig, run_failover_drill

    cfg = FailoverDaemonConfig(
        policy=policy,
        failure_threshold=failure_threshold,
        cooldown_sec=cooldown_sec,
    )
    out = run_failover_drill(scenario=scenario, config=cfg)
    _emit(out, ctx.obj["json"], title=f"KDN Failover Daemon Drill ({scenario})")



@cli.command("tor-synth")
@click.option(
    "--transport",
    type=click.Choice(["webtunnel", "obfs4", "snowflake", "kdn-chain"]),
    default="webtunnel",
    help="Tor Pluggable Transport profile.",
)
@click.option("--server-ip", default="198.51.100.42", help="Bridge server IP address.")
@click.option("--server-port", default=443, type=int, help="Bridge server port.")
@click.option("--domain", default="cdn.example-mirror.org", help="WebTunnel HTTPS domain.")
@click.option("--sni-override", default=None, help="Optional WebTunnel SNI override.")
@click.option("--iat-mode", default=1, type=int, help="obfs4 IAT timing obfuscation mode (0, 1, or 2).")
@click.option("--socks-port", default=9050, type=int, help="Local Tor SOCKS5 port.")
@click.option("--kdn-socks-port", default=1080, type=int, help="Upstream KDN local SOCKS5 port for kdn-chain.")
@click.option("--seed", default=None, help="Optional deterministic seed for keys/fingerprint/path.")
@click.option("--out-dir", default=None, help="Optional directory to write torrc, bridge.txt, and reverse-proxy files.")
@click.option("--bridge-line", default=None, help="Validate an existing Tor Bridge line instead of synthesizing.")
@click.pass_context
def cmd_tor_synth(
    ctx: click.Context,
    transport: str,
    server_ip: str,
    server_port: int,
    domain: str,
    sni_override: Optional[str],
    iat_mode: int,
    socks_port: int,
    kdn_socks_port: int,
    seed: Optional[str],
    out_dir: Optional[str],
    bridge_line: Optional[str],
) -> None:
    """Synthesize or validate censorship-resistant Tor Pluggable Transport bridges (WebTunnel/obfs4/Snowflake/KDN-chain)."""
    from ..carriers.tor_bridge import TorBridgeSpec, synthesize_tor_bundle, validate_bridge_line

    if bridge_line:
        out = validate_bridge_line(bridge_line)
        _emit(out, ctx.obj["json"], title="KDN Tor Bridge Line Validator")
        return

    spec = TorBridgeSpec(
        transport=transport,
        server_ip=server_ip,
        server_port=server_port,
        domain=domain,
        sni_override=sni_override,
        iat_mode=iat_mode,
        socks_port=socks_port,
        kdn_socks_port=kdn_socks_port,
        seed=seed,
    )
    out = synthesize_tor_bundle(spec, out_dir=out_dir)
    _emit(out, ctx.obj["json"], title=f"KDN Tor Pluggable Transport ({transport})")



@cli.command("live-failover-test")
@click.option("--payload-bytes", default=512, type=int, help="Encrypted echo payload size in bytes.")
@click.pass_context
def cmd_live_failover_test(ctx: click.Context, payload_bytes: int) -> None:
    """Run live dual-carrier encrypted loopback failover test (FakeHTTP -> AmneziaUDP)."""
    from ..router import run_live_failover_loopback_test

    out = asyncio.run(run_live_failover_loopback_test(payload_bytes=payload_bytes))
    _emit(out, ctx.obj["json"], title="KDN Live Failover Runtime Verification")


@cli.command("dns-failover-test")
@click.option("--payload-bytes", default=256, type=int, help="Encrypted echo payload size in bytes.")
@click.pass_context
def cmd_dns_failover_test(ctx: click.Context, payload_bytes: int) -> None:
    """Run 3-tier blackout survival test: FakeHTTP -> Striped Multi-Resolver DNS (TXT) -> Polymorphic AAAA + Chinvat."""
    from ..router import run_live_dns_striping_failover_test

    out = asyncio.run(run_live_dns_striping_failover_test(payload_bytes=payload_bytes))
    _emit(out, ctx.obj["json"], title="KDN Live DNS Striping & Chinvat Failover Verification")


@cli.command("dtn-sync-test")
@click.option("--bundles", default=2, type=int, help="Number of encrypted DTN bundles to spool and sync.")
@click.option("--payload-bytes", default=192, type=int, help="Plaintext payload size per bundle in bytes.")
@click.option("--spool-dir", default=None, type=str, help="Optional directory to persist DTN spool files.")
@click.pass_context
def cmd_dtn_sync_test(
    ctx: click.Context,
    bundles: int,
    payload_bytes: int,
    spool_dir: Optional[str],
) -> None:
    """Run live 3-node offline DTN store-and-forward gossip sync + FakeHTTP egress drain test."""
    from ..carriers.dtn_spool import run_live_dtn_mesh_sync_test

    out = asyncio.run(
        run_live_dtn_mesh_sync_test(
            bundle_count=bundles,
            payload_bytes=payload_bytes,
            spool_dir=spool_dir,
        )
    )
    _emit(out, ctx.obj["json"], title="KDN Offline DTN Spool & Mesh Gossip Sync Verification")



@cli.command("mesh-discover-test")
@click.option("--bundles", default=2, type=int, help="Number of sealed DTN bundles to auto-sync after beacon discovery.")
@click.option("--payload-bytes", default=160, type=int, help="Plaintext payload size per bundle in bytes.")
@click.pass_context
def cmd_mesh_discover_test(
    ctx: click.Context,
    bundles: int,
    payload_bytes: int,
) -> None:
    """Run live 3-node zero-config UDP signed beacon peer discovery & auto-DTN gossip test."""
    from ..carriers.mesh_discovery import run_live_mesh_discovery_test

    out = asyncio.run(
        run_live_mesh_discovery_test(
            bundle_count=bundles,
            payload_bytes=payload_bytes,
        )
    )
    _emit(out, ctx.obj["json"], title="KDN Zero-Config Mesh Discovery & Signed Beacons")



@cli.command("bootstrap-export")
@click.option("--cluster", default="kdn-emergency-cluster", help="Cluster name slug embedded in the kdn:// URI.")
@click.option("--exit-host", default="203.0.113.42", help="Exit server IP or hostname.")
@click.option("--exit-port", default=8080, type=int, help="Exit server port.")
@click.option("--server-pubkey", default=None, help="64-hex-char X25519 pubkey (auto-generated if omitted).")
@click.option("--carrier", type=click.Choice(["fakehttp", "dns", "splithttp", "amnezia-udp", "quic-masque"]), default="fakehttp")
@click.option("--spoof-host", default="cdn.aparat.com", help="Whitelisted domestic Host header.")
@click.option("--backup-carrier", "backup_carriers", multiple=True, help="Backup carrier spec 'carrier:host:port'.")
@click.option("--dns-domain", default="t.kdn.local", help="Authoritative DNS tunnel zone.")
@click.option("--dns-resolver", "dns_resolvers", multiple=True, help="Recursive DNS resolver 'ip[:port]'.")
@click.option("--chinvat-relay", "chinvat_relays", multiple=True, help="Chinvat stealth DNS NAT relay 'ip[:port]'.")
@click.option("--passphrase", required=True, help="Passphrase for scrypt + ChaCha20-Poly1305 encryption.")
@click.option("--ttl-hours", default=24, type=int, help="Expiry window in hours (0 for no expiry).")
@click.option("--sms-max-chars", default=140, type=int, help="Max characters per numbered SMS chunk.")
@click.pass_context
def cmd_bootstrap_export(
    ctx: click.Context,
    cluster: str,
    exit_host: str,
    exit_port: int,
    server_pubkey: Optional[str],
    carrier: str,
    spoof_host: str,
    backup_carriers: Tuple[str, ...],
    dns_domain: str,
    dns_resolvers: Tuple[str, ...],
    chinvat_relays: Tuple[str, ...],
    passphrase: str,
    ttl_hours: int,
    sms_max_chars: int,
) -> None:
    """Seal an offline encrypted kdn://boot/v1/ onboarding bundle + numbered SMS chunks."""
    import time as _time
    from ..crypto.bootstrap import (
        BootstrapBundle,
        inspect_bootstrap_uri,
        seal_bootstrap_bundle,
        split_uri_into_sms_chunks,
    )

    pub_hex = server_pubkey or KeyPair.generate().public_hex
    expires_at = int(_time.time()) + ttl_hours * 3600 if ttl_hours > 0 else None
    bundle = BootstrapBundle(
        cluster_name=cluster,
        exit_host=exit_host,
        exit_port=exit_port,
        exit_pubkey_hex=pub_hex,
        primary_carrier=carrier,
        spoof_host=spoof_host,
        backup_carriers=list(backup_carriers),
        dns_tunnel_domain=dns_domain,
        dns_resolvers=list(dns_resolvers),
        chinvat_relays=list(chinvat_relays),
        expires_at=expires_at,
    )
    uri = seal_bootstrap_bundle(bundle, passphrase)
    out = {
        "uri": uri,
        "inspection": inspect_bootstrap_uri(uri),
        "sms_chunks": split_uri_into_sms_chunks(uri, max_chars=sms_max_chars),
        "generated_cli_up": bundle.build_cli_up_command(),
        "bundle_id": bundle.bundle_id,
    }
    _emit(out, ctx.obj["json"], title="KDN Offline Encrypted Bootstrap Exporter")


@cli.command("bootstrap-import")
@click.option("--uri", required=True, help="Encrypted kdn://boot/v1/... URI to decrypt.")
@click.option("--passphrase", required=True, help="Passphrase used to seal the bundle.")
@click.option("--ignore-expiry", is_flag=True, help="Allow importing an expired bundle.")
@click.pass_context
def cmd_bootstrap_import(
    ctx: click.Context,
    uri: str,
    passphrase: str,
    ignore_expiry: bool,
) -> None:
    """Decrypt a kdn://boot/v1/ onboarding URI and output ready-to-run client config."""
    from ..crypto.bootstrap import open_bootstrap_bundle

    bundle = open_bootstrap_bundle(uri, passphrase, check_expiry=not ignore_expiry)
    out = {
        "bundle": bundle.to_dict(),
        "generated_cli_up": bundle.build_cli_up_command(),
    }
    _emit(out, ctx.obj["json"], title="KDN Offline Encrypted Bootstrap Importer")


@cli.command("bond-test")
@click.option("--payload-bytes", default=4096, type=int, help="Encrypted payload size in bytes for 3-carrier striping.")
@click.option("--chunk-size", default=512, type=int, help="Per-chunk slice size in bytes.")
@click.option("--max-concurrency", default=6, type=int, help="Max concurrent striped chunks in flight.")
@click.pass_context
def cmd_bond_test(
    ctx: click.Context,
    payload_bytes: int,
    chunk_size: int,
    max_concurrency: int,
) -> None:
    """Run live 3-carrier weighted bandwidth striping & mid-session cut redistribution test."""
    from ..router import run_live_bonded_striping_test

    out = asyncio.run(
        run_live_bonded_striping_test(
            payload_bytes=payload_bytes,
            chunk_size=chunk_size,
            max_concurrency=max_concurrency,
        )
    )
    _emit(out, ctx.obj["json"], title="KDN Active Multi-Route Packet Bonding & Striping")


@cli.command("mimicry-test")
@click.option(
    "--profile",
    type=click.Choice(["aparat_hls_video", "digikala_browsing", "shaparak_api", "voip_webrtc_media"]),
    default="aparat_hls_video",
    help="Target domestic/browser traffic profile to mimic.",
)
@click.option("--payload-bytes", default=24576, type=int, help="Payload size in bytes for live shaped loopback transfer.")
@click.option("--chaff-ratio", default=None, type=float, help="Optional chaff frame ratio override (0.0..0.5).")
@click.option("--sni", default="cdn.aparat.com", help="SNI hostname for JA4 ClientHello audit.")
@click.pass_context
def cmd_mimicry_test(
    ctx: click.Context,
    profile: str,
    payload_bytes: int,
    chaff_ratio: Optional[float],
    sni: str,
) -> None:
    """Audit JA4 TLS fingerprints & verify lossless adaptive traffic mimicry over live FakeHTTP."""
    from ..evasion.traffic_mimicry import run_live_traffic_mimicry_test

    out = asyncio.run(
        run_live_traffic_mimicry_test(
            profile_name=profile,
            payload_bytes=payload_bytes,
            chaff_ratio=chaff_ratio,
            sni=sni,
        )
    )
    _emit(out, ctx.obj["json"], title=f"KDN Traffic Mimicry & JA4 Audit ({profile})")



@cli.command("bundle-export")
@click.option(
    "--simulate",
    type=click.Choice(["OPEN_INTERNET", "SNI_DPI_FILTERED", "NIN_INTRANET_ONLY", "DNS_ONLY_SURVIVAL", "TOTAL_RF_BLACKOUT", "live"]),
    default="NIN_INTRANET_ONLY",
    help="Blackout regime simulation or 'live' for active network probing.",
)
@click.option(
    "--profile",
    type=click.Choice(["aparat_hls_video", "digikala_browsing", "shaparak_api", "voip_webrtc_media"]),
    default="aparat_hls_video",
    help="Traffic mimicry profile to include in the snapshot.",
)
@click.option("--sni", default="cdn.aparat.com", help="SNI hostname for JA4 TLS audit.")
@click.option("--output", default=None, help="Optional archive output path (.tar.gz or .zip).")
@click.option("--anonymize-ips/--no-anonymize-ips", default=True, help="Pseudonymize non-reference IPv4 addresses.")
@click.option("--signing-key", default=None, help="Optional HMAC-SHA256 signing key for tamper-evident verification.")
@click.option("--verify", "verify_path", default=None, help="Verify an existing .tar.gz/.zip diagnostic archive instead of exporting.")
@click.pass_context
def cmd_bundle_export(
    ctx: click.Context,
    simulate: str,
    profile: str,
    sni: str,
    output: Optional[str],
    anonymize_ips: bool,
    signing_key: Optional[str],
    verify_path: Optional[str],
) -> None:
    """Export or verify a secret-redacted KDN censorship diagnostic bundle (.tar.gz/.zip)."""
    from ..probe.diagnostic_bundle import (
        collect_diagnostic_bundle,
        export_diagnostic_archive,
        verify_diagnostic_bundle,
    )

    if verify_path:
        res = verify_diagnostic_bundle(verify_path, signing_key=signing_key)
        _emit(res, ctx.obj["json"], title="KDN Diagnostic Bundle Verification")
        return

    sim_arg = None if simulate == "live" else simulate
    bundle = asyncio.run(
        collect_diagnostic_bundle(
            simulate_regime=sim_arg,
            mimicry_profile=profile,
            sni=sni,
            anonymize_ips=anonymize_ips,
            signing_key=signing_key,
        )
    )
    out = {
        "manifest": bundle["manifest"],
        "verification": verify_diagnostic_bundle(bundle, signing_key=signing_key),
        "elapsed_ms": bundle["elapsed_ms"],
    }
    if output:
        out["archive"] = export_diagnostic_archive(bundle, output)
    _emit(out, ctx.obj["json"], title="KDN Censorship Diagnostic Bundle Exporter")



@cli.command("ooni-ingest")
@click.option("--ooni-file", default=None, help="Path to an OONI Probe JSONL or JSON array file.")
@click.option("--csv-file", default=None, help="Path to an operator CSV censorship probe log.")
@click.option("--bundle-file", default=None, help="Path to a KDN v2.9.0 diagnostic bundle (.tar.gz or .zip).")
@click.option(
    "--sample-scenario",
    type=click.Choice(["iran-multi-asn", "irancell-escalation", "mci-nin-blackout", "tci-tls-dpi"]),
    default="iran-multi-asn",
    help="Built-in sample OONI scenario when no input file is given.",
)
@click.option("--asn", default=None, help="Optional ASN filter (e.g. AS44244, AS197207, AS58224).")
@click.option("--selftest", is_flag=True, help="Run the full OONI + CSV + KDN bundle correlation self-test.")
@click.pass_context
def cmd_ooni_ingest(
    ctx: click.Context,
    ooni_file: Optional[str],
    csv_file: Optional[str],
    bundle_file: Optional[str],
    sample_scenario: str,
    asn: Optional[str],
    selftest: bool,
) -> None:
    """Ingest OONI JSONL, CSV logs, or KDN bundles and synthesize per-ASN bypass profiles."""
    from ..probe.ooni_bridge import (
        CensorshipIntelligenceEngine,
        generate_sample_ooni_dataset,
        run_ooni_bridge_selftest,
    )

    if selftest:
        out = asyncio.run(run_ooni_bridge_selftest(scenario=sample_scenario))
        _emit(out, ctx.obj["json"], title="KDN OONI & Censorship Intel Bridge Self-Test")
        return

    engine = CensorshipIntelligenceEngine()
    ingested = {"ooni_jsonl": 0, "operator_csv": 0, "kdn_bundle": 0}
    if ooni_file:
        ingested["ooni_jsonl"] = engine.ingest_ooni_jsonl(ooni_file)
    if csv_file:
        ingested["operator_csv"] = engine.ingest_csv(csv_file)
    if bundle_file:
        ingested["kdn_bundle"] = engine.ingest_kdn_bundle(bundle_file)
    if not (ooni_file or csv_file or bundle_file):
        ingested["ooni_jsonl"] = engine.ingest_ooni_jsonl(generate_sample_ooni_dataset(sample_scenario))

    out = engine.correlate_by_asn(asn_filter=asn)
    out["ingested_counts"] = ingested
    _emit(out, ctx.obj["json"], title="KDN Per-ASN Censorship Intelligence & Bypass Profiles")


@cli.command("policy-tune")
@click.option(
    "--scenario",
    type=click.Choice(["irancell-nov2026-escalation", "ooni-asn-drift-sync", "flap-resistance-recovery"]),
    default="irancell-nov2026-escalation",
    help="Deterministic autonomous policy auto-tuner scenario.",
)
@click.option(
    "--target-os",
    type=click.Choice(["linux", "windows", "android-root"]),
    default="linux",
    help="Target OS for platform reconfiguration hooks.",
)
@click.option("--live-test", is_flag=True, help="Run live dual-carrier encrypted loopback policy hot-reconfig test.")
@click.option("--payload-bytes", default=512, type=int, help="Payload size for --live-test.")
@click.pass_context
def cmd_policy_tune(
    ctx: click.Context,
    scenario: str,
    target_os: str,
    live_test: bool,
    payload_bytes: int,
) -> None:
    """Run KDN's Autonomous Live Evasion Auto-Tuner & Continuous Carrier Policy Controller."""
    from ..router.policy_controller import (
        run_live_policy_autotuner_test,
        run_policy_autotuner_scenario,
    )

    if live_test:
        out = asyncio.run(run_live_policy_autotuner_test(payload_bytes=payload_bytes))
        _emit(out, ctx.obj["json"], title="KDN Live Policy Auto-Tuner Loopback Verification")
        return

    out = run_policy_autotuner_scenario(scenario=scenario, target_os=target_os)
    _emit(out, ctx.obj["json"], title=f"KDN Policy Auto-Tuner ({scenario})")



@cli.command("sidecar-supervise")
@click.option(
    "--mode",
    type=click.Choice(["live", "scenario", "plan"]),
    default="live",
    help="Run live loopback socket+KDN failover verification, deterministic scenario, or OS lifecycle plan.",
)
@click.option(
    "--scenario",
    type=click.Choice(["dpi-xhttp-rotation-and-failover", "crash-recovery-backoff", "singbox-urltest-failover"]),
    default="dpi-xhttp-rotation-and-failover",
    help="Deterministic sidecar supervision scenario (for --mode scenario).",
)
@click.option(
    "--engine",
    type=click.Choice(["xray", "sing-box"]),
    default="xray",
    help="Target sidecar engine binary.",
)
@click.option(
    "--target-os",
    type=click.Choice(["auto", "linux", "windows", "android"]),
    default="auto",
    help="Target OS for process lifecycle & routing hooks.",
)
@click.option("--fallback-carrier", default="fakehttp", help="Native KDN carrier to hand off to on exhaustion.")
@click.option("--payload-bytes", default=512, type=int, help="Encrypted payload size for --mode live.")
@click.pass_context
def cmd_sidecar_supervise(
    ctx: click.Context,
    mode: str,
    scenario: str,
    engine: str,
    target_os: str,
    fallback_carrier: str,
    payload_bytes: int,
) -> None:
    """Supervise Xray-core / sing-box sidecars with health probing, rotation & KDN failover."""
    from ..carriers.sidecar_supervisor import (
        build_platform_lifecycle_plan,
        detect_sidecar_binary,
        run_live_sidecar_supervisor_test,
        run_sidecar_supervisor_scenario,
    )

    if mode == "plan":
        binary_info = detect_sidecar_binary(engine=engine, platform_target=target_os)
        plan = build_platform_lifecycle_plan(
            engine=engine,
            config_path=f"{engine}_client.json",
            socks_port=10808,
            http_port=10809,
            fallback_carrier=fallback_carrier,
            platform_target=target_os,
        )
        _emit({"binary": binary_info, "lifecycle_plan": plan}, ctx.obj["json"], title="KDN Sidecar Supervision Plan")
        return

    if mode == "scenario":
        out = run_sidecar_supervisor_scenario(
            scenario=scenario,
            engine=engine,
            platform_target=target_os,
            fallback_carrier=fallback_carrier,
        )
        _emit(out, ctx.obj["json"], title=f"KDN Sidecar Supervisor ({scenario})")
        return

    out = asyncio.run(
        run_live_sidecar_supervisor_test(
            payload_bytes=payload_bytes,
            platform_target=target_os,
        )
    )
    _emit(out, ctx.obj["json"], title="KDN Live Sidecar Supervisor & Failover Verification")



@cli.command("chinvat-relay")
@click.option(
    "--mode",
    type=click.Choice(["live", "scenario", "plan"]),
    default="live",
    help="Run live multi-hop encrypted relay verification, deterministic scenario, or VPS+client deployment plan.",
)
@click.option(
    "--scenario",
    type=click.Choice(["nin-domestic-port-block", "dc-dns-sinkhole-failover", "multi-hop-nin-escalation"]),
    default="dc-dns-sinkhole-failover",
    help="Deterministic Chinvat relay scenario (for --mode scenario).",
)
@click.option(
    "--target-os",
    type=click.Choice(["linux", "windows", "android"]),
    default="linux",
    help="Target client OS for deployment commands.",
)
@click.option("--relay-host", default="185.143.232.10", help="Domestic Iranian VPS IP/hostname (for --mode plan).")
@click.option("--exit-host", default="198.51.100.42", help="Foreign KDN Exit Server IP/hostname (for --mode plan).")
@click.option("--payload-bytes", default=512, type=int, help="Encrypted payload size for --mode live.")
@click.pass_context
def cmd_chinvat_relay(
    ctx: click.Context,
    mode: str,
    scenario: str,
    target_os: str,
    relay_host: str,
    exit_host: str,
    payload_bytes: int,
) -> None:
    """Orchestrate zero-trust Chinvat domestic VPS relays, stealth port-hopping & sinkhole failover."""
    from ..carriers.chinvat_relay import (
        DomesticRelayNode,
        build_chinvat_deployment_plan,
        run_chinvat_scenario,
        run_live_chinvat_chain_test,
    )

    if mode == "plan":
        relay = DomesticRelayNode(node_id="ir-domestic-01", host=relay_host)
        out = build_chinvat_deployment_plan(relay, exit_host=exit_host, platform_target=target_os)
        _emit(out, ctx.obj["json"], title="KDN Chinvat Domestic Relay Deployment Plan")
        return

    if mode == "scenario":
        out = run_chinvat_scenario(scenario=scenario, platform_target=target_os)
        _emit(out, ctx.obj["json"], title=f"KDN Chinvat Relay Scenario ({scenario})")
        return

    out = asyncio.run(run_live_chinvat_chain_test(payload_bytes=payload_bytes, platform_target=target_os))
    _emit(out, ctx.obj["json"], title="KDN Live Chinvat Multi-Hop Relay Verification")


@cli.command("android-adb")
@click.option(
    "--mode",
    type=click.Choice(["verify", "live-adb"]),
    default="verify",
    help="Verification mode: deterministic simulated root device (`verify`) or physically attached ADB device (`live-adb`).",
)
@click.option(
    "--scenario",
    type=click.Choice(["healthy-magisk-hotspot", "netd-drift-private-dns-leak", "unrooted-or-missing-tproxy"]),
    default="netd-drift-private-dns-leak",
    help="Deterministic Rooted Android scenario for --mode verify.",
)
@click.option("--serial", default=None, help="Target ADB device serial for --mode live-adb.")
@click.option("--auto-heal/--no-auto-heal", default=True, help="Automatically heal detected netd/TPROXY/DNS-leak drift.")
@click.option("--deploy-module/--no-deploy-module", default=True, help="Package, SHA-256 verify, and stage Magisk/KernelSU .zip.")
@click.option("--bind-tunnels/--no-bind-tunnels", default=True, help="Bind and verify ADB reverse SOCKS5/DNS & forward telemetry ports.")
@click.option("--dry-run/--execute", default=True, help="Dry-run mode for --mode live-adb (default: dry-run).")
@click.option("--kdn-uid", default=10250, type=int, help="KDN Android UID excluded from TPROXY loop.")
@click.option("--tproxy-port", default=12345, type=int, help="Local TPROXY port on Android.")
@click.option("--dns-port", default=5353, type=int, help="Local KDN DNS listener port on Android.")
@click.option("--hotspot-iface", default="wlan1", help="Android Wi-Fi hotspot interface name.")
@click.pass_context
def cmd_android_adb(
    ctx: click.Context,
    mode: str,
    scenario: str,
    serial: Optional[str],
    auto_heal: bool,
    deploy_module: bool,
    bind_tunnels: bool,
    dry_run: bool,
    kdn_uid: int,
    tproxy_port: int,
    dns_port: int,
    hotspot_iface: str,
) -> None:
    """Audit, verify, auto-heal, and stage Magisk/KernelSU modules & ADB tunnels on Rooted Android (`su`)."""
    from ..platforms.android_adb_bridge import (
        run_android_adb_bridge_verification,
        run_live_android_adb_inspect,
    )

    if mode == "live-adb":
        out = run_live_android_adb_inspect(
            serial=serial,
            auto_heal=auto_heal,
            dry_run=dry_run,
            kdn_uid=kdn_uid,
            tproxy_port=tproxy_port,
            dns_port=dns_port,
            hotspot_iface=hotspot_iface,
        )
        _emit(out, ctx.obj["json"], title="KDN Live Rooted Android ADB Inspection")
        return

    out = run_android_adb_bridge_verification(
        scenario=scenario,
        auto_heal=auto_heal,
        deploy_module=deploy_module,
        bind_tunnels=bind_tunnels,
        kdn_uid=kdn_uid,
        tproxy_port=tproxy_port,
        dns_port=dns_port,
        hotspot_iface=hotspot_iface,
    )
    _emit(out, ctx.obj["json"], title=f"KDN Rooted Android ADB Bridge ({scenario})")



@cli.command("dpi-classify")
@click.option(
    "--mode",
    type=click.Choice(["scenario", "live-probe"]),
    default="scenario",
    help="Run a loopback DPI middlebox scenario or probe a live host without PCAP.",
)
@click.option(
    "--scenario",
    type=click.Choice(
        [
            "mci-rst-injection",
            "irancell-tls-frag-block",
            "filternet-graylist-throttle",
            "tci-dns-http-sinkhole",
            "nin-protocol-whitelist",
            "open-unfiltered",
        ]
    ),
    default="mci-rst-injection",
    help="Loopback DPI signature scenario for --mode scenario.",
)
@click.option("--host", default=None, help="Target host for --mode live-probe.")
@click.option("--port", default=443, type=int, help="Target port for --mode live-probe.")
@click.option("--sni", default=None, help="SNI / Host header to test for --mode live-probe.")
@click.option("--timeout", default=1.5, type=float, help="Per-probe socket timeout in seconds.")
@click.option("--target-os", type=click.Choice(["windows", "linux", "android-root"]), default="linux")
@click.option("--asn", default="AS197207", help="ISP ASN context for PolicyAutoTuner handoff.")
@click.option("--feed-policy/--no-feed-policy", default=True, help="Feed classified signal into AutonomousPolicyController.")
@click.pass_context
def cmd_dpi_classify(
    ctx: click.Context,
    mode: str,
    scenario: str,
    host: Optional[str],
    port: int,
    sni: Optional[str],
    timeout: float,
    target_os: str,
    asn: str,
    feed_policy: bool,
) -> None:
    """Run the v2.15.0 PCAP-Free Live DPI Signature Fingerprinter & Censorship-Block Classifier."""
    from ..probe.dpi_classifier import (
        run_dpi_classifier_scenario_async,
        run_live_dpi_probe_async,
    )

    if mode == "live-probe" and host:
        out = asyncio.run(
            run_live_dpi_probe_async(
                host=host,
                port=port,
                sni=sni,
                timeout=timeout,
                target_os=target_os,
                asn=asn,
                feed_policy_controller=feed_policy,
            )
        )
        _emit(out, ctx.obj["json"], title=f"KDN Live PCAP-Free DPI Classifier ({host}:{port})")
        return

    out = asyncio.run(
        run_dpi_classifier_scenario_async(
            scenario=scenario,
            target_os=target_os,
            asn=asn,
            feed_policy_controller=feed_policy,
        )
    )
    _emit(out, ctx.obj["json"], title=f"KDN PCAP-Free DPI Classifier ({scenario})")



@cli.command("blockcheck")
@click.option(
    "--mode",
    type=click.Choice(["scenario", "live"]),
    default="scenario",
    help="Run a loopback DPI middlebox sweep (`scenario`) or live userspace sweep (`live`).",
)
@click.option(
    "--scenario",
    type=click.Choice(
        [
            "stateless-sni-dpi",
            "stateful-reassembly-dpi",
            "mci-rst-hop-sensitive",
            "http-host-blockpage",
            "quic-initial-dpi",
            "open-unfiltered",
        ]
    ),
    default="stateful-reassembly-dpi",
    help="Loopback middlebox profile for --mode scenario.",
)
@click.option("--host", default=None, help="Target host for --mode live.")
@click.option("--port", default=443, type=int, help="Target port for --mode live.")
@click.option("--sni", default=None, help="Target SNI / Host header to test.")
@click.option("--timeout", default=1.5, type=float, help="Per-trial timeout in seconds.")
@click.option("--target-os", type=click.Choice(["windows", "linux", "android-root"]), default="linux")
@click.option("--asn", default="AS197207", help="ISP ASN context for PolicyAutoTuner handoff.")
@click.option("--dpi-block-class", default=None, help="Optional DPIBlockClass hint from `kdn dpi-classify`.")
@click.option("--feed-policy/--no-feed-policy", default=True, help="Feed discovered strategy into AutonomousPolicyController.")
@click.pass_context
def cmd_blockcheck(
    ctx: click.Context,
    mode: str,
    scenario: str,
    host: Optional[str],
    port: int,
    sni: Optional[str],
    timeout: float,
    target_os: str,
    asn: str,
    dpi_block_class: Optional[str],
    feed_policy: bool,
) -> None:
    """Run v2.16.0 Automated blockcheck-Style Live DPI Desync Auto-Discovery & Cross-Platform Rule Synthesizer."""
    from ..probe.blockcheck import (
        run_blockcheck_scenario_async,
        run_live_blockcheck_async,
    )

    if mode == "live" and host:
        out = asyncio.run(
            run_live_blockcheck_async(
                host=host,
                port=port,
                target_sni=sni,
                target_os=target_os,
                timeout=timeout,
                asn=asn,
                dpi_block_class=dpi_block_class,
                feed_policy_controller=feed_policy,
            )
        )
        _emit(out, ctx.obj["json"], title=f"KDN Live Blockcheck ({host}:{port})")
        return

    out = asyncio.run(
        run_blockcheck_scenario_async(
            scenario=scenario,
            target_sni=sni or "blocked.example.com",
            target_os=target_os,
            asn=asn,
            dpi_block_class=dpi_block_class,
            feed_policy_controller=feed_policy,
        )
    )
    _emit(out, ctx.obj["json"], title=f"KDN Blockcheck ({scenario})")



@cli.command("cdn-scan")
@click.option(
    "--mode",
    type=click.Choice(["scenario", "live"]),
    default="scenario",
    help="Run a loopback multi-CDN anti-stall sweep (`scenario`) or live anycast CIDR scan (`live`).",
)
@click.option(
    "--scenario",
    type=click.Choice(
        [
            "iran-nov2026-cf-throttle",
            "mixed-cloudflare-clean",
            "asiatech-cf-timeout",
            "multi-cdn-healthy",
            "total-cdn-blackout",
        ]
    ),
    default="iran-nov2026-cf-throttle",
    help="Loopback multi-CDN edge scenario for --mode scenario.",
)
@click.option("--providers", default="cloudflare,fastly,gcore", help="Comma-separated CDN providers for --mode live.")
@click.option("--ports", default="443", help="Comma-separated HTTPS ports (e.g. 443,8443).")
@click.option("--sni", default="speed.cloudflare.com", help="Target SNI / Host header to validate.")
@click.option("--max-per-provider", default=6, type=int, help="Stratified CIDR sample count per provider.")
@click.option("--timeout", default=2.0, type=float, help="TCP/TLS connect timeout in seconds.")
@click.option("--stall-timeout", default=1.5, type=float, help="Per-chunk stream-stall watchdog timeout in seconds.")
@click.option("--target-os", type=click.Choice(["windows", "linux", "android-root"]), default="linux")
@click.option("--asn", default="AS197207", help="ISP ASN context for PolicyController handoff.")
@click.option("--top-n", default=5, type=int, help="Number of top clean edges to export.")
@click.option("--feed-policy/--no-feed-policy", default=True, help="Feed CDN throttle/blackout signals into AutonomousPolicyController.")
@click.pass_context
def cmd_cdn_scan(
    ctx: click.Context,
    mode: str,
    scenario: str,
    providers: str,
    ports: str,
    sni: str,
    max_per_provider: int,
    timeout: float,
    stall_timeout: float,
    target_os: str,
    asn: str,
    top_n: int,
    feed_policy: bool,
) -> None:
    """Run v2.17.0 Multi-CDN Clean Anycast Edge IP Scanner & Stall-Resistant Validator."""
    from ..probe.cdn_scanner import (
        run_cdn_scan_scenario_async,
        run_live_cdn_scan_async,
    )

    if mode == "live":
        prov_list = [x.strip() for x in providers.split(",") if x.strip()]
        port_list = [int(x.strip()) for x in ports.split(",") if x.strip()]
        out = asyncio.run(
            run_live_cdn_scan_async(
                providers=prov_list,
                ports=port_list,
                sni=sni,
                max_per_provider=max_per_provider,
                timeout=timeout,
                chunk_stall_timeout=stall_timeout,
                target_os=target_os,
                asn=asn,
                top_n=top_n,
                feed_policy_controller=feed_policy,
            )
        )
        _emit(out, ctx.obj["json"], title=f"KDN Live Multi-CDN Edge Scan ({','.join(prov_list)})")
        return

    out = asyncio.run(
        run_cdn_scan_scenario_async(
            scenario=scenario,
            sni=sni,
            target_os=target_os,
            asn=asn,
            top_n=top_n,
            feed_policy_controller=feed_policy,
        )
    )
    _emit(out, ctx.obj["json"], title=f"KDN Multi-CDN Edge Scan ({scenario})")


@cli.command("hy2")
@click.option(
    "--mode",
    type=click.Choice(["live_test", "synth", "validate"]),
    default="live_test",
    show_default=True,
)
@click.option(
    "--obfs",
    "obfs_mode",
    type=click.Choice(["none", "salamander", "gecko"]),
    default="gecko",
    show_default=True,
)
@click.option("--host", "server_host", default="203.0.113.42", show_default=True)
@click.option("--port", "server_port", default=443, type=int, show_default=True)
@click.option("--sni", default="cdn.aparat.com", show_default=True)
@click.option("--up-mbps", default=50, type=int, show_default=True)
@click.option("--down-mbps", default=100, type=int, show_default=True)
@click.option("--mport", "port_hopping_spec", default="20000-25000", show_default=True)
@click.option("--loss-rate", "simulated_loss_rate", default=0.0, type=float, show_default=True)
@click.option(
    "--os",
    "target_os",
    type=click.Choice(["windows", "linux", "android-root"]),
    default="linux",
    show_default=True,
)
@click.option("--bytes", "payload_bytes", default=2048, type=int, show_default=True)
@click.option("--seed", default=None)
@click.pass_context
def cmd_hy2(
    ctx: click.Context,
    mode: str,
    obfs_mode: str,
    server_host: str,
    server_port: int,
    sni: str,
    up_mbps: int,
    down_mbps: int,
    port_hopping_spec: str,
    simulated_loss_rate: float,
    target_os: str,
    payload_bytes: int,
    seed: Optional[str],
) -> None:
    """Hysteria 2 (Salamander/Gecko, HTTP/3 233 HyOK, Brutal CC & port hopping) live test or config synthesizer."""
    from ..carriers.hysteria2 import (
        Hysteria2Config,
        run_live_hysteria2_test,
        synthesize_hysteria2_bundle,
        validate_hysteria2_config,
    )

    if mode == "synth":
        res = synthesize_hysteria2_bundle(
            server_host=server_host,
            server_port=server_port,
            sni=sni,
            obfs_mode=obfs_mode,
            up_mbps=up_mbps,
            down_mbps=down_mbps,
            port_hopping_spec=port_hopping_spec,
            target_os=target_os,
            seed=seed,
        )
    elif mode == "validate":
        cfg = Hysteria2Config(
            host=server_host,
            port=server_port,
            sni=sni,
            obfs_mode=obfs_mode,
            up_mbps=up_mbps,
            down_mbps=down_mbps,
            port_hopping_spec=port_hopping_spec,
        )
        res = {"config": cfg.to_dict(), "validation": validate_hysteria2_config(cfg)}
    else:
        res = asyncio.run(
            run_live_hysteria2_test(
                obfs_mode=obfs_mode,
                payload_bytes=payload_bytes,
                simulated_loss_rate=simulated_loss_rate,
                up_mbps=up_mbps,
                down_mbps=down_mbps,
                target_os=target_os,
                seed=seed or "kdn-v219-hy2",
            )
        )
    _emit(res, ctx.obj["json"], title=f"KDN-Hysteria2 ({mode} / {obfs_mode})")


@cli.command("awg2")
@click.option(
    "--mode",
    type=click.Choice(["live-test", "synth"]),
    default="live-test",
    help="Run live encrypted UDP loopback test (`live-test`) or synthesize awg0.conf configs (`synth`).",
)
@click.option(
    "--version",
    "awg_version",
    type=click.Choice(["awg-2.0", "awg-3.1"]),
    default="awg-2.0",
    help="AmneziaWG protocol profile (awg-2.0 dynamic H1-H4 ranges or awg-3.1 HeaderProtectionKey).",
)
@click.option(
    "--cps",
    "cps_preset",
    type=click.Choice(["quic_initial", "dns_reply", "sip_invite", "stun_binding", "dtls_hello"]),
    default="quic_initial",
    help="CPS I1-I5 pre-handshake protocol mimicry preset.",
)
@click.option("--server-host", default="203.0.113.42", help="Server endpoint IP/hostname for --mode synth.")
@click.option("--server-port", default=443, type=int, help="Server UDP port (443/80/5353/8443).")
@click.option("--iran-split-tunnel/--full-tunnel", default=True, help="Use Iran-aware split-tunnel AllowedIPs.")
@click.option(
    "--target-os",
    type=click.Choice(["windows", "linux", "android-root"]),
    default="linux",
    help="Target OS for launch & firewall commands.",
)
@click.option("--payload-bytes", default=2048, type=int, help="Encrypted loopback payload size for --mode live-test.")
@click.option("--seed", default=None, help="Optional deterministic seed for reproducible parameters.")
@click.pass_context
def cmd_awg2(
    ctx: click.Context,
    mode: str,
    awg_version: str,
    cps_preset: str,
    server_host: str,
    server_port: int,
    iran_split_tunnel: bool,
    target_os: str,
    payload_bytes: int,
    seed: Optional[str],
) -> None:
    """Run v2.18.0 AmneziaWG 2.0 / 3.1 Obfuscated UDP Carrier, CPS Signature Engine & Config Synthesizer."""
    from ..carriers.amneziawg_v2 import (
        run_live_amneziawg_v2_test,
        synthesize_awg_v2_bundle,
    )

    if mode == "synth":
        out = synthesize_awg_v2_bundle(
            version=awg_version,
            cps_preset=cps_preset,
            server_host=server_host,
            server_port=server_port,
            iran_split_tunnel=iran_split_tunnel,
            target_os=target_os,
            seed=seed,
        )
        _emit(out, ctx.obj["json"], title=f"KDN AmneziaWG {awg_version} Config Bundle ({cps_preset})")
        return

    out = asyncio.run(
        run_live_amneziawg_v2_test(
            version=awg_version,
            cps_preset=cps_preset,
            payload_bytes=payload_bytes,
            target_os=target_os,
            seed=seed or "kdn-v218-selftest",
        )
    )
    _emit(out, ctx.obj["json"], title=f"KDN AmneziaWG {awg_version} Live UDP Loopback ({cps_preset})")


@cli.command("udp-failover-test")
@click.option(
    "--mode",
    type=click.Choice(["live_test", "policy_drill", "failover_drill"]),
    default="live_test",
    show_default=True,
)
@click.option("--payload-bytes", type=int, default=1024, show_default=True)
@click.option("--loss-rate", type=float, default=0.15, show_default=True)
@click.option(
    "--target-os",
    type=click.Choice(["windows", "linux", "android-root"]),
    default="linux",
    show_default=True,
)
@click.pass_context
def cmd_udp_failover_test(
    ctx: click.Context,
    mode: str,
    payload_bytes: int,
    loss_rate: float,
    target_os: str,
) -> None:
    """Run 3-tier FakeHTTP -> Hysteria 2 (Gecko/Brutal) -> AmneziaWG 2.0/3.1 failover verification."""
    if mode == "policy_drill":
        from ..router.policy_controller import run_policy_autotuner_scenario

        res = run_policy_autotuner_scenario(
            scenario="cellular-loss-udp-escalation", target_os=target_os
        )
    elif mode == "failover_drill":
        from ..router.failover_daemon import run_failover_drill

        res = run_failover_drill(scenario="high-loss-cellular-blackout")
    else:
        from ..router.live_runtime import run_live_udp_obfs_failover_test

        res = asyncio.run(
            run_live_udp_obfs_failover_test(
                payload_bytes=payload_bytes,
                simulated_loss_rate=loss_rate,
            )
        )
    _emit(res, ctx.obj["json"], title=f"KDN UDP Obfs Failover ({mode})")



@cli.command("ech-bootstrap")
@click.option(
    "--mode",
    type=click.Choice(["live-test", "synth", "scenario"]),
    default="live-test",
    show_default=True,
)
@click.option("--inner-sni", default="blocked-news.org", show_default=True)
@click.option("--public-name", default="cloudflare-ech.com", show_default=True)
@click.option("--doh", default="https://1.1.1.1/dns-query", show_default=True)
@click.option(
    "--scenario",
    type=click.Choice(["iran-dns-type65-stripped", "russia-tspu-ech-dropped", "doh-blocked-chinvat-rescue", "open-ech-native"]),
    default="iran-dns-type65-stripped",
    show_default=True,
)
@click.option(
    "--os",
    "target_os",
    type=click.Choice(["windows", "linux", "android-root"]),
    default="linux",
    show_default=True,
)
@click.option("--seed", default=None)
@click.pass_context
def cmd_ech_bootstrap(
    ctx: click.Context,
    mode: str,
    inner_sni: str,
    public_name: str,
    doh: str,
    scenario: str,
    target_os: str,
    seed: Optional[str],
) -> None:
    """Run RFC 9849 ECH + DNS Type 65 HTTPS RR + RFC 8484 DoH bootstrap verification or synthesis."""
    from ..evasion.ech_bootstrap import (
        classify_ech_censorship_scenario,
        run_live_ech_bootstrap_test,
        synthesize_ech_bundle,
    )

    if mode == "synth":
        res = synthesize_ech_bundle(
            public_name=public_name,
            inner_sni=inner_sni,
            doh_endpoint=doh,
            target_os=target_os,
            seed=seed,
        )
    elif mode == "scenario":
        res = classify_ech_censorship_scenario(
            scenario=scenario,
            target_os=target_os,
            inner_sni=inner_sni,
            public_name=public_name,
        )
    else:
        res = asyncio.run(
            run_live_ech_bootstrap_test(
                inner_sni=inner_sni,
                public_name=public_name,
                seed=seed or "kdn-v221-ech",
            )
        )
    _emit(res, ctx.obj["json"], title=f"KDN ECH Bootstrap ({mode})")


@cli.command("ech-splithttp-test")
@click.option(
    "--mode",
    type=click.Choice(["live-test", "policy-drill", "combined"]),
    default="combined",
    show_default=True,
)
@click.option("--inner-sni", default="blocked-news.org", show_default=True)
@click.option("--public-name", default="cloudflare-ech.com", show_default=True)
@click.option("--payload-bytes", default=1024, show_default=True, type=int)
@click.option(
    "--os",
    "target_os",
    type=click.Choice(["windows", "linux", "android-root"]),
    default="linux",
    show_default=True,
)
@click.pass_context
def cmd_ech_splithttp_test(
    ctx: click.Context,
    mode: str,
    inner_sni: str,
    public_name: str,
    payload_bytes: int,
    target_os: str,
) -> None:
    """Run live DoH + ECH-wrapped SplitHTTP loopback and ECH policy upgrade / TSPU pivot drill."""
    from ..carriers.splithttp_tls import run_live_ech_splithttp_test
    from ..router.policy_controller import run_policy_autotuner_scenario

    if mode == "live-test":
        res = asyncio.run(
            run_live_ech_splithttp_test(
                inner_sni=inner_sni,
                public_name=public_name,
                payload_bytes=payload_bytes,
            )
        )
    elif mode == "policy-drill":
        res = run_policy_autotuner_scenario(
            scenario="ech-doh-upgrade-and-tspu-pivot",
            target_os=target_os,
        )
    else:
        live_res = asyncio.run(
            run_live_ech_splithttp_test(
                inner_sni=inner_sni,
                public_name=public_name,
                payload_bytes=payload_bytes,
            )
        )
        drill_res = run_policy_autotuner_scenario(
            scenario="ech-doh-upgrade-and-tspu-pivot",
            target_os=target_os,
        )
        res = {
            "passed": bool(live_res.get("passed")) and bool(drill_res.get("passed")),
            "mode": "combined",
            "live_ech_splithttp": live_res,
            "policy_drill": drill_res,
        }
    _emit(res, ctx.obj["json"], title=f"KDN ECH SplitHTTP ({mode})")


@cli.command("dns-race")
@click.option(
    "--mode",
    type=click.Choice(["live-test", "scenario", "combined"], case_sensitive=False),
    default="live-test",
    show_default=True,
    help="Run live 5-server multi-protocol race, selective-ISP scenario, or both.",
)
@click.option(
    "--scenario",
    type=click.Choice(
        [
            "russia-aug2026-doh-dot-block",
            "iran-filternet-isp-selective",
            "total-doh-dot-block-chinvat-only",
        ],
        case_sensitive=False,
    ),
    default="russia-aug2026-doh-dot-block",
    show_default=True,
)
@click.option("--domain", default="blocked-news.org", show_default=True)
@click.option("--public-name", default="cloudflare-ech.com", show_default=True)
@click.option("--verify-splithttp/--no-verify-splithttp", default=True, show_default=True)
@click.option("--payload-bytes", default=512, show_default=True, type=int)
@click.option("--os", "target_os", type=click.Choice(["linux", "windows", "android-root"]), default="linux", show_default=True)
@click.pass_context
def cmd_dns_race(
    ctx: click.Context,
    mode: str,
    scenario: str,
    domain: str,
    public_name: str,
    verify_splithttp: bool,
    payload_bytes: int,
    target_os: str,
) -> None:
    """Race DoH/DoT/DoQ/Chinvat encrypted DNS providers, classify ISP blocks & rescue ECH Type 65."""
    from ..probe.encrypted_dns_racer import (
        run_encrypted_dns_race_scenario,
        run_live_encrypted_dns_race_test,
    )

    m = mode.lower()
    if m == "scenario":
        res = run_encrypted_dns_race_scenario(
            scenario=scenario.lower(),
            domain=domain,
            target_os=target_os,
            feed_policy_controller=True,
        )
    elif m == "combined":
        live_res = asyncio.run(
            run_live_encrypted_dns_race_test(
                domain=domain,
                public_name=public_name,
                verify_splithttp=verify_splithttp,
                payload_bytes=payload_bytes,
                target_os=target_os,
                feed_policy_controller=True,
            )
        )
        scen_res = run_encrypted_dns_race_scenario(
            scenario=scenario.lower(),
            domain=domain,
            target_os=target_os,
            feed_policy_controller=True,
        )
        res = {
            "passed": bool(live_res.get("passed") and scen_res.get("passed")),
            "mode": "combined",
            "live_race": live_res,
            "scenario_race": scen_res,
        }
    else:
        res = asyncio.run(
            run_live_encrypted_dns_race_test(
                domain=domain,
                public_name=public_name,
                verify_splithttp=verify_splithttp,
                payload_bytes=payload_bytes,
                target_os=target_os,
                feed_policy_controller=True,
            )
        )
    _emit(res, ctx.obj["json"], title=f"KDN Encrypted DNS Racer ({mode})")


@cli.command("dns-proxy")
@click.option(
    "--mode",
    type=click.Choice(["live-test", "scenario", "combined", "serve"], case_sensitive=False),
    default="live-test",
    show_default=True,
    help="Verify FakeIP+anti-poisoning+ECH stub proxy live, run a deterministic scenario, or serve locally.",
)
@click.option(
    "--scenario",
    type=click.Choice(
        [
            "iran-isp-sinkhole-shield",
            "fakeip-socks5-zero-leak",
            "ech-type65-cache-and-racer-failover",
        ],
        case_sensitive=False,
    ),
    default="iran-isp-sinkhole-shield",
    show_default=True,
)
@click.option("--host", default="127.0.0.1", show_default=True)
@click.option("--port", default=5353, type=int, show_default=True)
@click.option("--domain", default="blocked-news.org", show_default=True)
@click.option("--domestic-domain", default="cdn.aparat.com", show_default=True)
@click.option("--public-name", default="cloudflare-ech.com", show_default=True)
@click.option("--os", "target_os", type=click.Choice(["linux", "windows", "android-root"]), default="linux", show_default=True)
@click.pass_context
def cmd_dns_proxy(
    ctx: click.Context,
    mode: str,
    scenario: str,
    host: str,
    port: int,
    domain: str,
    domestic_domain: str,
    public_name: str,
    target_os: str,
) -> None:
    """Run or verify the v2.24.0 Censorship-Resistant Local Stub DNS Proxy (FakeIP + Sinkhole Shield + ECH Cache)."""
    from ..apps.dns_proxy import (
        DNSProxyConfig,
        KDNCensorshipResistantDNSProxy,
        run_dns_proxy_scenario,
        run_live_dns_proxy_verification,
    )

    m = mode.lower()
    if m == "serve":
        async def _serve() -> None:
            proxy = KDNCensorshipResistantDNSProxy(
                config=DNSProxyConfig(host=host, port=port, target_os=target_os)
            )
            await proxy.start()
            console.print(
                f"[bold green]KDN Stub DNS Proxy (FakeIP 198.18.0.0/15) listening on "
                f"{host}:{proxy.bound_udp_port} (UDP) / {proxy.bound_tcp_port} (TCP)[/bold green]"
            )
            try:
                while True:
                    await asyncio.sleep(3600)
            finally:
                await proxy.stop()

        asyncio.run(_serve())
        return

    if m == "scenario":
        res = run_dns_proxy_scenario(
            scenario=scenario.lower(),
            domain=domain,
            target_os=target_os,
            feed_policy_controller=True,
        )
    elif m == "combined":
        live_res = asyncio.run(
            run_live_dns_proxy_verification(
                domain=domain,
                domestic_domain=domestic_domain,
                public_name=public_name,
                target_os=target_os,
                feed_policy_controller=True,
            )
        )
        scen_res = run_dns_proxy_scenario(
            scenario=scenario.lower(),
            domain=domain,
            target_os=target_os,
            feed_policy_controller=True,
        )
        res = {
            "passed": bool(live_res.get("passed") and scen_res.get("passed")),
            "mode": "combined",
            "live_verification": live_res,
            "scenario_verification": scen_res,
        }
    else:
        res = asyncio.run(
            run_live_dns_proxy_verification(
                domain=domain,
                domestic_domain=domestic_domain,
                public_name=public_name,
                target_os=target_os,
                feed_policy_controller=True,
            )
        )
    _emit(res, ctx.obj["json"], title=f"KDN Censorship-Resistant Stub DNS Proxy ({mode})")



@cli.command("leak-audit")
@click.option(
    "--mode",
    type=click.Choice(["live-test", "scenario", "combined"], case_sensitive=False),
    default="live-test",
    show_default=True,
    help="Run live loopback TUN/FakeIP leak audit, deterministic scenario, or both.",
)
@click.option(
    "--scenario",
    type=click.Choice(
        [
            "iran-android-tproxy-hardened",
            "windows-windivert-nrpt-strict",
            "linux-nftables-tun-strict-route",
            "exposed-partial-vpn-audit",
        ],
        case_sensitive=False,
    ),
    default="iran-android-tproxy-hardened",
    show_default=True,
)
@click.option("--domain", default="blocked-press.org", show_default=True)
@click.option("--os", "target_os", type=click.Choice(["linux", "windows", "android-root"]), default="linux", show_default=True)
@click.option("--simulate-exposed", is_flag=True, default=False, help="Simulate unhardened host leaks to verify detection & policy kill-switch lock-in.")
@click.pass_context
def cmd_leak_audit(
    ctx: click.Context,
    mode: str,
    scenario: str,
    domain: str,
    target_os: str,
    simulate_exposed: bool,
) -> None:
    """Run the v2.25.0 Live TUN-to-FakeIP Bridge & Multi-Vector Leak Self-Audit (49th CLI command)."""
    from ..apps.tun_leak_audit import (
        run_live_tun_leak_audit,
        run_tun_leak_audit_scenario,
    )

    m = mode.lower()
    if m == "scenario":
        res = run_tun_leak_audit_scenario(
            scenario=scenario.lower(),
            domain=domain,
            target_os=target_os,
        )
    elif m == "combined":
        live_res = asyncio.run(
            run_live_tun_leak_audit(
                domain=domain,
                target_os=target_os,
                simulate_exposed=simulate_exposed,
                feed_policy_controller=True,
            )
        )
        scen_res = run_tun_leak_audit_scenario(
            scenario=scenario.lower(),
            domain=domain,
            target_os=target_os,
        )
        res = {
            "passed": bool(live_res.get("passed") and scen_res.get("passed")),
            "mode": "combined",
            "live_audit": live_res,
            "scenario_audit": scen_res,
        }
    else:
        res = asyncio.run(
            run_live_tun_leak_audit(
                domain=domain,
                target_os=target_os,
                simulate_exposed=simulate_exposed,
                feed_policy_controller=True,
            )
        )
    _emit(res, ctx.obj["json"], title=f"KDN TUN/FakeIP Leak Self-Audit ({m})")


@cli.command("split-tunnel")
@click.option(
    "--mode",
    type=click.Choice(["live-test", "compile"], case_sensitive=False),
    default="live-test",
    show_default=True,
    help="Run live FakeIP/app flow inspector loopback test or compile-only cross-platform rules.",
)
@click.option(
    "--scenario",
    type=click.Choice(
        [
            "iran-nin-banking-direct",
            "android-root-per-uid-tproxy",
            "linux-cgroupv2-split",
            "windows-process-strict-tunnel",
        ],
        case_sensitive=False,
    ),
    default="iran-nin-banking-direct",
    show_default=True,
)
@click.option("--os", "target_os", type=click.Choice(["linux", "windows", "android-root"]), default=None)
@click.pass_context
def cmd_split_tunnel(
    ctx: click.Context,
    mode: str,
    scenario: str,
    target_os: Optional[str],
) -> None:
    """Run the v2.26.0 Live Per-App Split-Tunnel Rule Compiler & Real-Time Flow Inspector (50th CLI command)."""
    from ..router.split_tunnel import (
        run_live_split_tunnel_test,
        run_split_tunnel_compile_only,
    )

    m = mode.lower()
    if m == "compile":
        res = run_split_tunnel_compile_only(scenario=scenario.lower(), target_os=target_os)
    else:
        res = asyncio.run(
            run_live_split_tunnel_test(
                scenario=scenario.lower(),
                target_os=target_os,
                feed_policy_controller=True,
            )
        )
    _emit(res, ctx.obj["json"], title=f"KDN Per-App Split-Tunnel & Flow Inspector ({m})")


@cli.command("ruleset-compile")
@click.option(
    "--mode",
    type=click.Choice(["live-test", "compile"], case_sensitive=False),
    default="live-test",
    show_default=True,
    help="Run live signed delta hot-reload verification or compile-only multi-format GeoIP/GeoSite export.",
)
@click.option(
    "--profile",
    type=click.Choice(
        [
            "iran-nin-full",
            "iran-banking-minimal",
            "iran-nin-blackout-strict",
            "dual-stack-custom",
        ],
        case_sensitive=False,
    ),
    default="iran-nin-full",
    show_default=True,
)
@click.option(
    "--os",
    "target_os",
    type=click.Choice(["linux", "windows", "android-root"]),
    default="linux",
    show_default=True,
)
@click.pass_context
def cmd_ruleset_compile(
    ctx: click.Context,
    mode: str,
    profile: str,
    target_os: str,
) -> None:
    """Run the v2.27.0 Live GeoIP/GeoSite Rule-Set Compiler & Iran NIN Whitelist Auto-Updater (51st CLI command)."""
    from ..router.ruleset_compiler import (
        run_live_ruleset_update_test,
        run_ruleset_compile_only,
    )

    m = mode.lower()
    if m == "compile":
        res = run_ruleset_compile_only(profile=profile.lower(), target_os=target_os)
    else:
        res = asyncio.run(
            run_live_ruleset_update_test(
                profile=profile.lower(),
                target_os=target_os,
                feed_policy_controller=True,
            )
        )
    _emit(res, ctx.obj["json"], title=f"KDN GeoIP/GeoSite Rule-Set Compiler ({m})")


@cli.command("sub-sync")
@click.option(
    "--mode",
    type=click.Choice(["live-test", "compile"], case_sensitive=False),
    default="live-test",
    show_default=True,
    help="Run live OOB DNS-TXT subscription sync + handshake probe/pruning or compile-only export.",
)
@click.option(
    "--profile",
    type=click.Choice(
        [
            "iran-blackout-resilient",
            "reality-hysteria2-core",
            "tor-oob-bridges",
            "mixed-multi-carrier",
        ],
        case_sensitive=False,
    ),
    default="iran-blackout-resilient",
    show_default=True,
)
@click.option(
    "--os",
    "target_os",
    type=click.Choice(["linux", "windows", "android-root"]),
    default="linux",
    show_default=True,
)
@click.pass_context
def cmd_sub_sync(
    ctx: click.Context,
    mode: str,
    profile: str,
    target_os: str,
) -> None:
    """Run the v2.28.0 Autonomous OOB Bridge & Carrier Subscription Sync Engine (52nd CLI command)."""
    from ..router.subscription_sync import (
        run_live_subscription_sync_test,
        run_subscription_compile_only,
    )

    m = mode.lower()
    if m == "compile":
        res = run_subscription_compile_only(profile=profile.lower(), target_os=target_os)
    else:
        res = asyncio.run(
            run_live_subscription_sync_test(
                profile=profile.lower(),
                target_os=target_os,
                feed_policy_controller=True,
            )
        )
    _emit(res, ctx.obj["json"], title=f"KDN OOB Bridge & Carrier Subscription Sync ({m})")




@cli.command("observability")
@click.option(
    "--mode",
    type=click.Choice(["live-test", "plan"], case_sensitive=False),
    default="live-test",
    show_default=True,
)
@click.option(
    "--preset",
    type=click.Choice(
        ["iran-nin-2026-escalation", "cellular-udp-throttle-storm", "multi-vector-dpi-middlebox"],
        case_sensitive=False,
    ),
    default="iran-nin-2026-escalation",
    show_default=True,
)
@click.option(
    "--os",
    "target_os",
    type=click.Choice(["linux", "windows", "android-root"], case_sensitive=False),
    default="linux",
    show_default=True,
)
@click.option("--feed-policy/--no-feed-policy", default=True, show_default=True)
@click.pass_context
def cmd_observability(
    ctx: click.Context,
    mode: str,
    preset: str,
    target_os: str,
    feed_policy: bool,
) -> None:
    """v2.32.0: Run PCAP-Free Censorship Incident Replay & Prometheus/OTLP Exporter."""
    from ..gui.observability import (
        run_live_observability_replay_test,
        run_observability_plan,
    )

    norm_mode = mode.lower().replace("-", "_")
    if norm_mode == "plan":
        res = run_observability_plan(preset=preset.lower(), target_os=target_os.lower())
    else:
        res = asyncio.run(
            run_live_observability_replay_test(
                preset=preset.lower(),
                target_os=target_os.lower(),
                feed_policy_controller=feed_policy,
            )
        )
    _emit(res, ctx.obj["json"], title=f"KDN Observability & Incident Replay ({preset.lower()})")


if __name__ == "__main__":
    cli()


@cli.command("migrate-session")
@click.option(
    "--mode",
    type=click.Choice(["live-test", "compile"], case_sensitive=False),
    default="live-test",
    show_default=True,
    help="Run live QUICstep/Stork UDP loopback migration + stall resumption or compile-only configs.",
)
@click.option(
    "--profile",
    type=click.Choice(
        [
            "quicstep-post-handshake",
            "stork-post-headers",
            "iran-graylist-resumption",
            "mobile-nat-rebind",
        ],
        case_sensitive=False,
    ),
    default="stork-post-headers",
    show_default=True,
)
@click.option(
    "--os",
    "target_os",
    type=click.Choice(["linux", "windows", "android-root"]),
    default="linux",
    show_default=True,
)
@click.option("--payload-bytes", type=int, default=8192, show_default=True)
@click.pass_context
def cmd_migrate_session(
    ctx: click.Context,
    mode: str,
    profile: str,
    target_os: str,
    payload_bytes: int,
) -> None:
    """Run the v2.29.0 Live QUICstep/Stork Connection Migration & Stall Resumption Engine (53rd CLI command)."""
    from ..router.session_migration import (
        run_live_session_migration_test,
        run_session_migration_compile_only,
    )

    m = mode.lower()
    if m == "compile":
        res = run_session_migration_compile_only(profile=profile.lower(), target_os=target_os)
    else:
        res = asyncio.run(
            run_live_session_migration_test(
                profile=profile.lower(),
                target_os=target_os,
                payload_bytes=payload_bytes,
                feed_policy_controller=True,
            )
        )
    _emit(res, ctx.obj["json"], title=f"KDN QUICstep/Stork Session Migration ({m})")


@cli.command("chaos-test")
@click.option(
    "--mode",
    type=click.Choice(["live-test", "live_test", "plan"], case_sensitive=False),
    default="live-test",
    show_default=True,
)
@click.option(
    "--suite",
    type=click.Choice(
        [
            "iran-2026-stealth-blackout",
            "total-dpi-protocol-sabotage",
            "mobile-android-root-blackout",
            "full-stack-ci-regression",
            "asymmetric-cdn-and-tls-in-tls-dpi",
        ],
        case_sensitive=False,
    ),
    default="iran-2026-stealth-blackout",
    show_default=True,
)
@click.option(
    "--os",
    "target_os",
    type=click.Choice(["linux", "windows", "android-root"]),
    default="linux",
    show_default=True,
)
@click.option("--min-score", type=float, default=85.0, show_default=True)
@click.pass_context
def cmd_chaos_test(
    ctx: click.Context,
    mode: str,
    suite: str,
    target_os: str,
    min_score: float,
) -> None:
    """Run the v2.30.0 Automated Censorship Chaos & Multi-Fault Resilience Harness (54th CLI command)."""
    from ..probe.chaos_harness import (
        run_chaos_plan_only,
        run_live_chaos_suite,
    )

    m = mode.lower().replace("-", "_")
    if m == "plan":
        res = run_chaos_plan_only(suite=suite.lower(), target_os=target_os, min_score=min_score)
    else:
        res = asyncio.run(
            run_live_chaos_suite(
                suite=suite.lower(),
                target_os=target_os,
                min_score=min_score,
                feed_policy_controller=True,
            )
        )
    _emit(res, ctx.obj["json"], title=f"KDN Censorship Chaos Harness ({suite.lower()})")

@cli.command("oob-rendezvous")
@click.option(
    "--mode",
    type=click.Choice(["live-test", "plan"], case_sensitive=False),
    default="live-test",
    show_default=True,
)
@click.option(
    "--channel",
    type=click.Choice(["all", "fountain-qr", "acoustic-fsk", "lan-udp"], case_sensitive=False),
    default="all",
    show_default=True,
)
@click.option(
    "--acoustic-profile",
    type=click.Choice(["audible", "ultrasound"], case_sensitive=False),
    default="audible",
    show_default=True,
)
@click.option(
    "--os",
    "target_os",
    type=click.Choice(["linux", "windows", "android-root"]),
    default="linux",
    show_default=True,
)
@click.option("--drop-rate", type=float, default=0.30, show_default=True)
@click.pass_context
def cmd_oob_rendezvous(
    ctx: click.Context,
    mode: str,
    channel: str,
    acoustic_profile: str,
    target_os: str,
    drop_rate: float,
) -> None:
    """Run the v2.31.0 Air-Gapped OOB Bootstrap Rendezvous (Fountain QR, Acoustic FSK, LAN UDP) (55th CLI command)."""
    from ..carriers.oob_rendezvous import (
        run_live_oob_rendezvous_test,
        run_oob_rendezvous_plan,
    )

    m = mode.lower().replace("-", "_")
    if m == "plan":
        res = run_oob_rendezvous_plan(
            channel=channel.lower(),
            target_os=target_os,
            acoustic_profile=acoustic_profile.lower(),
        )
    else:
        res = asyncio.run(
            run_live_oob_rendezvous_test(
                channel=channel.lower(),
                target_os=target_os,
                acoustic_profile=acoustic_profile.lower(),
                qr_drop_rate=drop_rate,
                feed_policy_controller=True,
            )
        )
    _emit(res, ctx.obj["json"], title=f"KDN Air-Gapped OOB Rendezvous ({channel.lower()})")


@cli.command("triage")
@click.option(
    "--mode",
    type=click.Choice(["execute", "compile"], case_sensitive=False),
    default="execute",
    show_default=True,
)
@click.option(
    "--preset",
    type=click.Choice(
        [
            "iran-nin-2026-escalation",
            "cellular-udp-throttle-storm",
            "multi-vector-dpi-middlebox",
            "regional-isp-sni-whitelist-lockdown",
            "asymmetric-cdn-upload-throttle-and-tls-dpi",
        ],
        case_sensitive=False,
    ),
    default="iran-nin-2026-escalation",
    show_default=True,
)
@click.option(
    "--autonomy",
    "autonomy_level",
    type=click.Choice(["read-only", "dry-run", "supervised"], case_sensitive=False),
    default="supervised",
    show_default=True,
)
@click.option(
    "--os",
    "target_os",
    type=click.Choice(["linux", "windows", "android-root"], case_sensitive=False),
    default="linux",
    show_default=True,
)
@click.option("--approve-high-risk/--no-approve-high-risk", default=False, show_default=True)
@click.option("--execute-mcp/--no-execute-mcp", default=False, show_default=True)
@click.option("--feed-policy/--no-feed-policy", default=True, show_default=True)
@click.pass_context
def cmd_triage(
    ctx: click.Context,
    mode: str,
    preset: str,
    autonomy_level: str,
    target_os: str,
    approve_high_risk: bool,
    execute_mcp: bool,
    feed_policy: bool,
) -> None:
    """Run the v2.33.0 Local AI Incident Triage & Autonomous Recovery Playbook Compiler (57th CLI command)."""
    from ..mcp.triage_playbook import (
        run_live_triage_playbook_test,
        run_triage_compile,
    )

    m = mode.lower().replace("-", "_")
    auto_norm = autonomy_level.lower().replace("-", "_")
    if m == "compile":
        res = run_triage_compile(
            preset=preset.lower(),
            target_os=target_os.lower(),
            autonomy_level=auto_norm,
        )
    else:
        res = asyncio.run(
            run_live_triage_playbook_test(
                preset=preset.lower(),
                target_os=target_os.lower(),
                autonomy_level=auto_norm,
                approve_high_risk=approve_high_risk,
                execute_mcp=execute_mcp,
                feed_policy_controller=feed_policy,
            )
        )
    _emit(res, ctx.obj["json"], title=f"KDN Local AI Incident Triage ({preset.lower()})")

@cli.command("bandit")
@click.option(
    "--mode",
    type=click.Choice(["simulate", "select"], case_sensitive=False),
    default="simulate",
    show_default=True,
)
@click.option(
    "--scenario",
    type=click.Choice(
        [
            "iran-evening-dpi-shift",
            "irancell-cellular-udp-loss",
            "tci-nin-whitelist-lockdown",
            "shatel-quic-throttle-recovery",
        ],
        case_sensitive=False,
    ),
    default="iran-evening-dpi-shift",
    show_default=True,
)
@click.option(
    "--algorithm",
    type=click.Choice(["discounted-thompson", "discounted-ucb1"], case_sensitive=False),
    default="discounted-thompson",
    show_default=True,
)
@click.option("--asn", default="AS197207", show_default=True)
@click.option("--regime", default="SNI_DPI_FILTERED", show_default=True)
@click.option(
    "--time-bucket",
    type=click.Choice(["off_peak", "daytime", "peak_evening", "midnight_window"], case_sensitive=False),
    default="peak_evening",
    show_default=True,
)
@click.option(
    "--os",
    "target_os",
    type=click.Choice(["linux", "windows", "android-root"], case_sensitive=False),
    default="linux",
    show_default=True,
)
@click.option("--rounds", "rounds_per_phase", type=int, default=36, show_default=True)
@click.option("--gamma", "discount_gamma", type=float, default=0.96, show_default=True)
@click.option("--feed-policy/--no-feed-policy", default=True, show_default=True)
@click.pass_context
def cmd_bandit(
    ctx: click.Context,
    mode: str,
    scenario: str,
    algorithm: str,
    asn: str,
    regime: str,
    time_bucket: str,
    target_os: str,
    rounds_per_phase: int,
    discount_gamma: float,
    feed_policy: bool,
) -> None:
    """Run the v2.34.0 Multi-Armed Bandit Adaptive Carrier & Evasion Selector (58th CLI command)."""
    from ..router.bandit_selector import (
        run_bandit_select,
        run_live_bandit_simulation,
    )

    m = mode.lower().replace("-", "_")
    alg_norm = algorithm.lower().replace("-", "_")
    if m == "select":
        res = run_bandit_select(
            asn=asn,
            regime=regime,
            time_bucket=time_bucket.lower(),
            target_os=target_os.lower(),
            algorithm=alg_norm,
            discount_gamma=discount_gamma,
        )
    else:
        res = asyncio.run(
            run_live_bandit_simulation(
                scenario=scenario.lower(),
                algorithm=alg_norm,
                rounds_per_phase=rounds_per_phase,
                discount_gamma=discount_gamma,
                target_os=target_os.lower(),
                feed_policy_controller=feed_policy,
            )
        )
    _emit(res, ctx.obj["json"], title=f"KDN Multi-Armed Bandit Selector ({alg_norm})")

@cli.command("anytls")
@click.option(
    "--mode",
    type=click.Choice(["test", "synth"], case_sensitive=False),
    default="test",
    show_default=True,
)
@click.option(
    "--preset",
    "padding_preset",
    type=click.Choice(["default", "aggressive-iran-dpi", "low-overhead-mobile"], case_sensitive=False),
    default="default",
    show_default=True,
)
@click.option("--sni", default="cdn.cloudflare.net", show_default=True)
@click.option("--server", default="edge.example.org", show_default=True)
@click.option("--port", type=int, default=8445, show_default=True)
@click.option("--min-idle", "min_idle_session", type=int, default=5, show_default=True)
@click.option(
    "--os",
    "target_os",
    type=click.Choice(["linux", "windows", "android-root"], case_sensitive=False),
    default="linux",
    show_default=True,
)
@click.option("--feed-policy/--no-feed-policy", default=True, show_default=True)
@click.pass_context
def cmd_anytls(
    ctx: click.Context,
    mode: str,
    padding_preset: str,
    sni: str,
    server: str,
    port: int,
    min_idle_session: int,
    target_os: str,
    feed_policy: bool,
) -> None:
    """Run the v2.35.0 KDN-AnyTLS TLS-in-TLS anti-fingerprinting carrier (59th CLI command)."""
    from ..carriers.anytls import run_live_anytls_test, synthesize_anytls_bundle

    m = mode.lower()
    if m == "synth":
        res = synthesize_anytls_bundle(
            server=server,
            port=port,
            sni=sni,
            padding_preset=padding_preset.lower(),
            min_idle_session=min_idle_session,
            target_os=target_os.lower(),
        )
    else:
        res = asyncio.run(
            run_live_anytls_test(
                padding_preset=padding_preset.lower(),
                sni=sni,
                target_os=target_os.lower(),
                min_idle_session=min_idle_session,
                feed_policy_controller=feed_policy,
            )
        )
    _emit(res, ctx.obj["json"], title=f"KDN-AnyTLS Carrier ({padding_preset})")


@cli.command("tls-failover-test")
@click.option(
    "--mode",
    type=click.Choice(["live_test", "failover_drill", "bandit_drill"], case_sensitive=False),
    default="live_test",
    show_default=True,
)
@click.option("--payload-bytes", type=int, default=1024, show_default=True)
@click.option(
    "--padding-preset",
    type=click.Choice(["default", "aggressive-iran-dpi", "low-overhead-mobile"], case_sensitive=False),
    default="aggressive-iran-dpi",
    show_default=True,
)
@click.option(
    "--target-os",
    type=click.Choice(["windows", "linux", "android-root"], case_sensitive=False),
    default="linux",
    show_default=True,
)
@click.pass_context
def cmd_tls_failover_test(
    ctx: click.Context,
    mode: str,
    payload_bytes: int,
    padding_preset: str,
    target_os: str,
) -> None:
    """Run v2.36.0 3-tier SplitHTTP -> KDN-AnyTLS -> Hysteria 2 failover verification (60th CLI command)."""
    m = mode.lower()
    if m == "failover_drill":
        from ..router.failover_daemon import run_failover_drill

        res = run_failover_drill(scenario="tls-in-tls-dpi-escalation")
    elif m == "bandit_drill":
        from ..router.bandit_selector import run_live_bandit_simulation

        res = asyncio.run(
            run_live_bandit_simulation(
                scenario="tls-in-tls-dpi-drift",
                target_os=target_os.lower(),
            )
        )
    else:
        from ..router.live_runtime import run_live_tls_in_tls_failover_test

        res = asyncio.run(
            run_live_tls_in_tls_failover_test(
                payload_bytes=payload_bytes,
                padding_preset=padding_preset.lower(),
            )
        )
    _emit(res, ctx.obj["json"], title=f"KDN TLS-in-TLS 3-Tier Failover ({m})")


@cli.command("xhttp-dual")
@click.option(
    "--mode",
    type=click.Choice(["test", "synth"], case_sensitive=False),
    default="test",
    show_default=True,
)
@click.option(
    "--preset",
    type=click.Choice(["cdn-asymmetric-iran", "reality-dual-path", "mobile-low-overhead"], case_sensitive=False),
    default="cdn-asymmetric-iran",
    show_default=True,
)
@click.option(
    "--xhttp-mode",
    type=click.Choice(["auto", "packet-up", "stream-up", "stream-one"], case_sensitive=False),
    default=None,
)
@click.option("--uplink-host", default="104.18.22.44", show_default=True)
@click.option("--downlink-host", default="151.101.65.140", show_default=True)
@click.option("--payload-bytes", type=int, default=2048, show_default=True)
@click.option(
    "--os",
    "target_os",
    type=click.Choice(["windows", "linux", "android-root"], case_sensitive=False),
    default="linux",
    show_default=True,
)
@click.option("--feed-policy/--no-feed-policy", default=True, show_default=True)
@click.pass_context
def cmd_xhttp_dual(
    ctx: click.Context,
    mode: str,
    preset: str,
    xhttp_mode: Optional[str],
    uplink_host: str,
    downlink_host: str,
    payload_bytes: int,
    target_os: str,
    feed_policy: bool,
) -> None:
    """Run the v2.37.0 KDN-XHTTP v2 Dual-Path Asymmetric CDN carrier (61st CLI command)."""
    from ..carriers.xhttp_dual import run_live_xhttp_dual_test, synthesize_xhttp_dual_bundle

    m = mode.lower()
    if m == "synth":
        res = synthesize_xhttp_dual_bundle(
            preset=preset.lower(),
            uplink_host=uplink_host,
            downlink_host=downlink_host,
            xhttp_mode=xhttp_mode.lower() if xhttp_mode else None,
            target_os=target_os.lower(),
        )
    else:
        res = asyncio.run(
            run_live_xhttp_dual_test(
                preset=preset.lower(),
                xhttp_mode=xhttp_mode.lower() if xhttp_mode else None,
                payload_bytes=payload_bytes,
                target_os=target_os.lower(),
                feed_policy_controller=feed_policy,
            )
        )
    _emit(res, ctx.obj["json"], title=f"KDN-XHTTP v2 Dual-Path ({preset.lower()})")


@cli.command("xhttp-failover-test")
@click.option(
    "--mode",
    type=click.Choice(["live_test", "failover_drill", "bandit_drill"], case_sensitive=False),
    default="live_test",
    show_default=True,
)
@click.option("--payload-bytes", type=int, default=1024, show_default=True)
@click.option(
    "--preset",
    type=click.Choice(["cdn-asymmetric-iran", "reality-dual-path", "mobile-low-overhead"], case_sensitive=False),
    default="cdn-asymmetric-iran",
    show_default=True,
)
@click.option(
    "--target-os",
    type=click.Choice(["windows", "linux", "android-root"], case_sensitive=False),
    default="linux",
    show_default=True,
)
@click.pass_context
def cmd_xhttp_failover_test(
    ctx: click.Context,
    mode: str,
    payload_bytes: int,
    preset: str,
    target_os: str,
) -> None:
    """Run v2.38.0 3-tier KDN-XHTTP Dual-Path -> KDN-AnyTLS -> Hysteria 2 failover verification (62nd CLI command)."""
    m = mode.lower()
    if m == "failover_drill":
        from ..router.failover_daemon import run_failover_drill

        res = run_failover_drill(scenario="asymmetric-cdn-dpi-escalation")
    elif m == "bandit_drill":
        from ..router.bandit_selector import run_live_bandit_simulation

        res = asyncio.run(
            run_live_bandit_simulation(
                scenario="asymmetric-upload-throttle-drift",
                target_os=target_os.lower(),
            )
        )
    else:
        from ..router.live_runtime import run_live_xhttp_dual_failover_test

        res = asyncio.run(
            run_live_xhttp_dual_failover_test(
                payload_bytes=payload_bytes,
                preset=preset.lower(),
            )
        )
    _emit(res, ctx.obj["json"], title=f"KDN XHTTP Dual-Path 3-Tier Failover ({m})")
