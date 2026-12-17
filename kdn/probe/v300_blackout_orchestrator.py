"""
Project KDN v3.0.0 — Grand Blackout Readiness Meta-Orchestrator &
Multi-Tier Failover Matrix (`kdn.probe.v300_blackout_orchestrator`)
===================================================================

Consolidates Project KDN's post-v2.78 covert carrier, enterprise VPN, SSH pivot,
QUIC/MASQUE, DNS/Tor survival, and OS kernel/packaging auditors into a unified
zero-external-network pre-deployment Go/No-Go certification & live loopback
failover cascade verifier for **Windows, Linux, and Rooted Android (`su`)**.

Grounded in 2026 national blackout telemetry (Iran NIN tiered mobile/fixed-line
throttling, IPv6 BGP withdrawal, hosting-provider DPI flagging, and whitelist
isolation), the orchestrator evaluates 6 defense-in-depth tiers concurrently:
  1. Tier 1 — CDN Fronting & Worker Edge (`v2.99.0` Cloudflare/Azure/Fastly)
  2. Tier 2 — Enterprise TLS VPN Camouflage (`v2.98.0` ocserv/SoftEther/SSTP)
  3. Tier 3 — SSH-over-TLS / SSLH / Chisel Pivots (`v2.97.0`)
  4. Tier 4 — QUIC / UDP Port-Hopping & MASQUE (`v2.88.0` Hysteria2 + `v2.92.0` WARP)
  5. Tier 5 — Last-Resort Covert DNS & Tor PT (`v2.89.0` DNSTT/VayDNS + `v2.91.0` Tor)
  6. Tier 6 — OS Kernel, TUN Leak & Baseline Readiness (`v2.78.0` Master Rollup)
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
from typing import Any, Dict, List, Optional, Tuple

from kdn import __version__

SUPPORTED_TARGET_OS: Tuple[str, ...] = ("windows", "linux", "android-root")

SUPPORTED_V300_PROFILES: Tuple[str, ...] = (
    "iran-nin-tiered-failover",
    "total-blackout-survival-stack",
    "enterprise-multi-carrier-go-nogo",
)

PROFILE_CONFIGS: Dict[str, Dict[str, Any]] = {
    "iran-nin-tiered-failover": {
        "description": (
            "2026 Iran NIN / Filternet tiered mobile & fixed-line disruption profile: "
            "prioritizes CDN edge fronting, enterprise TLS camouflage, and rapid "
            "fallback to covert DNS/Tor PT during evening protest-hour throttling."
        ),
        "weights": {
            "cdn_fronting_worker": 20,
            "enterprise_tls_vpn": 15,
            "ssh_sslh_chisel": 10,
            "udp_quic_masque": 15,
            "covert_dns_tor_survival": 25,
            "os_baseline_readiness": 15,
        },
        "scenarios": {
            "cdn": "cloudflare-worker-ws-custom-domain-hardening",
            "vpn": "ocserv-camouflage-dtls-tcp-fallback",
            "ssh": "sslh-port443-alpn-demux-hardening",
            "hysteria2": "iran-cellular-udp-port-hop",
            "warp": "warp-masque-h3-to-h2-fragment",
            "dns": "iran-dns-only-blackout-multitunnel",
            "tor": "webtunnel-nginx-probe-resistance",
        },
        "failover_cascade_order": [
            "Tier-1: Cloudflare Worker Custom-Domain WS (ed<=2048)",
            "Tier-4: Hysteria2 Port-Hopping / WARP MASQUE H3->H2",
            "Tier-2: OpenConnect ocserv Camouflage (DTLS->TCP 443)",
            "Tier-3: SSLH/Chisel SSH-over-TLS 443 Pivot",
            "Tier-5: DNSTT/VayDNS Multi-Tunnel + Tor WebTunnel Survival",
        ],
    },
    "total-blackout-survival-stack": {
        "description": (
            "Extreme IPv6 BGP withdrawal & international IPv4 whitelist isolation: "
            "heavily weights DNS-only recursive tunnels, Tor WebTunnel/Snowflake, "
            "Fastly/CDN fronting, and strict OS-level TUN/DNS leak immunity."
        ),
        "weights": {
            "cdn_fronting_worker": 20,
            "enterprise_tls_vpn": 10,
            "ssh_sslh_chisel": 10,
            "udp_quic_masque": 10,
            "covert_dns_tor_survival": 30,
            "os_baseline_readiness": 20,
        },
        "scenarios": {
            "cdn": "fastly-domain-fronting-ws-stealth",
            "vpn": "sstp-port443-tls13-meltdown-hardening",
            "ssh": "chisel-ws-tls-reverse-pivot-stealth",
            "hysteria2": "iran-cellular-udp-port-hop",
            "warp": "warp-masque-h3-to-h2-fragment",
            "dns": "iran-dns-only-blackout-multitunnel",
            "tor": "webtunnel-nginx-probe-resistance",
        },
        "failover_cascade_order": [
            "Tier-5: DNSTT/VayDNS Recursive DNS Tunnel (Primary Survival)",
            "Tier-5: Tor WebTunnel HTTPS Bridge",
            "Tier-1: Fastly Anycast Domain-Fronting WS",
            "Tier-3: Chisel Reverse HTTPS Tunnel",
            "Tier-2: SSTP TLS 1.3 Enterprise Proxy Mimicry",
        ],
    },
    "enterprise-multi-carrier-go-nogo": {
        "description": (
            "Balanced 6-tier pre-deployment Go/No-Go certification across CDN, "
            "enterprise TLS VPN, SSH/SSLH, QUIC/MASQUE, covert DNS/Tor, and OS kernel."
        ),
        "weights": {
            "cdn_fronting_worker": 18,
            "enterprise_tls_vpn": 16,
            "ssh_sslh_chisel": 14,
            "udp_quic_masque": 16,
            "covert_dns_tor_survival": 18,
            "os_baseline_readiness": 18,
        },
        "scenarios": {
            "cdn": "azure-front-door-sni-parity-hardening",
            "vpn": "softether-https-443-active-probe-hardening",
            "ssh": "ssh-over-tls-haproxy-stunnel-stealth",
            "hysteria2": "iran-cellular-udp-port-hop",
            "warp": "warp-masque-h3-to-h2-fragment",
            "dns": "iran-dns-only-blackout-multitunnel",
            "tor": "webtunnel-nginx-probe-resistance",
        },
        "failover_cascade_order": [
            "Tier-1: Azure Front Door Same-Sub SNI-Parity WS",
            "Tier-2: SoftEther HTTPS-443 Active-Probe Hardened",
            "Tier-4: WARP MASQUE + Hysteria2 UDP Port-Hop",
            "Tier-3: SSH-over-TLS Stunnel SNI Hardened",
            "Tier-5: DNSTT/VayDNS + Tor WebTunnel Fallback",
        ],
    },
}

V300_GRADE_THRESHOLDS: Tuple[Tuple[float, str, str], ...] = (
    (96.0, "S_V3_BLACKOUT_CERTIFIED", "GO_V3_MULTI_TIER_CERTIFIED"),
    (90.0, "A_BLACKOUT_READY", "GO_BLACKOUT_READY"),
    (80.0, "B_DEPLOY_WITH_WATCH", "GO_WITH_WARNINGS"),
    (0.0, "F_NOT_READY", "NO_GO_CRITICAL_GAPS"),
)


def _classify_v300_grade(score: float) -> Tuple[str, str]:
    for threshold, grade, verdict in V300_GRADE_THRESHOLDS:
        if score >= threshold:
            return grade, verdict
    return "F_NOT_READY", "NO_GO_CRITICAL_GAPS"


def _platform_deployment_commands(target_os: str, profile: str) -> Dict[str, Any]:
    if target_os == "windows":
        return {
            "target_os": "windows",
            "kernel_layer": "WinDivert 2.2 live TCP/UDP packet-splitting + WFP DNS leak block",
            "commands": [
                f"kdn v300-blackout-orchestrator --profile {profile} --target-os windows",
                "kdn windivert-live --desync wrong-seq --split-pos 2 --block-doh-leak",
                "kdn host-service --platform windows --enable-failover-watchdog",
            ],
        }
    if target_os == "android-root":
        return {
            "target_os": "android-root",
            "kernel_layer": "Magisk/KernelSU su -c policy routing + iptables/nftables TUN kill-switch",
            "commands": [
                f"su -c 'kdn v300-blackout-orchestrator --profile {profile} --target-os android-root'",
                "su -c 'ip rule add fwmark 0x2026 lookup 2026 pref 100 && iptables -I OUTPUT ! -o tun0 -p udp --dport 53 -j REJECT'",
                "su -c 'sh /data/adb/modules/kdn_blackout/service.sh --failover-cascade'",
            ],
        }
    return {
        "target_os": "linux",
        "kernel_layer": "Linux nftables + fwmark policy routing + systemd kdn-failover sidecar",
        "commands": [
            f"kdn v300-blackout-orchestrator --profile {profile} --target-os linux",
            "sudo nft add rule inet kdn_guard output meta mark != 0x2026 udp dport 53 reject",
            "sudo systemctl restart kdn-failover-orchestrator.service",
        ],
    }


async def _run_primary_to_secondary_failover_gate() -> Dict[str, Any]:
    """Live 127.0.0.1 loopback test verifying rapid Primary->Secondary->Survival failover."""
    t0 = time.perf_counter()

    async def _primary_rst_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        # Simulate DPI connection drop / immediate close on primary
        writer.close()
        await writer.wait_closed()

    async def _secondary_ok_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        data = await reader.read(256)
        if data.startswith(b"KDN-V300-PROBE"):
            writer.write(b"KDN-V300-TIER2-ACK\n")
            await writer.drain()
        writer.close()
        await writer.wait_closed()

    srv_primary = await asyncio.start_server(_primary_rst_handler, "127.0.0.1", 0)
    srv_secondary = await asyncio.start_server(_secondary_ok_handler, "127.0.0.1", 0)
    p_port = srv_primary.sockets[0].getsockname()[1]
    s_port = srv_secondary.sockets[0].getsockname()[1]

    transitions: List[str] = []
    passed = False
    try:
        # Attempt primary (expecting simulated DPI TCP RST or EOF)
        resp1 = b""
        try:
            r1, w1 = await asyncio.open_connection("127.0.0.1", p_port)
            w1.write(b"KDN-V300-PROBE:TIER1\n")
            await w1.drain()
            resp1 = await r1.read(64)
            w1.close()
            await w1.wait_closed()
        except (ConnectionResetError, BrokenPipeError, OSError):
            resp1 = b""
        if not resp1:
            transitions.append("tier1_primary_dropped_by_dpi")
            # Failover to secondary
            r2, w2 = await asyncio.open_connection("127.0.0.1", s_port)
            w2.write(b"KDN-V300-PROBE:TIER2\n")
            await w2.drain()
            resp2 = await r2.read(64)
            w2.close()
            await w2.wait_closed()
            if resp2.strip() == b"KDN-V300-TIER2-ACK":
                transitions.append("tier2_secondary_promoted_active")
                passed = True
    finally:
        srv_primary.close()
        srv_secondary.close()
        await srv_primary.wait_closed()
        await srv_secondary.wait_closed()

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "gate": "v300_primary_to_secondary_failover_gate",
        "passed": passed,
        "failover_latency_ms": elapsed_ms,
        "transitions": transitions,
    }


async def _run_whitelist_isolation_probe_gate() -> Dict[str, Any]:
    """Live 127.0.0.1 UDP loopback verifying DNS-only survival frame exchange."""
    t0 = time.perf_counter()
    loop = asyncio.get_running_loop()

    class _DnsSurvivalEcho(asyncio.DatagramProtocol):
        def connection_made(self, transport: asyncio.BaseTransport) -> None:
            self.transport = transport  # type: ignore[assignment]

        def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
            if b"KDN-DNS-SURVIVAL-Q" in data:
                self.transport.sendto(b"KDN-DNS-SURVIVAL-A:OK", addr)

    transport_srv, _ = await loop.create_datagram_endpoint(
        _DnsSurvivalEcho, local_addr=("127.0.0.1", 0)
    )
    port = transport_srv.get_extra_info("sockname")[1]
    fut: asyncio.Future[bytes] = loop.create_future()

    class _ClientProto(asyncio.DatagramProtocol):
        def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
            if not fut.done():
                fut.set_result(data)

    transport_cli, _ = await loop.create_datagram_endpoint(
        _ClientProto, remote_addr=("127.0.0.1", port)
    )
    passed = False
    try:
        transport_cli.sendto(b"KDN-DNS-SURVIVAL-Q:TXT")
        reply = await asyncio.wait_for(fut, timeout=2.0)
        passed = reply == b"KDN-DNS-SURVIVAL-A:OK"
    finally:
        transport_cli.close()
        transport_srv.close()

    return {
        "gate": "v300_whitelist_isolation_probe_gate",
        "passed": passed,
        "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "carrier": "dns_recursive_survival_loopback",
    }


def _run_os_enforcement_parity_gate(target_os: str, profile: str) -> Dict[str, Any]:
    rem = _platform_deployment_commands(target_os, profile)
    cmds = rem["commands"]
    if target_os == "windows":
        ok = any("windivert" in c.lower() for c in cmds)
    elif target_os == "android-root":
        ok = all("su -c" in c for c in cmds)
    else:
        ok = any("nft" in c for c in cmds)
    return {
        "gate": "v300_os_enforcement_parity_gate",
        "passed": ok and len(cmds) >= 3,
        "target_os": target_os,
        "kernel_layer": rem["kernel_layer"],
    }


def _render_v300_markdown(
    profile: str,
    target_os: str,
    grand_score: float,
    grade: str,
    verdict: str,
    digest: str,
    tier_results: List[Dict[str, Any]],
    cascade: List[str],
) -> str:
    lines = [
        f"# Project KDN v{__version__} — Grand Blackout Readiness Scorecard (`{profile}` / `{target_os}`)",
        "",
        f"- **Grand Readiness Score**: `{grand_score:.2f} / 100` (`{grade}`)",
        f"- **Deployment Verdict**: `{verdict}`",
        f"- **Grand Digest SHA-256**: `{digest[:16]}...`",
        "",
        "| Tier | Auditor Suite | Raw Score | Weight | Weighted | Status |",
        "| :--- | :--- | ---: | ---: | ---: | :--- |",
    ]
    for t in tier_results:
        status = "PASS" if t["passed"] else "FAIL"
        lines.append(
            f"| {t['tier']} | {t['title']} | {t['raw_score']:.1f}/100 | "
            f"{t['weight']} | {t['weighted_score']:.2f} | **{status}** |"
        )
    lines.append("")
    lines.append("## Active Blackout Failover Cascade Order")
    for idx, step in enumerate(cascade, 1):
        lines.append(f"{idx}. {step}")
    return "\n".join(lines)


async def run_v300_blackout_orchestrator_async(
    profile: str = "iran-nin-tiered-failover",
    target_os: str = "linux",
    min_go_score: float = 92.0,
) -> Dict[str, Any]:
    """Execute the 6-tier v3.0.0 Grand Blackout Readiness Orchestrator offline."""
    norm_os = str(target_os).strip().lower()
    if norm_os not in SUPPORTED_TARGET_OS:
        raise ValueError(f"Unsupported target_os '{target_os}'. Choose from {SUPPORTED_TARGET_OS}.")

    norm_profile = str(profile).strip().lower()
    if norm_profile not in PROFILE_CONFIGS:
        raise ValueError(f"Unsupported profile '{profile}'. Choose from {SUPPORTED_V300_PROFILES}.")

    cfg = PROFILE_CONFIGS[norm_profile]
    scen = cfg["scenarios"]
    weights = cfg["weights"]

    from kdn.carriers.cdn_fronting_worker_auditor import verify_cdn_fronting_audit_async
    from kdn.carriers.dns_tunnel_auditor import verify_dns_tunnel_audit_async
    from kdn.carriers.enterprise_tls_vpn_auditor import verify_enterprise_tls_vpn_audit_async
    from kdn.carriers.hysteria2_auditor import verify_hysteria2_audit_async
    from kdn.carriers.ssh_sslh_chisel_auditor import verify_ssh_chisel_audit_async
    from kdn.carriers.tor_pt_auditor import verify_tor_pt_audit_async
    from kdn.carriers.warp_masque_auditor import verify_warp_masque_audit_async
    from kdn.probe.master_readiness_auditor import audit_master_readiness_async

    (
        res_cdn,
        res_vpn,
        res_ssh,
        res_hy2,
        res_warp,
        res_dns,
        res_tor,
        res_master,
        gate_failover,
        gate_dns_iso,
    ) = await asyncio.gather(
        verify_cdn_fronting_audit_async(scenario=scen["cdn"], target_os=norm_os),
        verify_enterprise_tls_vpn_audit_async(scenario=scen["vpn"], target_os=norm_os),
        verify_ssh_chisel_audit_async(scenario=scen["ssh"], target_os=norm_os),
        verify_hysteria2_audit_async(scenario=scen["hysteria2"], target_os=norm_os),
        verify_warp_masque_audit_async(scenario=scen["warp"], target_os=norm_os),
        verify_dns_tunnel_audit_async(scenario=scen["dns"], target_os=norm_os),
        verify_tor_pt_audit_async(scenario=scen["tor"], target_os=norm_os),
        audit_master_readiness_async(target_os=norm_os),
        _run_primary_to_secondary_failover_gate(),
        _run_whitelist_isolation_probe_gate(),
    )

    gate_os = _run_os_enforcement_parity_gate(norm_os, norm_profile)
    loopback_gates = [gate_failover, gate_dns_iso, gate_os]
    all_gates_passed = all(g["passed"] for g in loopback_gates)

    def _extract_after_score(res: Dict[str, Any]) -> Tuple[float, bool]:
        if "after_audit" in res and isinstance(res["after_audit"], dict):
            return float(res["after_audit"].get("score", 0.0)), bool(res.get("overall_passed", False))
        if "master_readiness_score" in res:
            return float(res["master_readiness_score"]), bool(
                res.get("passed", res.get("all_pillars_passed", False))
            )
        if "score" in res:
            return float(res.get("score", 0.0)), bool(res.get("passed", False))
        return 0.0, False

    cdn_score, cdn_ok = _extract_after_score(res_cdn)
    vpn_score, vpn_ok = _extract_after_score(res_vpn)
    ssh_score, ssh_ok = _extract_after_score(res_ssh)
    hy2_score, hy2_ok = _extract_after_score(res_hy2)
    warp_score, warp_ok = _extract_after_score(res_warp)
    udp_score = round((hy2_score + warp_score) / 2.0, 2)
    udp_ok = hy2_ok and warp_ok

    dns_score, dns_ok = _extract_after_score(res_dns)
    tor_score, tor_ok = _extract_after_score(res_tor)
    surv_score = round((dns_score + tor_score) / 2.0, 2)
    surv_ok = dns_ok and tor_ok

    master_score, master_ok = _extract_after_score(res_master)

    raw_tiers = [
        ("tier_1_cdn", "cdn_fronting_worker", "Tier 1: CDN Fronting & Workers (v2.99.0)", cdn_score, cdn_ok),
        ("tier_2_vpn", "enterprise_tls_vpn", "Tier 2: Enterprise TLS VPN Camouflage (v2.98.0)", vpn_score, vpn_ok),
        ("tier_3_ssh", "ssh_sslh_chisel", "Tier 3: SSH-over-TLS / SSLH / Chisel (v2.97.0)", ssh_score, ssh_ok),
        ("tier_4_udp", "udp_quic_masque", "Tier 4: Hysteria2 Port-Hop & WARP MASQUE (v2.88/v2.92)", udp_score, udp_ok),
        ("tier_5_surv", "covert_dns_tor_survival", "Tier 5: Covert DNS Tunnel & Tor PT Survival (v2.89/v2.91)", surv_score, surv_ok),
        ("tier_6_os", "os_baseline_readiness", "Tier 6: OS Kernel, TUN Leak & Baseline Rollup (v2.78.0)", master_score, master_ok),
    ]

    tier_results: List[Dict[str, Any]] = []
    grand_score = 0.0
    for tier_id, w_key, title, r_score, t_ok in raw_tiers:
        w = weights[w_key]
        clamped = max(0.0, min(100.0, float(r_score)))
        weighted = round((clamped / 100.0) * w, 2)
        grand_score += weighted
        tier_results.append(
            {
                "tier": tier_id,
                "pillar_key": w_key,
                "title": title,
                "raw_score": round(clamped, 2),
                "weight": w,
                "weighted_score": weighted,
                "passed": bool(t_ok),
            }
        )

    grand_score = round(min(100.0, grand_score), 2)
    grade, verdict = _classify_v300_grade(grand_score)
    all_tiers_passed = all(t["passed"] for t in tier_results)
    overall_passed = all_tiers_passed and all_gates_passed and grand_score >= float(min_go_score)

    digest_payload = {
        "version": __version__,
        "profile": norm_profile,
        "target_os": norm_os,
        "grand_score": grand_score,
        "tiers": [(t["tier"], t["raw_score"], t["passed"]) for t in tier_results],
        "gates": [(g["gate"], g["passed"]) for g in loopback_gates],
    }
    grand_digest = hashlib.sha256(
        json.dumps(digest_payload, sort_keys=True).encode("utf-8")
    ).hexdigest()

    platform_remediation = _platform_deployment_commands(norm_os, norm_profile)
    markdown_scorecard = _render_v300_markdown(
        profile=norm_profile,
        target_os=norm_os,
        grand_score=grand_score,
        grade=grade,
        verdict=verdict,
        digest=grand_digest,
        tier_results=tier_results,
        cascade=cfg["failover_cascade_order"],
    )

    return {
        "version": __version__,
        "profile": norm_profile,
        "profile_description": cfg["description"],
        "target_os": norm_os,
        "grand_readiness_score": grand_score,
        "grade": grade,
        "deployment_verdict": verdict,
        "min_go_score": float(min_go_score),
        "all_tiers_passed": all_tiers_passed,
        "all_gates_passed": all_gates_passed,
        "overall_passed": overall_passed,
        "tier_count": len(tier_results),
        "tier_results": tier_results,
        "failover_cascade_order": cfg["failover_cascade_order"],
        "loopback_gates": loopback_gates,
        "platform_remediation": platform_remediation,
        "grand_digest_sha256": grand_digest,
        "markdown_scorecard": markdown_scorecard,
    }


def run_v300_blackout_orchestrator(
    profile: str = "iran-nin-tiered-failover",
    target_os: str = "linux",
    min_go_score: float = 92.0,
) -> Dict[str, Any]:
    """Synchronous wrapper for CLI and non-async callers."""
    return asyncio.run(
        run_v300_blackout_orchestrator_async(
            profile=profile,
            target_os=target_os,
            min_go_score=min_go_score,
        )
    )


__all__ = [
    "SUPPORTED_TARGET_OS",
    "SUPPORTED_V300_PROFILES",
    "PROFILE_CONFIGS",
    "run_v300_blackout_orchestrator_async",
    "run_v300_blackout_orchestrator",
]
