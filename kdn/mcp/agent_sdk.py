"""
Zero-Dependency Local AI Agent SDK for Project KDN (`kdn.mcp.agent_sdk`)
========================================================================

Converts KDN's MCP `TOOLS_SCHEMA` into OpenAI / vLLM / llama.cpp and Ollama
function-calling schemas using only Python's standard library, and provides
`AutonomousBlackoutAgent` for end-to-end blackout diagnosis, OS hook planning,
and live carrier verification through `KDNMCPServer`.
"""

from __future__ import annotations

import copy
import json
from typing import Any, Dict, List, Optional

from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA
from kdn.probe import ALL_BENCH_CARRIERS


_CARRIER_TO_BENCH_MAP: Dict[str, str] = {
    "fakehttp": "fakehttp",
    "splithttp": "splithttp",
    "amnezia-udp": "amnezia-udp",
    "quic-masque": "quic-masque",
    "dns-txt": "dns-txt",
    "dns-aaaa": "dns-aaaa",
    "mesh-3hop": "mesh-3hop",
    "mesh": "mesh-3hop",
}


def export_openai_tool_schemas() -> List[Dict[str, Any]]:
    """
    Convert `TOOLS_SCHEMA` from `kdn.mcp.server` into OpenAI / vLLM / llama.cpp
    chat-completions function-calling tool definitions.
    """
    schemas: List[Dict[str, Any]] = []
    for tool in TOOLS_SCHEMA:
        parameters = copy.deepcopy(
            tool.get("inputSchema", {"type": "object", "properties": {}})
        )
        schemas.append(
            {
                "type": "function",
                "function": {
                    "name": tool["name"],
                    "description": tool["description"],
                    "parameters": parameters,
                },
            }
        )
    return schemas


def export_ollama_tool_schemas() -> List[Dict[str, Any]]:
    """
    Convert `TOOLS_SCHEMA` from `kdn.mcp.server` into Ollama `/api/chat`
    tool-calling schemas.
    """
    return export_openai_tool_schemas()


async def dispatch_agent_tool_call(
    tool_call: Dict[str, Any],
    server: Optional[KDNMCPServer] = None,
) -> Dict[str, Any]:
    """
    Execute an OpenAI- or Ollama-formatted `tool_call` object against `KDNMCPServer`.
    Supports both JSON-encoded string `arguments` (OpenAI/vLLM) and dict `arguments` (Ollama).
    """
    mcp = server or KDNMCPServer()
    fn = tool_call.get("function", tool_call)
    name = str(fn.get("name", ""))
    raw_args = fn.get("arguments", {})
    if isinstance(raw_args, str):
        args = json.loads(raw_args) if raw_args.strip() else {}
    elif isinstance(raw_args, dict):
        args = raw_args
    else:
        args = {}

    result = await mcp.dispatch_tool(name, args)
    return {
        "role": "tool",
        "name": name,
        "tool_call_id": tool_call.get("id"),
        "content": json.dumps(result),
        "parsed": result,
    }


class AutonomousBlackoutAgent:
    """
    Zero-dependency autonomous agent that orchestrates KDN MCP tools to:
    1. Inspect the host OS and networking capabilities (`kdn_env_inspect`)
    2. Diagnose the current censorship/blackout regime (`kdn_blackout_probe`)
    3. Synthesize the matching OS kernel hook plan (`kdn_os_hook_plan`)
    4. Optionally benchmark the recommended carrier(s) (`kdn_benchmark_carriers`)
    5. Produce a structured decision trace with ready-to-run commands.
    """

    def __init__(self, mcp_server: Optional[KDNMCPServer] = None) -> None:
        self._mcp = mcp_server or KDNMCPServer()
        self._rpc_seq = 0

    async def _call_mcp_tool(self, name: str, arguments: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        self._rpc_seq += 1
        req = {
            "jsonrpc": "2.0",
            "id": self._rpc_seq,
            "method": "tools/call",
            "params": {
                "name": name,
                "arguments": arguments or {},
            },
        }
        resp = await self._mcp.handle_jsonrpc(req)
        if not resp or "result" not in resp:
            raise RuntimeError(f"MCP call failed for {name}: {resp}")
        result_block = resp["result"]
        text = result_block["content"][0]["text"]
        parsed = json.loads(text)
        if result_block.get("isError"):
            raise RuntimeError(f"MCP tool {name} returned error: {parsed}")
        return parsed

    @staticmethod
    def _resolve_target_os(env: Dict[str, Any], override: Optional[str] = None) -> str:
        if override in ("linux", "windows", "android-root"):
            return override
        os_name = str(env.get("os", "")).lower()
        if env.get("is_android") or os_name == "android":
            return "android-root"
        if os_name == "windows":
            return "windows"
        return "linux"

    @staticmethod
    def _select_hook_operation(target_os: str, regime: str, recommended_plan: Dict[str, Any]) -> str:
        evasion = recommended_plan.get("evasion") or {}
        if target_os == "android-root":
            if regime == "TOTAL_RF_BLACKOUT":
                return "android_wifi_p2p_adb"
            return "android_uid_tproxy"
        if target_os == "windows":
            if regime in ("NIN_INTRANET_ONLY", "DNS_ONLY_SURVIVAL"):
                return "win_nrpt"
            return "windivert"
        # Default: linux
        if evasion.get("chinvat_bridge") or regime in ("NIN_INTRANET_ONLY", "DNS_ONLY_SURVIVAL"):
            return "chinvat"
        return "tproxy"

    @staticmethod
    def _select_benchmark_carriers(recommended_plan: Dict[str, Any]) -> List[str]:
        evasion = recommended_plan.get("evasion") or {}
        dns_record_type = str(evasion.get("dns_record_type", "TXT")).upper()
        dns_bench = "dns-aaaa" if dns_record_type == "AAAA" else "dns-txt"

        candidates = [
            recommended_plan.get("primary_carrier"),
            recommended_plan.get("backup_carrier"),
        ]
        selected: List[str] = []
        for raw in candidates:
            if not raw:
                continue
            key = str(raw).lower()
            mapped = dns_bench if key == "dns" else _CARRIER_TO_BENCH_MAP.get(key)
            if mapped and mapped in ALL_BENCH_CARRIERS and mapped not in selected:
                selected.append(mapped)

        if not selected:
            selected = ["fakehttp", "dns-txt"]
        return selected

    async def run_playbook(
        self,
        offline_simulation: Optional[str] = None,
        run_benchmark: bool = True,
        benchmark_payload_bytes: int = 1024,
        target_os_override: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Execute the autonomous blackout response playbook via `KDNMCPServer`."""
        steps: List[Dict[str, Any]] = []

        # Step 1: Inspect host environment
        env_result = await self._call_mcp_tool("kdn_env_inspect", {})
        steps.append(
            {
                "step": 1,
                "tool": "kdn_env_inspect",
                "arguments": {},
                "result": env_result,
            }
        )

        # Step 2: Run blackout autopsy probe
        probe_args: Dict[str, Any] = {}
        if offline_simulation is not None:
            probe_args["offline_simulation"] = offline_simulation
        probe_result = await self._call_mcp_tool("kdn_blackout_probe", probe_args)
        steps.append(
            {
                "step": 2,
                "tool": "kdn_blackout_probe",
                "arguments": probe_args,
                "result": probe_result,
            }
        )

        regime = str(probe_result.get("regime", "UNKNOWN"))
        recommended_plan = dict(probe_result.get("recommended_plan") or {})

        # Step 3: Generate matching OS hook plan
        target_os = self._resolve_target_os(env_result, override=target_os_override)
        hook_op = self._select_hook_operation(target_os, regime, recommended_plan)
        hook_args = {
            "target_os": target_os,
            "operation": hook_op,
            "dry_run": True,
        }
        hook_result = await self._call_mcp_tool("kdn_os_hook_plan", hook_args)
        steps.append(
            {
                "step": 3,
                "tool": "kdn_os_hook_plan",
                "arguments": hook_args,
                "result": hook_result,
            }
        )

        # Step 4: Optionally benchmark recommended carrier(s)
        bench_result: Optional[Dict[str, Any]] = None
        if run_benchmark:
            bench_carriers = self._select_benchmark_carriers(recommended_plan)
            bench_args = {
                "carriers": bench_carriers,
                "payload_bytes": benchmark_payload_bytes,
            }
            bench_result = await self._call_mcp_tool("kdn_benchmark_carriers", bench_args)
            steps.append(
                {
                    "step": 4,
                    "tool": "kdn_benchmark_carriers",
                    "arguments": bench_args,
                    "result": bench_result,
                }
            )

        # Step 5: Assemble ready-to-run commands
        ready_commands: List[str] = []
        plan_cmds = (hook_result.get("plan") or {}).get("commands") or []
        for cmd in plan_cmds:
            if isinstance(cmd, str) and cmd.strip():
                ready_commands.append(cmd)
        cli_hint = recommended_plan.get("cli_hint")
        if isinstance(cli_hint, str) and cli_hint.strip():
            ready_commands.append(cli_hint)

        return {
            "steps": steps,
            "environment": env_result,
            "target_os": target_os,
            "regime": regime,
            "recommended_plan": recommended_plan,
            "os_hook_plan": hook_result,
            "benchmark": bench_result,
            "ready_commands": ready_commands,
        }

    async def craft_quic_masque(
        self,
        quic_version: str = "v2",
        authority: str = "cloudflare-dns.com",
        target_host: str = "1.1.1.1",
        target_port: int = 443,
        grease_capsules: bool = True,
    ) -> Dict[str, Any]:
        """Craft and inspect a QUIC v1/v2 + RFC 9298 MASQUE CONNECT-UDP datagram via MCP."""
        return await self._call_mcp_tool(
            "kdn_craft_quic_masque",
            {
                "quic_version": quic_version,
                "authority": authority,
                "target_host": target_host,
                "target_port": target_port,
                "grease_capsules": grease_capsules,
            },
        )

    async def scan_snis(
        self,
        target_host: str,
        target_port: int = 443,
        candidates: Optional[List[str]] = None,
        concurrency: int = 16,
        timeout: float = 3.0,
    ) -> Dict[str, Any]:
        """Run the zero-root async fake_sni candidate scanner via MCP."""
        args: Dict[str, Any] = {
            "target_host": target_host,
            "target_port": target_port,
            "concurrency": concurrency,
            "timeout": timeout,
        }
        if candidates is not None:
            args["candidates"] = candidates
        return await self._call_mcp_tool("kdn_scan_snis", args)

    async def run_evasion_matrix(
        self,
        target: str = "simulation://iran-filternet",
    ) -> Dict[str, Any]:
        """Run KDN's Evasion Strategy Matrix benchmark via MCP."""
        return await self._call_mcp_tool("kdn_evasion_matrix", {"target": target})

    async def craft_sni_spoof(
        self,
        real_sni: str = "blocked.example.com",
        fake_sni: str = "cdn.aparat.com",
        mode: str = "wrong-seq",
        profile: str = "firefox",
    ) -> Dict[str, Any]:
        """Craft wrong-SEQ / low-TTL / hybrid SNI-spoofed TCP segments via MCP."""
        return await self._call_mcp_tool(
            "kdn_craft_sni_spoof",
            {
                "real_sni": real_sni,
                "fake_sni": fake_sni,
                "mode": mode,
                "profile": profile,
            },
        )

    async def android_netd_bypass(
        self,
        active_table: str = "wlan0",
        fwmark: str = "0x2000",
        pref: int = 8900,
        nfqueue_num: int = 200,
    ) -> Dict[str, Any]:
        """Generate Rooted Android netd exact-fwmark bypass commands via MCP."""
        return await self._call_mcp_tool(
            "kdn_android_netd_bypass",
            {
                "active_table": active_table,
                "fwmark": fwmark,
                "pref": pref,
                "nfqueue_num": nfqueue_num,
            },
        )

    async def benchmark_dns_resolvers(
        self,
        tunnel_domain: str = "t.kdn.local",
        resolvers: Optional[List[str]] = None,
        burst_count: int = 6,
        timeout: float = 1.5,
    ) -> Dict[str, Any]:
        """Run the adaptive domestic DNS resolver benchmarker & VayDNS/Chinvat optimizer via MCP."""
        args: Dict[str, Any] = {
            "tunnel_domain": tunnel_domain,
            "burst_count": burst_count,
            "timeout": timeout,
        }
        if resolvers is not None:
            args["resolvers"] = resolvers
        return await self._call_mcp_tool("kdn_dns_benchmark", args)

    async def synthesize_sidecar(
        self,
        server_host: str = "203.0.113.10",
        server_port: int = 443,
        sni: str = "www.microsoft.com",
        mode: str = "reality-xhttp",
        xhttp_mode: str = "packet-up",
        enable_tls_fragment: bool = True,
        enable_tun: bool = False,
        seed: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Synthesize Xray-core (REALITY+XHTTP/Vision) & sing-box sidecar configs via MCP."""
        args: Dict[str, Any] = {
            "server_host": server_host,
            "server_port": server_port,
            "sni": sni,
            "mode": mode,
            "xhttp_mode": xhttp_mode,
            "enable_tls_fragment": enable_tls_fragment,
            "enable_tun": enable_tun,
        }
        if seed is not None:
            args["seed"] = seed
        return await self._call_mcp_tool("kdn_synthesize_sidecar", args)

    async def run_windivert_simulation(
        self,
        mode: str = "wrong-seq",
        target_ports: Optional[List[int]] = None,
        fake_sni: str = "cdn.aparat.com",
        fake_ttl: int = 3,
        profile: str = "firefox",
    ) -> Dict[str, Any]:
        """Run Windows WinDivert live packet-splitting & wrong-SEQ simulation via MCP."""
        return await self._call_mcp_tool(
            "kdn_windivert_live_plan",
            {
                "mode": mode,
                "target_ports": target_ports or [443, 8443, 2053],
                "fake_sni": fake_sni,
                "fake_ttl": fake_ttl,
                "profile": profile,
            },
        )

    async def package_magisk_zip(
        self,
        output_zip: Optional[str] = None,
        kdn_uid: int = 10250,
        tproxy_port: int = 12345,
        dns_port: int = 5353,
        hotspot_iface: str = "wlan1",
        enable_hotspot_gateway: bool = True,
    ) -> Dict[str, Any]:
        """Package and auto-verify a flashable Rooted Android Magisk/KernelSU .zip via MCP."""
        args: Dict[str, Any] = {
            "kdn_uid": kdn_uid,
            "tproxy_port": tproxy_port,
            "dns_port": dns_port,
            "hotspot_iface": hotspot_iface,
            "enable_hotspot_gateway": enable_hotspot_gateway,
        }
        if output_zip is not None:
            args["output_zip"] = output_zip
        return await self._call_mcp_tool("kdn_package_magisk_zip", args)

    async def run_failover_drill(
        self,
        scenario: str = "iran-nin-escalation",
        policy: str = "failover",
        failure_threshold: int = 2,
        cooldown_sec: float = 30.0,
    ) -> Dict[str, Any]:
        """Run the Self-Healing Multi-Route Failover Daemon drill via MCP."""
        return await self._call_mcp_tool(
            "kdn_failover_drill",
            {
                "scenario": scenario,
                "policy": policy,
                "failure_threshold": failure_threshold,
                "cooldown_sec": cooldown_sec,
            },
        )

    async def synthesize_tor_bridge(
        self,
        transport: str = "webtunnel",
        domain: str = "cdn.example-mirror.org",
        server_ip: str = "198.51.100.42",
        server_port: int = 443,
        iat_mode: int = 1,
        kdn_socks_port: int = 1080,
        seed: Optional[str] = None,
        bridge_line: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Synthesize or validate a Tor Pluggable Transport bundle via MCP."""
        args: Dict[str, Any] = {
            "transport": transport,
            "domain": domain,
            "server_ip": server_ip,
            "server_port": server_port,
            "iat_mode": iat_mode,
            "kdn_socks_port": kdn_socks_port,
        }
        if seed is not None:
            args["seed"] = seed
        if bridge_line is not None:
            args["bridge_line"] = bridge_line
        return await self._call_mcp_tool("kdn_synthesize_tor_bridge", args)

    async def verify_live_failover(
        self,
        payload_bytes: int = 512,
    ) -> Dict[str, Any]:
        """Run live dual-carrier encrypted loopback failover verification via MCP."""
        return await self._call_mcp_tool(
            "kdn_live_failover_test",
            {"payload_bytes": payload_bytes},
        )

    async def verify_dns_striping_failover(
        self,
        payload_bytes: int = 256,
    ) -> Dict[str, Any]:
        """Run live 3-tier FakeHTTP -> Striped Multi-Resolver DNS (TXT) -> AAAA + Chinvat test via MCP."""
        return await self._call_mcp_tool(
            "kdn_live_dns_striping_failover",
            {"payload_bytes": payload_bytes},
        )

    async def verify_dtn_mesh_sync(
        self,
        bundle_count: int = 2,
        payload_bytes: int = 192,
    ) -> Dict[str, Any]:
        """Run live 3-node offline DTN spool gossip sync + FakeHTTP egress drain verification via MCP."""
        return await self._call_mcp_tool(
            "kdn_live_dtn_mesh_sync",
            {"bundle_count": bundle_count, "payload_bytes": payload_bytes},
        )

    async def verify_mesh_discovery(
        self,
        bundle_count: int = 2,
        payload_bytes: int = 160,
    ) -> Dict[str, Any]:
        """Run live 3-node zero-config UDP signed beacon discovery + auto-DTN gossip verification via MCP."""
        return await self._call_mcp_tool(
            "kdn_live_mesh_discovery",
            {"bundle_count": bundle_count, "payload_bytes": payload_bytes},
        )

    async def verify_bootstrap_bundle(
        self,
        cluster_name: str = "tehran-nin-survival",
        passphrase: str = "kdn-airgap-passphrase-v26",
    ) -> Dict[str, Any]:
        """Run the v2.6.0 offline encrypted bootstrap bundle roundtrip & security test via MCP."""
        return await self._call_mcp_tool(
            "kdn_bootstrap_bundle",
            {"action": "selftest", "cluster_name": cluster_name, "passphrase": passphrase},
        )

    async def export_bootstrap_bundle(
        self,
        cluster_name: str = "kdn-emergency-cluster",
        exit_host: str = "203.0.113.42",
        exit_port: int = 8080,
        passphrase: str = "kdn-airgap-passphrase-v26",
        primary_carrier: str = "fakehttp",
    ) -> Dict[str, Any]:
        """Seal an offline encrypted kdn://boot/v1/ onboarding bundle via MCP."""
        return await self._call_mcp_tool(
            "kdn_bootstrap_bundle",
            {
                "action": "export",
                "cluster_name": cluster_name,
                "exit_host": exit_host,
                "exit_port": exit_port,
                "passphrase": passphrase,
                "primary_carrier": primary_carrier,
            },
        )

    async def verify_bonded_striping(
        self,
        payload_bytes: int = 4096,
        chunk_size: int = 512,
        max_concurrency: int = 6,
    ) -> Dict[str, Any]:
        """Run the v2.7.0 live 3-carrier weighted bandwidth striping & cut-resilience test via MCP."""
        return await self._call_mcp_tool(
            "kdn_live_bonded_striping",
            {
                "payload_bytes": payload_bytes,
                "chunk_size": chunk_size,
                "max_concurrency": max_concurrency,
            },
        )

    async def verify_traffic_mimicry(
        self,
        profile: str = "aparat_hls_video",
        payload_bytes: int = 24576,
        sni: str = "cdn.aparat.com",
    ) -> Dict[str, Any]:
        """Run the v2.8.0 JA4 audit & live FakeHTTP adaptive traffic mimicry verification via MCP."""
        return await self._call_mcp_tool(
            "kdn_traffic_mimicry",
            {
                "action": "selftest",
                "profile": profile,
                "payload_bytes": payload_bytes,
                "sni": sni,
            },
        )

    async def export_diagnostic_bundle(
        self,
        action: str = "selftest",
        simulate_regime: str = "NIN_INTRANET_ONLY",
        profile: str = "aparat_hls_video",
        sni: str = "cdn.aparat.com",
        anonymize_ips: bool = True,
        signing_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Collect, redact, and verify a v2.9.0 censorship diagnostic bundle via MCP."""
        args: Dict[str, Any] = {
            "action": action,
            "simulate_regime": simulate_regime,
            "profile": profile,
            "sni": sni,
            "anonymize_ips": anonymize_ips,
        }
        if signing_key is not None:
            args["signing_key"] = signing_key
        return await self._call_mcp_tool("kdn_diagnostic_bundle", args)

    async def correlate_censorship_intel(
        self,
        action: str = "selftest",
        scenario: str = "iran-multi-asn",
        data: Optional[str] = None,
        asn_filter: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Ingest OONI/CSV/KDN telemetry and synthesize per-ASN bypass profiles via MCP (v2.10.0)."""
        args: Dict[str, Any] = {
            "action": action,
            "scenario": scenario,
        }
        if data is not None:
            args["data"] = data
        if asn_filter is not None:
            args["asn_filter"] = asn_filter
        return await self._call_mcp_tool("kdn_ooni_ingest", args)

    async def autotune_evasion_policy(
        self,
        action: str = "live_test",
        scenario: str = "irancell-nov2026-escalation",
        target_os: str = "linux",
        payload_bytes: int = 512,
    ) -> Dict[str, Any]:
        """Run the v2.11.0 Autonomous Live Evasion Auto-Tuner & Continuous Carrier Policy Controller via MCP."""
        return await self._call_mcp_tool(
            "kdn_policy_autotune",
            {
                "action": action,
                "scenario": scenario,
                "target_os": target_os,
                "payload_bytes": payload_bytes,
            },
        )

    async def supervise_sidecar(
        self,
        action: str = "live_test",
        scenario: str = "dpi-xhttp-rotation-and-failover",
        engine: str = "xray",
        platform_target: str = "linux",
        fallback_carrier: str = "fakehttp",
        payload_bytes: int = 512,
    ) -> Dict[str, Any]:
        """Run the v2.12.0 Xray-core / sing-box Sidecar Process Supervisor & Failover Bridge via MCP."""
        return await self._call_mcp_tool(
            "kdn_sidecar_supervise",
            {
                "action": action,
                "scenario": scenario,
                "engine": engine,
                "platform_target": platform_target,
                "fallback_carrier": fallback_carrier,
                "payload_bytes": payload_bytes,
            },
        )

    async def orchestrate_chinvat(
        self,
        action: str = "live_test",
        scenario: str = "dc-dns-sinkhole-failover",
        platform_target: str = "linux",
        relay_host: str = "185.143.232.10",
        exit_host: str = "198.51.100.42",
        payload_bytes: int = 512,
    ) -> Dict[str, Any]:
        """Run the v2.13.0 Live Chinvat Domestic Relay Orchestrator & Multi-Hop Health Monitor via MCP."""
        return await self._call_mcp_tool(
            "kdn_chinvat_orchestrate",
            {
                "action": action,
                "scenario": scenario,
                "platform_target": platform_target,
                "relay_host": relay_host,
                "exit_host": exit_host,
                "payload_bytes": payload_bytes,
            },
        )

    async def android_adb_bridge(
        self,
        action: str = "verify",
        scenario: str = "netd-drift-private-dns-leak",
        auto_heal: bool = True,
        deploy_module: bool = True,
        bind_tunnels: bool = True,
        serial: Optional[str] = None,
        dry_run: bool = True,
        kdn_uid: int = 10250,
        tproxy_port: int = 12345,
        dns_port: int = 5353,
        hotspot_iface: str = "wlan1",
    ) -> Dict[str, Any]:
        """Run the v2.14.0 Live Rooted Android (`su`) ADB & Magisk/KernelSU Runtime Verification Bridge via MCP."""
        payload: Dict[str, Any] = {
            "action": action,
            "scenario": scenario,
            "auto_heal": auto_heal,
            "deploy_module": deploy_module,
            "bind_tunnels": bind_tunnels,
            "dry_run": dry_run,
            "kdn_uid": kdn_uid,
            "tproxy_port": tproxy_port,
            "dns_port": dns_port,
            "hotspot_iface": hotspot_iface,
        }
        if serial:
            payload["serial"] = serial
        return await self._call_mcp_tool("kdn_android_adb_bridge", payload)

    async def dpi_classify(
        self,
        mode: str = "scenario",
        scenario: str = "mci-rst-injection",
        host: Optional[str] = None,
        port: int = 443,
        sni: Optional[str] = None,
        target_os: str = "linux",
        asn: str = "AS197207",
        feed_policy_controller: bool = True,
    ) -> Dict[str, Any]:
        """Run the v2.15.0 PCAP-Free Live DPI Signature Fingerprinter & Censorship-Block Classifier via MCP."""
        payload: Dict[str, Any] = {
            "mode": mode,
            "scenario": scenario,
            "port": port,
            "target_os": target_os,
            "asn": asn,
            "feed_policy_controller": feed_policy_controller,
        }
        if host:
            payload["host"] = host
        if sni:
            payload["sni"] = sni
        return await self._call_mcp_tool("kdn_dpi_classifier", payload)

    async def blockcheck(
        self,
        mode: str = "scenario",
        scenario: str = "stateful-reassembly-dpi",
        host: Optional[str] = None,
        port: int = 443,
        target_sni: Optional[str] = None,
        target_os: str = "linux",
        asn: str = "AS197207",
        dpi_block_class: Optional[str] = None,
        feed_policy_controller: bool = True,
    ) -> Dict[str, Any]:
        """Run the v2.16.0 Automated blockcheck-Style Live DPI Desync Auto-Discovery & Rule Synthesizer via MCP."""
        payload: Dict[str, Any] = {
            "mode": mode,
            "scenario": scenario,
            "port": port,
            "target_os": target_os,
            "asn": asn,
            "feed_policy_controller": feed_policy_controller,
        }
        if host:
            payload["host"] = host
        if target_sni:
            payload["target_sni"] = target_sni
        if dpi_block_class:
            payload["dpi_block_class"] = dpi_block_class
        return await self._call_mcp_tool("kdn_blockcheck", payload)

    async def cdn_scan(
        self,
        mode: str = "scenario",
        scenario: str = "iran-nov2026-cf-throttle",
        providers: Optional[List[str]] = None,
        ports: Optional[List[int]] = None,
        sni: str = "speed.cloudflare.com",
        max_per_provider: int = 6,
        target_os: str = "linux",
        asn: str = "AS197207",
        top_n: int = 5,
        feed_policy_controller: bool = True,
    ) -> Dict[str, Any]:
        """Run the v2.17.0 Multi-CDN Clean Anycast Edge IP Scanner & Stall-Resistant Validator via MCP."""
        payload: Dict[str, Any] = {
            "mode": mode,
            "scenario": scenario,
            "sni": sni,
            "max_per_provider": max_per_provider,
            "target_os": target_os,
            "asn": asn,
            "top_n": top_n,
            "feed_policy_controller": feed_policy_controller,
        }
        if providers is not None:
            payload["providers"] = providers
        if ports is not None:
            payload["ports"] = ports
        return await self._call_mcp_tool("kdn_cdn_scan", payload)

    async def run_hysteria2(
        self,
        *,
        mode: str = "live_test",
        obfs_mode: str = "gecko",
        server_host: str = "203.0.113.42",
        server_port: int = 443,
        sni: str = "cdn.aparat.com",
        up_mbps: int = 50,
        down_mbps: int = 100,
        port_hopping_spec: str = "20000-25000",
        simulated_loss_rate: float = 0.0,
        target_os: str = "linux",
        payload_bytes: int = 2048,
        seed: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Run KDN-Hysteria2 (Salamander/Gecko, HTTP/3 233 HyOK, Brutal CC, port hopping) via MCP."""
        args: Dict[str, Any] = {
            "mode": mode,
            "obfs_mode": obfs_mode,
            "server_host": server_host,
            "server_port": server_port,
            "sni": sni,
            "up_mbps": up_mbps,
            "down_mbps": down_mbps,
            "port_hopping_spec": port_hopping_spec,
            "simulated_loss_rate": simulated_loss_rate,
            "target_os": target_os,
            "payload_bytes": payload_bytes,
        }
        if seed is not None:
            args["seed"] = seed
        return await self._call_mcp_tool("kdn_hysteria2", args)

    async def run_amneziawg_v2(
        self,
        mode: str = "live_test",
        version: str = "awg-2.0",
        cps_preset: str = "quic_initial",
        server_host: str = "203.0.113.42",
        server_port: int = 443,
        iran_split_tunnel: bool = True,
        target_os: str = "linux",
        payload_bytes: int = 2048,
        seed: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Run the v2.18.0 AmneziaWG 2.0 / 3.1 Obfuscated UDP Carrier & CPS Synthesizer via MCP."""
        payload: Dict[str, Any] = {
            "mode": mode,
            "version": version,
            "cps_preset": cps_preset,
            "server_host": server_host,
            "server_port": server_port,
            "iran_split_tunnel": iran_split_tunnel,
            "target_os": target_os,
            "payload_bytes": payload_bytes,
        }
        if seed is not None:
            payload["seed"] = seed
        return await self._call_mcp_tool("kdn_amneziawg_v2", payload)

    async def run_live_udp_obfs_failover(
        self,
        *,
        mode: str = "live_test",
        payload_bytes: int = 1024,
        simulated_loss_rate: float = 0.15,
        target_os: str = "linux",
    ) -> Dict[str, Any]:
        """Run 3-tier FakeHTTP -> Hysteria 2 (Gecko/Brutal) -> AmneziaWG 2.0/3.1 failover or drill."""
        return await self._call_mcp_tool(
            "kdn_live_udp_obfs_failover",
            {
                "mode": mode,
                "payload_bytes": payload_bytes,
                "simulated_loss_rate": simulated_loss_rate,
                "target_os": target_os,
            },
        )

    async def run_ech_bootstrap(
        self,
        *,
        mode: str = "live_test",
        inner_sni: str = "blocked-news.org",
        public_name: str = "cloudflare-ech.com",
        doh_endpoint: str = "https://1.1.1.1/dns-query",
        scenario: str = "iran-dns-type65-stripped",
        target_os: str = "linux",
        seed: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Run the v2.21.0 RFC 9849 ECH + DNS Type 65 / DoH bootstrap engine via MCP."""
        payload: Dict[str, Any] = {
            "mode": mode,
            "inner_sni": inner_sni,
            "public_name": public_name,
            "doh_endpoint": doh_endpoint,
            "scenario": scenario,
            "target_os": target_os,
        }
        if seed is not None:
            payload["seed"] = seed
        return await self._call_mcp_tool("kdn_ech_bootstrap", payload)

    async def run_ech_splithttp_test(
        self,
        *,
        mode: str = "combined",
        inner_sni: str = "blocked-news.org",
        public_name: str = "cloudflare-ech.com",
        payload_bytes: int = 1024,
        target_os: str = "linux",
    ) -> Dict[str, Any]:
        """Run the v2.22.0 live DoH + ECH-wrapped SplitHTTP loopback & policy auto-upgrade drill via MCP."""
        return await self._call_mcp_tool(
            "kdn_ech_splithttp_test",
            {
                "mode": mode,
                "inner_sni": inner_sni,
                "public_name": public_name,
                "payload_bytes": payload_bytes,
                "target_os": target_os,
            },
        )

    async def run_encrypted_dns_race(
        self,
        *,
        mode: str = "live_test",
        scenario: str = "russia-aug2026-doh-dot-block",
        domain: str = "blocked-news.org",
        public_name: str = "cloudflare-ech.com",
        verify_splithttp: bool = True,
        payload_bytes: int = 512,
        target_os: str = "linux",
        feed_policy_controller: bool = True,
    ) -> Dict[str, Any]:
        """Run the v2.23.0 Multi-Provider Encrypted DNS Racer (DoH/DoT/DoQ/Chinvat) & ECH Type 65 failover via MCP."""
        return await self._call_mcp_tool(
            "kdn_encrypted_dns_race",
            {
                "mode": mode,
                "scenario": scenario,
                "domain": domain,
                "public_name": public_name,
                "verify_splithttp": verify_splithttp,
                "payload_bytes": payload_bytes,
                "target_os": target_os,
                "feed_policy_controller": feed_policy_controller,
            },
        )

    async def run_subscription_sync(
        self,
        *,
        mode: str = "live_test",
        profile: str = "iran-blackout-resilient",
        target_os: str = "linux",
        feed_policy_controller: bool = True,
    ) -> Dict[str, Any]:
        """Run the v2.28.0 Autonomous Out-of-Band (OOB) Bridge & Carrier Subscription Sync Engine via MCP."""
        return await self._call_mcp_tool(
            "kdn_subscription_sync",
            {
                "mode": mode,
                "profile": profile,
                "target_os": target_os,
                "feed_policy_controller": feed_policy_controller,
            },
        )

    async def run_session_migration(
        self,
        *,
        mode: str = "live_test",
        profile: str = "stork-post-headers",
        target_os: str = "linux",
        payload_bytes: int = 8192,
        feed_policy_controller: bool = True,
    ) -> Dict[str, Any]:
        """Run the v2.29.0 Live QUICstep / Stork Connection Migration & Mid-Stream Stall Resumption Engine via MCP."""
        return await self._call_mcp_tool(
            "kdn_session_migration",
            {
                "mode": mode,
                "profile": profile,
                "target_os": target_os,
                "payload_bytes": payload_bytes,
                "feed_policy_controller": feed_policy_controller,
            },
        )

    async def run_chaos_suite(
        self,
        *,
        mode: str = "live_test",
        suite: str = "iran-2026-stealth-blackout",
        target_os: str = "linux",
        sla_min_score: Optional[float] = None,
        feed_policy_controller: bool = True,
    ) -> Dict[str, Any]:
        """Run the v2.30.0 Automated End-to-End Censorship Chaos & Multi-Fault Resilience Harness via MCP."""
        payload: Dict[str, Any] = {
            "mode": mode,
            "suite": suite,
            "target_os": target_os,
            "feed_policy_controller": feed_policy_controller,
        }
        if sla_min_score is not None:
            payload["sla_min_score"] = sla_min_score
        return await self._call_mcp_tool("kdn_chaos_suite", payload)

    async def run_dns_proxy_verification(
        self,
        *,
        mode: str = "live_test",
        scenario: str = "iran-isp-sinkhole-shield",
        domain: str = "blocked-news.org",
        domestic_domain: str = "cdn.aparat.com",
        public_name: str = "cloudflare-ech.com",
        target_os: str = "linux",
        feed_policy_controller: bool = True,
    ) -> Dict[str, Any]:
        """Run the v2.24.0 Live Censorship-Resistant Local Stub DNS Proxy (FakeIP + Anti-Poisoning + ECH Cache) via MCP."""
        return await self._call_mcp_tool(
            "kdn_dns_proxy",
            {
                "mode": mode,
                "scenario": scenario,
                "domain": domain,
                "domestic_domain": domestic_domain,
                "public_name": public_name,
                "target_os": target_os,
                "feed_policy_controller": feed_policy_controller,
            },
        )

    async def run_tun_leak_audit(
        self,
        *,
        mode: str = "live_test",
        scenario: str = "iran-android-tproxy-hardened",
        domain: str = "blocked-press.org",
        target_os: str = "linux",
        simulate_exposed: bool = False,
        feed_policy_controller: bool = True,
    ) -> Dict[str, Any]:
        """Run the v2.25.0 Live TUN-to-FakeIP Bridge & Multi-Vector Leak Self-Audit via MCP."""
        return await self._call_mcp_tool(
            "kdn_tun_leak_audit",
            {
                "mode": mode,
                "scenario": scenario,
                "domain": domain,
                "target_os": target_os,
                "simulate_exposed": simulate_exposed,
                "feed_policy_controller": feed_policy_controller,
            },
        )

    async def run_split_tunnel(
        self,
        *,
        mode: str = "live_test",
        scenario: str = "iran-nin-banking-direct",
        target_os: Optional[str] = None,
        feed_policy_controller: bool = True,
    ) -> Dict[str, Any]:
        """Run the v2.26.0 Live Per-App Split-Tunnel Rule Compiler & Real-Time Flow Inspector via MCP."""
        args: Dict[str, Any] = {
            "mode": mode,
            "scenario": scenario,
            "feed_policy_controller": feed_policy_controller,
        }
        if target_os is not None:
            args["target_os"] = target_os
        return await self._call_mcp_tool("kdn_split_tunnel", args)

    async def run_ruleset_compile(
        self,
        *,
        mode: str = "live_test",
        profile: str = "iran-nin-full",
        target_os: str = "linux",
        feed_policy_controller: bool = True,
    ) -> Dict[str, Any]:
        """Run the v2.27.0 Live GeoIP/GeoSite Rule-Set Compiler & Iran NIN Auto-Updater via MCP."""
        return await self._call_mcp_tool(
            "kdn_ruleset_compile",
            {
                "mode": mode,
                "profile": profile,
                "target_os": target_os,
                "feed_policy_controller": feed_policy_controller,
            },
        )

    async def run_oob_rendezvous(
        self,
        *,
        mode: str = "live_test",
        channel: str = "all",
        target_os: str = "linux",
        acoustic_profile: str = "audible",
        qr_drop_rate: float = 0.30,
        acoustic_noise_stddev: float = 0.04,
        feed_policy_controller: bool = True,
    ) -> Dict[str, Any]:
        """Run the v2.31.0 Air-Gapped OOB Rendezvous (Fountain QR, Acoustic FSK, LAN UDP) via MCP."""
        return await self._call_mcp_tool(
            "kdn_oob_rendezvous",
            {
                "mode": mode,
                "channel": channel,
                "target_os": target_os,
                "acoustic_profile": acoustic_profile,
                "qr_drop_rate": qr_drop_rate,
                "acoustic_noise_stddev": acoustic_noise_stddev,
                "feed_policy_controller": feed_policy_controller,
            },
        )

    async def run_observability_replay(
        self,
        *,
        mode: str = "live_test",
        preset: str = "iran-nin-2026-escalation",
        target_os: str = "linux",
        jsonl_input: Optional[str] = None,
        feed_policy_controller: bool = True,
    ) -> Dict[str, Any]:
        """Run the v2.32.0 PCAP-Free Censorship Incident Replay & Prometheus/OTLP Exporter via MCP."""
        args: Dict[str, Any] = {
            "mode": mode,
            "preset": preset,
            "target_os": target_os,
            "feed_policy_controller": feed_policy_controller,
        }
        if jsonl_input:
            args["jsonl_input"] = jsonl_input
        return await self._call_mcp_tool("kdn_observability_replay", args)

    async def run_triage_playbook(
        self,
        *,
        mode: str = "execute",
        preset: str = "iran-nin-2026-escalation",
        target_os: str = "linux",
        autonomy_level: str = "supervised",
        approve_high_risk: bool = False,
        execute_mcp: bool = False,
        jsonl_input: Optional[str] = None,
        feed_policy_controller: bool = True,
    ) -> Dict[str, Any]:
        """Run the v2.33.0 Local AI Incident Triage & Autonomous Recovery Playbook Compiler via MCP."""
        args: Dict[str, Any] = {
            "mode": mode,
            "preset": preset,
            "target_os": target_os,
            "autonomy_level": autonomy_level,
            "approve_high_risk": approve_high_risk,
            "execute_mcp": execute_mcp,
            "feed_policy_controller": feed_policy_controller,
        }
        if jsonl_input:
            args["jsonl_input"] = jsonl_input
        return await self._call_mcp_tool("kdn_triage_playbook", args)

    async def run_bandit_selector(
        self,
        *,
        mode: str = "simulate",
        scenario: str = "iran-evening-dpi-shift",
        algorithm: str = "discounted_thompson",
        asn: str = "AS197207",
        regime: str = "SNI_DPI_FILTERED",
        time_bucket: str = "peak_evening",
        target_os: str = "linux",
        rounds_per_phase: int = 36,
        discount_gamma: float = 0.96,
        feed_policy_controller: bool = True,
    ) -> Dict[str, Any]:
        """Run the v2.34.0 Multi-Armed Bandit Adaptive Carrier & Evasion Selector via MCP."""
        args: Dict[str, Any] = {
            "mode": mode,
            "scenario": scenario,
            "algorithm": algorithm,
            "asn": asn,
            "regime": regime,
            "time_bucket": time_bucket,
            "target_os": target_os,
            "rounds_per_phase": rounds_per_phase,
            "discount_gamma": discount_gamma,
            "feed_policy_controller": feed_policy_controller,
        }
        return await self._call_mcp_tool("kdn_bandit_select", args)

    async def run_anytls_carrier(
        self,
        *,
        mode: str = "test",
        padding_preset: str = "default",
        sni: str = "cdn.cloudflare.net",
        target_os: str = "linux",
        min_idle_session: int = 5,
        push_padding_update: bool = True,
        feed_policy_controller: bool = True,
    ) -> Dict[str, Any]:
        """Run the v2.35.0 KDN-AnyTLS TLS-in-TLS anti-fingerprinting carrier via MCP."""
        args: Dict[str, Any] = {
            "mode": mode,
            "padding_preset": padding_preset,
            "sni": sni,
            "target_os": target_os,
            "min_idle_session": min_idle_session,
            "push_padding_update": push_padding_update,
            "feed_policy_controller": feed_policy_controller,
        }
        return await self._call_mcp_tool("kdn_anytls", args)

    async def run_live_tls_in_tls_failover(
        self,
        *,
        mode: str = "live_test",
        payload_bytes: int = 1024,
        padding_preset: str = "aggressive-iran-dpi",
        target_os: str = "linux",
    ) -> Dict[str, Any]:
        """Run 3-tier SplitHTTP -> KDN-AnyTLS -> Hysteria 2 live failover, daemon drill, or bandit drift drill."""
        return await self._call_mcp_tool(
            "kdn_live_tls_in_tls_failover",
            {
                "mode": mode,
                "payload_bytes": payload_bytes,
                "padding_preset": padding_preset,
                "target_os": target_os,
            },
        )

    async def run_xhttp_dual_carrier(
        self,
        *,
        mode: str = "test",
        preset: str = "cdn-asymmetric-iran",
        xhttp_mode: Optional[str] = None,
        payload_bytes: int = 2048,
        uplink_host: str = "104.18.22.44",
        downlink_host: str = "151.101.65.140",
        target_os: str = "linux",
        feed_policy_controller: bool = True,
    ) -> Dict[str, Any]:
        """Run the v2.37.0 KDN-XHTTP v2 Dual-Path Asymmetric CDN carrier via MCP."""
        args: Dict[str, Any] = {
            "mode": mode,
            "preset": preset,
            "payload_bytes": payload_bytes,
            "uplink_host": uplink_host,
            "downlink_host": downlink_host,
            "target_os": target_os,
            "feed_policy_controller": feed_policy_controller,
        }
        if xhttp_mode:
            args["xhttp_mode"] = xhttp_mode
        return await self._call_mcp_tool("kdn_xhttp_dual", args)

    async def run_live_xhttp_failover(
        self,
        *,
        mode: str = "live_test",
        payload_bytes: int = 1024,
        preset: str = "cdn-asymmetric-iran",
        target_os: str = "linux",
    ) -> Dict[str, Any]:
        """Run v2.38.0 3-tier KDN-XHTTP Dual-Path -> KDN-AnyTLS -> Hysteria 2 live failover, daemon drill, or bandit drift drill."""
        return await self._call_mcp_tool(
            "kdn_live_xhttp_failover",
            {
                "mode": mode,
                "payload_bytes": payload_bytes,
                "preset": preset,
                "target_os": target_os,
            },
        )
