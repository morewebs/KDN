"""
KDN Model Context Protocol (MCP) Server (`kdn.mcp.server`)
==========================================================

Exposes Project KDN's entire low-level blackout-bypass, packet-crafting, DNS resolver
scanning, multi-route tunneling, mesh relay, and Linux/Windows/Rooted-Android OS control
plane over **JSON-RPC 2.0 MCP (stdio & programmatic dispatcher)** so local AI models
(Ollama, llama.cpp, vLLM, OpenCode, Claude, Gemini) can autonomously diagnose blackouts
and synthesize working bypass routes without needing to know raw iptables/DNS/TLS byte offsets!
"""

from __future__ import annotations

import asyncio
import json
import sys
from typing import Any, Dict, List, Optional

from kdn import __version__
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
    MeshNode,
    build_masque_connect_udp_headers,
    build_quic_long_header_packet,
    encode_h3_datagram,
    encode_qname,
    inspect_quic_masque_packet,
    resolve_quic_version,
    wrap_payload_with_masque_capsules,
)
from kdn.crypto import KeyPair
from kdn.evasion import (
    DecoyResponder,
    NoiseInjector,
    SNISpoofConfig,
    TLSFragmenter,
    build_utls_style_client_hello,
    inject_wrong_seq_client_hello,
)
from kdn.platforms import (
    MagiskModuleConfig,
    build_exact_fwmark_bypass_commands,
    build_ipv4_tcp_packet,
    build_magisk_module_files,
    detect_active_egress_table,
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


MCP_PROTOCOL_VERSION = "2024-11-05"


TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_env_inspect",
        "description": "Inspect host OS (Linux, Windows, Android), root/Magisk/KernelSU availability, and installed low-level networking binaries (iptables, nft, ip, netsh, adb).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "kdn_blackout_probe",
        "description": "Run the 5-regime Blackout Autopsy Probe (Open, SNI DPI Filtered, NIN Intranet Only, DNS-Only Survival, Total RF Blackout) and auto-synthesize an optimal KDN bypass chain. Supports live probing or `offline_simulation` ('nin-blackout', 'dns-only', 'dpi-sni', 'total-cut', 'open').",
        "inputSchema": {
            "type": "object",
            "properties": {
                "timeout": {"type": "number", "default": 2.0},
                "offline_simulation": {
                    "type": "string",
                    "enum": ["nin-blackout", "dns-only", "dpi-sni", "total-cut", "open"],
                },
            },
        },
    },
    {
        "name": "kdn_dns_scan",
        "description": "Scan candidate domestic/public recursive DNS resolvers (UDP:53) for liveness, tunnel-domain delegation, TXT/AAAA survival, and RTT ranking for VayDNS/DNSTT multi-resolver striping.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tunnel_domain": {"type": "string", "description": "Authoritative KDN tunnel zone (e.g., t.example.com)"},
                "resolvers": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional list of IP or IP:port strings; defaults to built-in Iranian + public DNS pool.",
                },
                "timeout": {"type": "number", "default": 1.5},
            },
        },
    },
    {
        "name": "kdn_keygen",
        "description": "Generate an X25519 static keypair (random or deterministic from a seed phrase) for a KDN Exit Server or Mesh Node.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "seed_phrase": {"type": "string", "description": "Optional passphrase for deterministic key generation"},
            },
        },
    },
    {
        "name": "kdn_craft_tls_fragment",
        "description": "Analyze a TLS ClientHello (or generate a synthetic ClientHello for a target SNI) and compute exact L4 byte-slice or TLS-record-split (mirage) fragmentation chunks and jitter delays to evade DPI SNI inspection.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "sni_hostname": {"type": "string", "default": "cloudflare.com"},
                "strategy": {
                    "type": "string",
                    "enum": ["sni-split", "tls-record-split", "random-chunks"],
                    "default": "sni-split",
                },
                "min_len": {"type": "integer", "default": 4},
                "max_len": {"type": "integer", "default": 20},
                "min_delay_ms": {"type": "number", "default": 8.0},
                "max_delay_ms": {"type": "number", "default": 20.0},
            },
        },
    },
    {
        "name": "kdn_craft_dns_qname",
        "description": "Encode an encrypted binary payload (hex or UTF-8) into a cache-busted Base32 RFC 1035 DNS QNAME under a tunnel domain, checking the 101-byte VayDNS clamp and 253-byte RFC ceiling.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "payload_utf8": {"type": "string", "default": "kdn-hello"},
                "tunnel_domain": {"type": "string", "default": "t.kdn.local"},
                "msg_type": {"type": "string", "enum": ["d", "h", "p"], "default": "d"},
            },
            "required": ["payload_utf8", "tunnel_domain"],
        },
    },
    {
        "name": "kdn_os_hook_plan",
        "description": "Generate (and optionally apply when dry_run=false) low-level OS kernel networking hooks for Linux (nftables TPROXY, Chinvat domestic DNS NAT bridge, MSS/TTL), Windows (system proxy, WinDivert DPI filter, NRPT DNS pin), or Rooted Android (per-UID TPROXY + netd fwmark bypass, Hotspot Gateway Repeater, Wi-Fi Direct P2P + ADB USB bridge).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_os": {"type": "string", "enum": ["linux", "windows", "android-root"]},
                "operation": {
                    "type": "string",
                    "enum": [
                        "tproxy",
                        "chinvat",
                        "mss_ttl",
                        "win_proxy",
                        "windivert",
                        "win_nrpt",
                        "android_uid_tproxy",
                        "android_hotspot_gateway",
                        "android_wifi_p2p_adb",
                    ],
                },
                "dry_run": {"type": "boolean", "default": True},
                "params": {"type": "object", "default": {}},
            },
            "required": ["target_os", "operation"],
        },
    },
    {
        "name": "kdn_benchmark_carriers",
        "description": "Run live encrypted loopback benchmarks across KDN carriers (fakehttp, splithttp, amnezia-udp, dns-txt, dns-aaaa, mesh-3hop), measuring handshake_ms, rtt_ms, and throughput_kbps.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "carriers": {
                    "type": "array",
                    "items": {"type": "string", "enum": list(ALL_BENCH_CARRIERS)},
                },
                "payload_bytes": {"type": "integer", "default": 4096},
            },
        },
    },
    {
        "name": "kdn_build_magisk_module",
        "description": "Generate a complete Rooted Android Magisk / KernelSU boot module (module.prop, post-fs-data.sh, service.sh, uninstall.sh, kdn-boot.conf) with netd bypass, per-UID TPROXY, TTL=64, and optional Hotspot Gateway Repeater.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "output_dir": {"type": "string", "description": "Optional directory path to materialize module files"},
                "kdn_uid": {"type": "integer", "default": 10250},
                "tproxy_port": {"type": "integer", "default": 12345},
                "dns_port": {"type": "integer", "default": 5353},
                "hotspot_iface": {"type": "string", "default": "wlan1"},
                "enable_hotspot_gateway": {"type": "boolean", "default": True},
            },
        },
    },
    {
        "name": "kdn_craft_sni_spoof",
        "description": "Craft a wrong-TCP-sequence-number / hybrid / low-TTL fake TLS ClientHello injection sequence with uTLS-style Firefox/Chrome/legacy profiles and MSS chunking.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "real_sni": {"type": "string", "default": "blocked.example.com"},
                "fake_sni": {"type": "string", "default": "cdn.aparat.com"},
                "mode": {"type": "string", "enum": ["wrong-seq", "low-ttl", "hybrid"], "default": "wrong-seq"},
                "profile": {"type": "string", "enum": ["firefox", "chrome", "legacy"], "default": "firefox"},
                "seq_offset": {"type": "integer", "default": 65536},
                "fake_delay_ms": {"type": "integer", "default": 15},
                "enable_fragment": {"type": "boolean", "default": False},
            },
        },
    },
    {
        "name": "kdn_scan_snis",
        "description": "Zero-root async SNI scanner probing candidate domestic/Cloudflare fake_sni hostnames via raw TLS ClientHello -> ServerHello (0x16) to discover working DPI-passing SNIs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_host": {"type": "string", "description": "Target server/CDN IP or hostname"},
                "target_port": {"type": "integer", "default": 443},
                "candidates": {"type": "array", "items": {"type": "string"}},
                "concurrency": {"type": "integer", "default": 16},
                "timeout": {"type": "number", "default": 3.0},
            },
            "required": ["target_host"],
        },
    },
    {
        "name": "kdn_evasion_matrix",
        "description": "Run Project KDN's Evasion Strategy Matrix across wrong-SEQ, low-TTL, hybrid, and passive SNI-split strategies and rank the fastest winning bypass.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "default": "simulation://iran-filternet"},
            },
        },
    },
    {
        "name": "kdn_android_netd_bypass",
        "description": "Parse Android `ip rule show` output (or use a specified active table) and generate exact-fwmark policy routing + NFQUEUE exclusion commands for rooted Android `netd`, plus Termux CA bundle detection.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "active_table": {"type": "string"},
                "ip_rule_output": {"type": "string"},
                "fwmark": {"type": "string", "default": "0x2000"},
                "pref": {"type": "integer", "default": 8900},
                "nfqueue_num": {"type": "integer", "default": 200},
            },
        },
    },
    {
        "name": "kdn_craft_quic_masque",
        "description": "Craft and inspect a spec-accurate QUIC v1 (RFC 9000) or QUIC v2 (RFC 9369) Initial datagram + RFC 9298 MASQUE CONNECT-UDP headers and HTTP/3 Datagram capsule preview.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "quic_version": {"type": "string", "enum": ["v1", "v2"], "default": "v2"},
                "authority": {"type": "string", "default": "cloudflare-dns.com"},
                "target_host": {"type": "string", "default": "1.1.1.1"},
                "target_port": {"type": "integer", "default": 443},
                "payload_text": {"type": "string", "default": "KDN-MASQUE-PROBE"},
                "min_initial_bytes": {"type": "integer", "default": 1200},
                "grease_capsules": {"type": "boolean", "default": True},
            },
        },
    },
    {
        "name": "kdn_dns_benchmark",
        "description": "Profile domestic/public recursive DNS resolvers across TXT vs AAAA survival, QNAME byte-clamp staircase (95..240B), EDNS0, Iran Filternet poisoning (10.10.34.34-36), and concurrent burst loss, returning a tuned VayDNS/Chinvat DNSOptimizerPlan.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tunnel_domain": {"type": "string", "default": "t.kdn.local"},
                "resolvers": {"type": "array", "items": {"type": "string"}},
                "burst_count": {"type": "integer", "default": 6},
                "timeout": {"type": "number", "default": 1.5},
            },
        },
    },
    {
        "name": "kdn_synthesize_sidecar",
        "description": (
            "Synthesize ready-to-run Xray-core (VLESS + REALITY + XHTTP / XTLS-Vision) "
            "and sing-box client/server JSON configs, authentic RFC 7748 X25519 REALITY "
            "keypairs, and shareable vless:// URIs for Windows, Linux, and Rooted Android."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "server_host": {"type": "string", "default": "203.0.113.10"},
                "server_port": {"type": "integer", "default": 443},
                "sni": {"type": "string", "default": "www.microsoft.com"},
                "mode": {
                    "type": "string",
                    "enum": ["reality-xhttp", "reality-vision", "singbox-reality"],
                    "default": "reality-xhttp",
                },
                "fingerprint": {"type": "string", "default": "chrome"},
                "xhttp_mode": {
                    "type": "string",
                    "enum": ["auto", "packet-up", "stream-up", "stream-one"],
                    "default": "packet-up",
                },
                "enable_tls_fragment": {"type": "boolean", "default": True},
                "enable_tun": {"type": "boolean", "default": False},
                "iran_direct_bypass": {"type": "boolean", "default": True},
                "seed": {"type": "string"},
                "include_server": {"type": "boolean", "default": True},
            },
        },
    },
    {
        "name": "kdn_windivert_live_plan",
        "description": (
            "Generate a Windows WinDivert 2.2 multi-port packet filter, PowerShell launcher, "
            "and run a cross-platform WinDivertLiveEngine simulation (wrong-seq / low-ttl / hybrid / sni-split) "
            "verifying domestic .ir SNI whitelist passthrough and decoy injection counters."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["wrong-seq", "low-ttl", "hybrid", "sni-split"],
                    "default": "wrong-seq",
                },
                "target_ports": {
                    "type": "array",
                    "items": {"type": "integer"},
                    "default": [443, 8443, 2053],
                },
                "fake_sni": {"type": "string", "default": "cdn.aparat.com"},
                "fake_ttl": {"type": "integer", "default": 3},
                "profile": {"type": "string", "enum": ["firefox", "chrome", "legacy"], "default": "firefox"},
                "sample_snis": {"type": "array", "items": {"type": "string"}},
            },
        },
    },
    {
        "name": "kdn_package_magisk_zip",
        "description": (
            "Package and auto-verify a flashable Rooted Android Magisk / KernelSU .zip module "
            "(META-INF/update-binary, updater-script, customize.sh, action.sh, service.sh, Unix LF & 0755 mode checks)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "output_zip": {"type": "string", "description": "Optional output .zip path; uses a temporary path if omitted."},
                "kdn_uid": {"type": "integer", "default": 10250},
                "tproxy_port": {"type": "integer", "default": 12345},
                "dns_port": {"type": "integer", "default": 5353},
                "hotspot_iface": {"type": "string", "default": "wlan1"},
                "enable_hotspot_gateway": {"type": "boolean", "default": True},
            },
        },
    },
    {
        "name": "kdn_failover_drill",
        "description": (
            "Run KDN's Self-Healing Multi-Route Failover Daemon & Circuit-Breaker Watchdog drill "
            "(iran-nin-escalation, udp-quic-throttle, dns-txt-block, recovery-flap-guard, total-blackout) "
            "to verify automatic DPI evasion escalation, hysteresis anti-flapping, and carrier failover."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "scenario": {
                    "type": "string",
                    "enum": [
                        "iran-nin-escalation",
                        "udp-quic-throttle",
                        "dns-txt-block",
                        "recovery-flap-guard",
                        "total-blackout",
                        "high-loss-cellular-blackout",
                    ],
                    "default": "iran-nin-escalation",
                },
                "policy": {
                    "type": "string",
                    "enum": ["failover", "fastest", "stealth"],
                    "default": "failover",
                },
                "failure_threshold": {"type": "integer", "default": 2},
                "cooldown_sec": {"type": "number", "default": 30.0},
            },
        },
    },
    {
        "name": "kdn_synthesize_tor_bridge",
        "description": (
            "Synthesize or validate censorship-resistant Tor Pluggable Transport configurations "
            "(WebTunnel HTTPT+Nginx/Caddy decoy, obfs4 with IAT mode & Xray-REALITY compatibility, "
            "Iran-resilient multi-front Snowflake, or Tor-over-KDN-DNS/FakeHTTP chain)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "transport": {
                    "type": "string",
                    "enum": ["webtunnel", "obfs4", "snowflake", "kdn-chain"],
                    "default": "webtunnel",
                },
                "server_ip": {"type": "string", "default": "198.51.100.42"},
                "server_port": {"type": "integer", "default": 443},
                "domain": {"type": "string", "default": "cdn.example-mirror.org"},
                "sni_override": {"type": "string"},
                "iat_mode": {"type": "integer", "default": 1},
                "socks_port": {"type": "integer", "default": 9050},
                "kdn_socks_port": {"type": "integer", "default": 1080},
                "seed": {"type": "string"},
                "bridge_line": {"type": "string", "description": "If provided, validates this Tor Bridge line instead of synthesizing."},
            },
        },
    },
    {
        "name": "kdn_live_failover_test",
        "description": (
            "Run a live dual-carrier encrypted loopback failover test (FakeHTTP primary -> "
            "DPI RST cut -> AmneziaUDP backup) verifying LiveFailoverRuntime zero-drop "
            "failover and real-time FailoverEventBus telemetry."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "payload_bytes": {"type": "integer", "default": 512},
            },
        },
    },
    {
        "name": "kdn_live_dns_striping_failover",
        "description": (
            "Run a live 3-tier blackout survival loopback test: FakeHTTP primary -> "
            "multi-resolver striped KDN-DNS (TXT across 2 local relays) -> polymorphic "
            "AAAA IPv6 record packing + Chinvat stealth DNS NAT relay promotion, "
            "verifying zero-drop encrypted continuity and FailoverEventBus events."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "payload_bytes": {"type": "integer", "default": 256},
            },
        },
    },
    {
        "name": "kdn_live_dtn_mesh_sync",
        "description": (
            "Run a live 3-node TOTAL_RF_BLACKOUT DTN store-and-forward test: isolated Node A seals "
            "X25519+ChaCha20-Poly1305 bundles to disk, syncs via TCP anti-entropy gossip through "
            "zero-trust mule Node B to gateway Node C, opportunistically drains over FakeHTTP to Exit, "
            "and purges delivered bundles on Node B via tombstone back-sync."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "bundle_count": {"type": "integer", "default": 2},
                "payload_bytes": {"type": "integer", "default": 192},
            },
        },
    },
    {
        "name": "kdn_live_mesh_discovery",
        "description": (
            "Run a live 3-node zero-config UDP signed beacon peer discovery test: verifies "
            "HMAC-SHA256 PSK beacon authentication, rejects rogue and replayed beacons, learns "
            "2-hop Exit Gateway routes via neighbor re-advertisement, and triggers automatic DTN gossip sync."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "bundle_count": {"type": "integer", "default": 2},
                "payload_bytes": {"type": "integer", "default": 160},
            },
        },
    },
    {
        "name": "kdn_bootstrap_bundle",
        "description": (
            "Export, import, inspect, or self-test passphrase-encrypted offline kdn://boot/v1/ "
            "onboarding bundles (zlib + scrypt + ChaCha20-Poly1305) with numbered SMS chunks and "
            "ready-to-run kdn up commands for air-gapped Windows, Linux, and Rooted Android peers."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["selftest", "export", "import", "inspect"],
                    "default": "selftest",
                },
                "cluster_name": {"type": "string", "default": "tehran-nin-survival"},
                "passphrase": {"type": "string", "default": "kdn-airgap-passphrase-v26"},
                "uri": {"type": "string"},
                "exit_host": {"type": "string", "default": "203.0.113.42"},
                "exit_port": {"type": "integer", "default": 8080},
                "exit_pubkey_hex": {"type": "string"},
                "primary_carrier": {"type": "string", "default": "fakehttp"},
                "spoof_host": {"type": "string", "default": "cdn.aparat.com"},
                "backup_carriers": {"type": "array", "items": {"type": "string"}},
                "dns_tunnel_domain": {"type": "string", "default": "t.kdn.local"},
                "dns_resolvers": {"type": "array", "items": {"type": "string"}},
                "chinvat_relays": {"type": "array", "items": {"type": "string"}},
            },
        },
    },
    {
        "name": "kdn_live_bonded_striping",
        "description": (
            "Run a live 3-carrier encrypted loopback weighted bandwidth striping test "
            "(FakeHTTP + AmneziaUDP + QUIC/MASQUE) verifying Smooth Weighted Round-Robin "
            "chunk distribution, ordered reassembly, and zero-drop mid-transfer carrier-cut redistribution."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "payload_bytes": {"type": "integer", "default": 4096},
                "chunk_size": {"type": "integer", "default": 512},
                "max_concurrency": {"type": "integer", "default": 6},
            },
        },
    },
    {
        "name": "kdn_traffic_mimicry",
        "description": (
            "Audit spec-accurate JA4 TLS ClientHello fingerprints (Firefox/Chrome GREASE-stripped/legacy), "
            "list domestic traffic profiles (aparat_hls_video, digikala_browsing, shaparak_api, voip_webrtc_media), "
            "or run a live encrypted FakeHTTP lossless traffic-shaping & ML-evasion (JSD/Wasserstein) verification."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["selftest", "ja4", "profiles"],
                    "default": "selftest",
                },
                "profile": {
                    "type": "string",
                    "enum": ["aparat_hls_video", "digikala_browsing", "shaparak_api", "voip_webrtc_media"],
                    "default": "aparat_hls_video",
                },
                "payload_bytes": {"type": "integer", "default": 24576},
                "chaff_ratio": {"type": "number"},
                "sni": {"type": "string", "default": "cdn.aparat.com"},
            },
        },
    },
    {
        "name": "kdn_diagnostic_bundle",
        "description": "Collect, secret-redact, export (.tar.gz/.zip), or HMAC-verify a portable KDN censorship diagnostic bundle (Blackout Autopsy + JA4 audit + Traffic Mimicry + 6-strategy DPI Evasion Matrix + host environment).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["selftest", "export", "verify", "redact_preview"],
                    "default": "selftest",
                },
                "simulate_regime": {
                    "type": "string",
                    "enum": ["OPEN_INTERNET", "SNI_DPI_FILTERED", "NIN_INTRANET_ONLY", "DNS_ONLY_SURVIVAL", "TOTAL_RF_BLACKOUT"],
                    "default": "NIN_INTRANET_ONLY",
                },
                "profile": {
                    "type": "string",
                    "enum": ["aparat_hls_video", "digikala_browsing", "shaparak_api", "voip_webrtc_media"],
                    "default": "aparat_hls_video",
                },
                "sni": {"type": "string", "default": "cdn.aparat.com"},
                "anonymize_ips": {"type": "boolean", "default": True},
                "signing_key": {"type": "string"},
                "archive_path": {"type": "string"},
                "sample_payload": {"type": "object"},
            },
        },
    },
    {
        "name": "kdn_ooni_ingest",
        "description": "Ingests OONI Probe JSONL/JSON measurements, operator CSV logs, or KDN v2.9.0 diagnostic bundles, correlates per-ASN censorship drift (AS44244 Irancell, AS197207 MCI, AS58224 TCI, etc.), ranks surviving resolvers/SNIs, and synthesizes ready-to-run KDN carrier + evasion profiles.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["selftest", "ingest_sample", "ingest_jsonl", "ingest_csv"],
                    "default": "selftest",
                },
                "scenario": {
                    "type": "string",
                    "enum": ["iran-multi-asn", "irancell-escalation", "mci-nin-blackout", "tci-tls-dpi"],
                    "default": "iran-multi-asn",
                },
                "data": {"type": "string", "description": "Raw OONI JSONL/JSON or CSV text (or file path) for ingest_jsonl / ingest_csv."},
                "asn_filter": {"type": "string", "description": "Optional ASN filter such as AS44244 or AS197207."},
            },
        },
    },
    {
        "name": "kdn_policy_autotune",
        "description": "Runs KDN's Autonomous Live Evasion Auto-Tuner & Continuous Carrier Policy Controller (closed-loop evasion candidate scoring, IRGFW Nov-2026 TLS-frag-block / 10-packet throttle adaptation, OONI ASN drift sync, hysteresis rollback, or live dual-carrier encrypted loopback hot-reconfig).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["live_test", "scenario", "score_candidates"],
                    "default": "live_test",
                },
                "scenario": {
                    "type": "string",
                    "enum": ["irancell-nov2026-escalation", "ooni-asn-drift-sync", "flap-resistance-recovery", "cellular-loss-udp-escalation"],
                    "default": "irancell-nov2026-escalation",
                },
                "target_os": {
                    "type": "string",
                    "enum": ["linux", "windows", "android-root"],
                    "default": "linux",
                },
                "regime": {"type": "string", "default": "SNI_DPI_FILTERED"},
                "tls_frag_blocked": {"type": "boolean", "default": False},
                "packet_count_throttle": {"type": "boolean", "default": False},
                "dns_txt_blocked": {"type": "boolean", "default": False},
                "payload_bytes": {"type": "integer", "default": 512},
            },
        },
    },
    {
        "name": "kdn_sidecar_supervise",
        "description": "Manages Xray-core (REALITY+XHTTP/Vision) & sing-box sidecar lifecycles with live RFC 1928 SOCKS5 + HTTP generate_204 health probing, automatic REALITY/XHTTP parameter rotation, exponential-backoff crash recovery, and native KDN carrier failover handoff.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["live_test", "scenario", "detect_and_plan"],
                    "default": "live_test",
                },
                "scenario": {
                    "type": "string",
                    "enum": ["dpi-xhttp-rotation-and-failover", "crash-recovery-backoff", "singbox-urltest-failover"],
                    "default": "dpi-xhttp-rotation-and-failover",
                },
                "engine": {
                    "type": "string",
                    "enum": ["xray", "sing-box"],
                    "default": "xray",
                },
                "platform_target": {
                    "type": "string",
                    "enum": ["auto", "linux", "windows", "android"],
                    "default": "linux",
                },
                "fallback_carrier": {"type": "string", "default": "fakehttp"},
                "payload_bytes": {"type": "integer", "default": 512},
            },
        },
    },
    {
        "name": "kdn_chinvat_orchestrate",
        "description": "Orchestrates zero-trust Chinvat domestic Iranian VPS relays (stealth UDP DNS NAT + transparent TCP FakeHTTP bridge) with live Iran sinkhole (10.10.34.34-36) detection, stealth port-hopping, multi-hop failover, and Win/Linux/Rooted-Android deployment plans.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["live_test", "scenario", "deploy_plan"],
                    "default": "live_test",
                },
                "scenario": {
                    "type": "string",
                    "enum": ["nin-domestic-port-block", "dc-dns-sinkhole-failover", "multi-hop-nin-escalation"],
                    "default": "dc-dns-sinkhole-failover",
                },
                "platform_target": {
                    "type": "string",
                    "enum": ["linux", "windows", "android"],
                    "default": "linux",
                },
                "relay_host": {"type": "string", "default": "185.143.232.10"},
                "exit_host": {"type": "string", "default": "198.51.100.42"},
                "payload_bytes": {"type": "integer", "default": 512},
            },
        },
    },
    {
        "name": "kdn_android_adb_bridge",
        "description": "Live Rooted Android (su) ADB & Magisk/KernelSU Runtime Verification Bridge: audits root manager (Magisk/KernelSU/APatch), kernel netfilter (TPROXY/MARK/TTL/owner/socket), detects netd policy-routing drift and Private DNS/IPv6 DNS leaks, auto-heals iptables/ip-rule chains, stages SHA-256 verified Magisk .zip modules, and binds ADB reverse/forward USB tunnels.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["verify", "live_adb"],
                    "default": "verify",
                },
                "scenario": {
                    "type": "string",
                    "enum": ["healthy-magisk-hotspot", "netd-drift-private-dns-leak", "unrooted-or-missing-tproxy"],
                    "default": "netd-drift-private-dns-leak",
                },
                "serial": {"type": "string"},
                "auto_heal": {"type": "boolean", "default": True},
                "deploy_module": {"type": "boolean", "default": True},
                "bind_tunnels": {"type": "boolean", "default": True},
                "dry_run": {"type": "boolean", "default": True},
                "kdn_uid": {"type": "integer", "default": 10250},
                "tproxy_port": {"type": "integer", "default": 12345},
                "dns_port": {"type": "integer", "default": 5353},
                "hotspot_iface": {"type": "string", "default": "wlan1"},
            },
        },
    },
    {
        "name": "kdn_dpi_classifier",
        "description": "PCAP-Free Live DPI Signature Fingerprinter & Censorship-Block Classifier: classifies active TCP RST injection post-ClientHello, silent SNI blackholing, 6-10 packet graylist throttling, TLS fragmentation blocking, HTTP blockpage injection, DNS sinkholing, and UDP protocol-whitelist drops purely from userspace sockets (no root/PCAP) and feeds verdicts directly into AutonomousPolicyController.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["scenario", "live_probe"],
                    "default": "scenario",
                },
                "scenario": {
                    "type": "string",
                    "enum": [
                        "mci-rst-injection",
                        "irancell-tls-frag-block",
                        "filternet-graylist-throttle",
                        "tci-dns-http-sinkhole",
                        "nin-protocol-whitelist",
                        "open-unfiltered",
                    ],
                    "default": "mci-rst-injection",
                },
                "host": {"type": "string"},
                "port": {"type": "integer", "default": 443},
                "sni": {"type": "string"},
                "timeout": {"type": "number", "default": 1.5},
                "target_os": {
                    "type": "string",
                    "enum": ["windows", "linux", "android-root"],
                    "default": "linux",
                },
                "asn": {"type": "string", "default": "AS197207"},
                "feed_policy_controller": {"type": "boolean", "default": True},
            },
        },
    },
    {
        "name": "kdn_blockcheck",
        "description": "Automated blockcheck-Style Live DPI Desync Auto-Discovery & Cross-Platform Rule Synthesizer: sweeps multi-stage desync strategies (multisplit, tlsrec, multidisorder, fake+badseq, fake+low-ttl, hostfakesplit, fakeddisorder+seqovl, HTTP methodeol/hostdot, QUIC v2 fake Initial), ranks the minimal fastest winner, compiles Windows (WinDivert), Linux (nftables NFQUEUE), and Rooted Android (su iptables+netd+Magisk) rules, and feeds AutonomousPolicyController.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["scenario", "live"],
                    "default": "scenario",
                },
                "scenario": {
                    "type": "string",
                    "enum": [
                        "stateless-sni-dpi",
                        "stateful-reassembly-dpi",
                        "mci-rst-hop-sensitive",
                        "http-host-blockpage",
                        "quic-initial-dpi",
                        "open-unfiltered",
                    ],
                    "default": "stateful-reassembly-dpi",
                },
                "host": {"type": "string"},
                "port": {"type": "integer", "default": 443},
                "target_sni": {"type": "string"},
                "timeout": {"type": "number", "default": 1.5},
                "target_os": {
                    "type": "string",
                    "enum": ["windows", "linux", "android-root"],
                    "default": "linux",
                },
                "asn": {"type": "string", "default": "AS197207"},
                "dpi_block_class": {"type": "string"},
                "feed_policy_controller": {"type": "boolean", "default": True},
            },
        },
    },
    {
        "name": "kdn_cdn_scan",
        "description": "Multi-CDN Clean Anycast Edge IP Scanner & Stall-Resistant Validator: scans official Cloudflare, Fastly, Gcore, and ArvanCloud anycast CIDRs using a 3-stage TCP -> multi-attempt TLS/HTTP /cdn-cgi/trace edge identity -> sustained-payload stream-stall detection pipeline, scores clean edges 0-100, exports KDN splithttp_tls / quic_masque / Xray-core VLESS+XHTTP / sing-box / OS configs, and feeds AutonomousPolicyController.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["scenario", "live"],
                    "default": "scenario",
                },
                "scenario": {
                    "type": "string",
                    "enum": [
                        "iran-nov2026-cf-throttle",
                        "mixed-cloudflare-clean",
                        "asiatech-cf-timeout",
                        "multi-cdn-healthy",
                        "total-cdn-blackout",
                    ],
                    "default": "iran-nov2026-cf-throttle",
                },
                "providers": {
                    "type": "array",
                    "items": {"type": "string"},
                    "default": ["cloudflare", "fastly", "gcore"],
                },
                "ports": {
                    "type": "array",
                    "items": {"type": "integer"},
                    "default": [443],
                },
                "sni": {"type": "string", "default": "speed.cloudflare.com"},
                "max_per_provider": {"type": "integer", "default": 6},
                "timeout": {"type": "number", "default": 2.0},
                "chunk_stall_timeout": {"type": "number", "default": 1.5},
                "target_os": {
                    "type": "string",
                    "enum": ["windows", "linux", "android-root"],
                    "default": "linux",
                },
                "asn": {"type": "string", "default": "AS197207"},
                "top_n": {"type": "integer", "default": 5},
                "feed_policy_controller": {"type": "boolean", "default": True},
            },
        },
    },
    {
        "name": "kdn_amneziawg_v2",
        "description": "AmneziaWG 2.0 / 3.1 (AWG 2.0/3.1) Obfuscated UDP Carrier, CPS Signature Engine (I1-I5) & Config Synthesizer: generates/validates S1-S4 padding & non-overlapping H1-H4 dynamic header ranges (or AWG 3.1 HeaderProtectionKey), runs live encrypted UDP loopback with dark-port probe verification, and synthesizes Windows/Linux/Rooted-Android awg0.conf bundles.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["live_test", "synth", "validate"],
                    "default": "live_test",
                },
                "version": {
                    "type": "string",
                    "enum": ["awg-2.0", "awg-3.1"],
                    "default": "awg-2.0",
                },
                "cps_preset": {
                    "type": "string",
                    "enum": ["quic_initial", "dns_reply", "sip_invite", "stun_binding", "dtls_hello"],
                    "default": "quic_initial",
                },
                "server_host": {"type": "string", "default": "203.0.113.42"},
                "server_port": {"type": "integer", "default": 443},
                "iran_split_tunnel": {"type": "boolean", "default": True},
                "target_os": {
                    "type": "string",
                    "enum": ["windows", "linux", "android-root"],
                    "default": "linux",
                },
                "payload_bytes": {"type": "integer", "default": 2048},
                "seed": {"type": "string"},
            },
        },
    },
    {
        "name": "kdn_hysteria2",
        "description": "Hysteria 2 (QUIC/HTTP3 Masquerade 233 HyOK, Salamander & Gecko Handshake Fragmentation, Brutal Congestion Control, and Random-Interval UDP Port Hopping): runs live encrypted loopback with active probe & loss-recovery verification or synthesizes Windows/Linux/Rooted-Android YAML + hysteria2:// URI bundles.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["live_test", "synth", "validate"],
                    "default": "live_test",
                },
                "obfs_mode": {
                    "type": "string",
                    "enum": ["none", "salamander", "gecko"],
                    "default": "gecko",
                },
                "server_host": {"type": "string", "default": "203.0.113.42"},
                "server_port": {"type": "integer", "default": 443},
                "sni": {"type": "string", "default": "cdn.aparat.com"},
                "up_mbps": {"type": "integer", "default": 50},
                "down_mbps": {"type": "integer", "default": 100},
                "port_hopping_spec": {"type": "string", "default": "20000-25000"},
                "simulated_loss_rate": {"type": "number", "default": 0.0},
                "target_os": {
                    "type": "string",
                    "enum": ["windows", "linux", "android-root"],
                    "default": "linux",
                },
                "payload_bytes": {"type": "integer", "default": 2048},
                "seed": {"type": "string"},
            },
        },
    },
    {
        "name": "kdn_live_udp_obfs_failover",
        "description": "Run live 3-tier next-gen UDP/QUIC obfuscated failover loopback (FakeHTTP -> Hysteria 2 Gecko/Brutal under packet loss -> AmneziaWG 2.0/3.1 CPS) or cellular-loss policy drill.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["live_test", "policy_drill", "failover_drill"],
                    "default": "live_test",
                },
                "payload_bytes": {"type": "integer", "default": 1024},
                "simulated_loss_rate": {"type": "number", "default": 0.15},
                "target_os": {
                    "type": "string",
                    "enum": ["windows", "linux", "android-root"],
                    "default": "linux",
                },
            },
        },
    },
    {
        "name": "kdn_ech_bootstrap",
        "description": "Encrypted Client Hello (ECH, RFC 9849) + DNS HTTPS RR (RFC 9460 Type 65) & RFC 8484 DoH Bootstrap Engine: runs live DoH Type-65 rescue + ECH 0xfe0d ClientHello seal/decrypt loopback, classifies ECH censorship (Iran DNS Type-65 stripping vs Russia TSPU 0xfe0d drops), or synthesizes Xray-core/sing-box/browser/OS ECH bundles.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["live_test", "synth", "scenario"],
                    "default": "live_test",
                },
                "inner_sni": {"type": "string", "default": "blocked-news.org"},
                "public_name": {"type": "string", "default": "cloudflare-ech.com"},
                "doh_endpoint": {"type": "string", "default": "https://1.1.1.1/dns-query"},
                "scenario": {
                    "type": "string",
                    "enum": ["iran-dns-type65-stripped", "russia-tspu-ech-dropped", "doh-blocked-chinvat-rescue", "open-ech-native"],
                    "default": "iran-dns-type65-stripped",
                },
                "target_os": {
                    "type": "string",
                    "enum": ["windows", "linux", "android-root"],
                    "default": "linux",
                },
                "seed": {"type": "string"},
            },
        },
    },
    {
        "name": "kdn_ech_splithttp_test",
        "description": "Live RFC 8484 DoH Type-65 bootstrap + RFC 9849 ECH-wrapped SplitHTTP carrier loopback test and autonomous ECH policy upgrade / TSPU pivot drill.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["live_test", "policy_drill", "combined"],
                    "default": "combined",
                },
                "inner_sni": {"type": "string", "default": "blocked-news.org"},
                "public_name": {"type": "string", "default": "cloudflare-ech.com"},
                "payload_bytes": {"type": "integer", "default": 1024},
                "target_os": {
                    "type": "string",
                    "enum": ["windows", "linux", "android-root"],
                    "default": "linux",
                },
            },
        },
    },
    {
        "name": "kdn_encrypted_dns_race",
        "description": "Concurrently race DoH (RFC 8484), DoT (RFC 7858), DoQ (RFC 9250), and Chinvat domestic-relay DoH providers to classify selective ISP blocking (DoT TCP RST, DoH SNI silent drop, Iran 10.10.34.36 sinkhole), rescue RFC 9460 Type 65 ECHConfigList, verify ECH SplitHTTP handoff, and synthesize Windows/Linux/Rooted-Android/Xray/sing-box DNS configs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["live_test", "scenario", "combined"], "default": "live_test"},
                "scenario": {
                    "type": "string",
                    "enum": [
                        "russia-aug2026-doh-dot-block",
                        "iran-filternet-isp-selective",
                        "total-doh-dot-block-chinvat-only",
                    ],
                    "default": "russia-aug2026-doh-dot-block",
                },
                "domain": {"type": "string", "default": "blocked-news.org"},
                "public_name": {"type": "string", "default": "cloudflare-ech.com"},
                "verify_splithttp": {"type": "boolean", "default": True},
                "payload_bytes": {"type": "integer", "default": 512},
                "target_os": {"type": "string", "enum": ["linux", "windows", "android-root"], "default": "linux"},
                "feed_policy_controller": {"type": "boolean", "default": True},
            },
        },
    },
    {
        "name": "kdn_self_test_loopback",
        "description": "Execute a real in-process end-to-end encrypted loopback test verifying KDN-FakeHTTP, KDN-DNS (TXT & AAAA), and 3-hop KDN-Mesh zero-trust relays transferring live payloads.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "kdn_dns_proxy",
        "description": "Run the v2.24.0 Live Censorship-Resistant Local Stub DNS Proxy verification or scenario: RFC 2544 FakeIP (198.18.0.0/15 + fc00::/18) with SOCKS5 reverse-resolution, Iran 10.10.34.34-36 sinkhole blocking + encrypted DoH/DoQ failover, RFC 9460 Type 65 ECH cache, and Windows/Linux/Rooted-Android config synthesis.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["live_test", "scenario", "combined"], "default": "live_test"},
                "scenario": {
                    "type": "string",
                    "enum": ["iran-isp-sinkhole-shield", "fakeip-socks5-zero-leak", "ech-type65-cache-and-racer-failover"],
                    "default": "iran-isp-sinkhole-shield",
                },
                "domain": {"type": "string", "default": "blocked-news.org"},
                "domestic_domain": {"type": "string", "default": "cdn.aparat.com"},
                "public_name": {"type": "string", "default": "cloudflare-ech.com"},
                "target_os": {"type": "string", "enum": ["linux", "windows", "android-root"], "default": "linux"},
                "feed_policy_controller": {"type": "boolean", "default": True},
            },
        },
    },
    {
        "name": "kdn_tun_leak_audit",
        "description": "Run the v2.25.0 Live Transparent Proxy / TUN-to-FakeIP Bridge & Multi-Vector Leak Self-Audit across plaintext UDP:53, Android Private DNS DoT:853, IPv6 dual-stack RDNSS, QUIC UDP:443 bypass, WebRTC STUN 3478/19302, and hotspot wlan1 isolation, synthesizing Windows/Linux/Rooted-Android/sing-box/Xray remediation.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["live_test", "scenario", "combined"], "default": "live_test"},
                "scenario": {
                    "type": "string",
                    "enum": [
                        "iran-android-tproxy-hardened",
                        "windows-windivert-nrpt-strict",
                        "linux-nftables-tun-strict-route",
                        "exposed-partial-vpn-audit",
                    ],
                    "default": "iran-android-tproxy-hardened",
                },
                "domain": {"type": "string", "default": "blocked-press.org"},
                "target_os": {"type": "string", "enum": ["linux", "windows", "android-root"], "default": "linux"},
                "simulate_exposed": {"type": "boolean", "default": False},
                "feed_policy_controller": {"type": "boolean", "default": True},
            },
        },
    },
    {
        "name": "kdn_split_tunnel",
        "description": (
            "Project KDN v2.26.0 Live Per-App Split-Tunnel Rule Compiler & Real-Time Flow Inspector: "
            "compiles domestic-NIN vs. international-tunnel vs. strict-block policies across Windows "
            "(process_name/NRPT/Firewall), Linux (nftables socket cgroupv2 + meta skuid), Rooted Android "
            "(su per-UID iptables + AndroidTProxyShell applist.conf), sing-box, and Xray-core, and "
            "evaluates live FakeIP/app/sinkhole/STUN flows."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["live_test", "compile"],
                    "default": "live_test",
                },
                "scenario": {
                    "type": "string",
                    "enum": [
                        "iran-nin-banking-direct",
                        "android-root-per-uid-tproxy",
                        "linux-cgroupv2-split",
                        "windows-process-strict-tunnel",
                    ],
                    "default": "iran-nin-banking-direct",
                },
                "target_os": {
                    "type": "string",
                    "enum": ["linux", "windows", "android-root"],
                },
                "feed_policy_controller": {"type": "boolean", "default": True},
            },
        },
    },
    {
        "name": "kdn_ruleset_compile",
        "description": (
            "Project KDN v2.27.0 Live GeoIP/GeoSite Rule-Set Compiler & Iran NIN Whitelist Auto-Updater: "
            "compiles canonical CIDR-collapsed sing-box v3 (.json/.srs), Xray-core (IPIfNonMatch + iran.dat), "
            "Clash YAML, and Windows/Linux/Rooted-Android rules; seals & verifies signed offline delta URIs "
            "(kdn://ruleset/v1/... + SMS chunks) with Iran DNS sinkhole sanitization and live hot-reload."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["live_test", "compile"],
                    "default": "live_test",
                },
                "profile": {
                    "type": "string",
                    "enum": [
                        "iran-nin-full",
                        "iran-banking-minimal",
                        "iran-nin-blackout-strict",
                        "dual-stack-custom",
                    ],
                    "default": "iran-nin-full",
                },
                "target_os": {
                    "type": "string",
                    "enum": ["linux", "windows", "android-root"],
                    "default": "linux",
                },
                "feed_policy_controller": {"type": "boolean", "default": True},
            },
        },
    },
    {
        "name": "kdn_subscription_sync",
        "description": (
            "Project KDN v2.28.0 Autonomous Out-of-Band (OOB) Bridge & Carrier Subscription Sync Engine: "
            "ingests multi-format subscriptions (Base64/raw share links, SIP008, sing-box JSON, Clash YAML), "
            "seals & verifies HMAC-SHA256 DNS-TXT/SMS OOB envelopes, sanitizes Iran sinkholes, scores nodes "
            "via live handshake probing + retirement pruning, and exports hot-swappable sing-box/Xray/KDN pools."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["live_test", "compile"],
                    "default": "live_test",
                },
                "profile": {
                    "type": "string",
                    "enum": [
                        "iran-blackout-resilient",
                        "reality-hysteria2-core",
                        "tor-oob-bridges",
                        "mixed-multi-carrier",
                    ],
                    "default": "iran-blackout-resilient",
                },
                "target_os": {
                    "type": "string",
                    "enum": ["linux", "windows", "android-root"],
                    "default": "linux",
                },
                "feed_policy_controller": {"type": "boolean", "default": True},
            },
        },
    },
    {
        "name": "kdn_session_migration",
        "description": (
            "Project KDN v2.29.0 Live QUICstep / Stork Connection Migration & Mid-Stream Stall "
            "Session Resumption Engine: classifies QUIC Long-Header vs. 1-RTT Short-Header datagrams, "
            "executes RFC 9000 PATH_CHALLENGE/PATH_RESPONSE + DCID rotation (post_handshake or Stork "
            "post_headers), recovers IRGFW 10-packet stalls via HMAC-SHA256 resumption tickets, reverts "
            "cleanly on server refusal, and synthesizes Windows/Linux/Rooted-Android/sing-box/Xray configs."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["live_test", "compile"],
                    "default": "live_test",
                },
                "profile": {
                    "type": "string",
                    "enum": [
                        "quicstep-post-handshake",
                        "stork-post-headers",
                        "iran-graylist-resumption",
                        "mobile-nat-rebind",
                    ],
                    "default": "stork-post-headers",
                },
                "target_os": {
                    "type": "string",
                    "enum": ["linux", "windows", "android-root"],
                    "default": "linux",
                },
                "payload_bytes": {"type": "integer", "default": 8192},
                "feed_policy_controller": {"type": "boolean", "default": True},
            },
        },
    },
    {
        "name": "kdn_chaos_suite",
        "description": (
            "Project KDN v2.30.0 Automated End-to-End Censorship Chaos & Multi-Fault Resilience "
            "Harness: orchestrates simultaneous layered censorship faults (DNS sinkhole, carrier "
            "cut, QUIC stall migration, OOB subscription poisoning, DPI RST, TUN leak, Android "
            "netd/split-tunnel/NAT-rebind) into a deterministic 0-100 Resilience Scorecard, MTTR, "
            "CI SLA gate, Markdown summary, and Windows/Linux/Rooted-Android remediation hooks."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["live_test", "plan"],
                    "default": "live_test",
                },
                "suite": {
                    "type": "string",
                    "enum": [
                        "iran-2026-stealth-blackout",
                        "total-dpi-protocol-sabotage",
                        "mobile-android-root-blackout",
                        "full-stack-ci-regression",
                        "asymmetric-cdn-and-tls-in-tls-dpi",
                    ],
                    "default": "iran-2026-stealth-blackout",
                },
                "target_os": {
                    "type": "string",
                    "enum": ["linux", "windows", "android-root"],
                    "default": "linux",
                },
                "min_score": {"type": "number", "default": 85.0},
                "feed_policy_controller": {"type": "boolean", "default": True},
            },
        },
    },
    {
        "name": "kdn_observability_replay",
        "description": (
            "Project KDN v2.32.0 Real-Time Censorship Incident Replay & PCAP-Free Live "
            "Telemetry Exporter: exports Prometheus 0.0.4 metrics & OpenTelemetry OTLP/JSON "
            "2026 correlated logs/spans with secret redaction, evaluates blackout anomaly alerts, "
            "and replays signed JSONL timelines through AutonomousPolicyController."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["live_test", "plan"], "default": "live_test"},
                "preset": {
                    "type": "string",
                    "enum": [
                        "iran-nin-2026-escalation",
                        "cellular-udp-throttle-storm",
                        "multi-vector-dpi-middlebox",
                    ],
                    "default": "iran-nin-2026-escalation",
                },
                "target_os": {"type": "string", "enum": ["linux", "windows", "android-root"], "default": "linux"},
                "jsonl_input": {"type": "string"},
                "feed_policy_controller": {"type": "boolean", "default": True},
            },
        },
    },
    {
        "name": "kdn_live_xhttp_failover",
        "description": (
            "Project KDN v2.38.0 3-Tier Asymmetric CDN Self-Healing Failover: runs live encrypted "
            "loopback verification (KDN-XHTTP Dual-Path 2-port -> KDN-AnyTLS dynamic padding -> "
            "Hysteria 2 Gecko/Brutal), deterministic asymmetric-cdn-dpi-escalation failover drill, "
            "or asymmetric-upload-throttle-drift bandit drill."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["live_test", "failover_drill", "bandit_drill"],
                    "default": "live_test",
                },
                "payload_bytes": {"type": "integer", "default": 1024},
                "preset": {
                    "type": "string",
                    "enum": ["cdn-asymmetric-iran", "reality-dual-path", "mobile-low-overhead"],
                    "default": "cdn-asymmetric-iran",
                },
                "target_os": {
                    "type": "string",
                    "enum": ["windows", "linux", "android-root"],
                    "default": "linux",
                },
            },
        },
    },
    {
        "name": "kdn_live_tls_in_tls_failover",
        "description": (
            "Project KDN v2.36.0 3-Tier TLS-in-TLS Self-Healing Failover: runs live encrypted "
            "loopback verification (SplitHTTP -> KDN-AnyTLS dynamic padding -> Hysteria 2 Gecko/Brutal), "
            "deterministic tls-in-tls-dpi-escalation failover drill, or tls-in-tls-dpi-drift bandit drill."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["live_test", "failover_drill", "bandit_drill"],
                    "default": "live_test",
                },
                "payload_bytes": {"type": "integer", "default": 1024},
                "padding_preset": {
                    "type": "string",
                    "enum": ["default", "aggressive-iran-dpi", "low-overhead-mobile"],
                    "default": "aggressive-iran-dpi",
                },
                "target_os": {
                    "type": "string",
                    "enum": ["windows", "linux", "android-root"],
                    "default": "linux",
                },
            },
        },
    },
    {
        "name": "kdn_anytls",
        "description": (
            "Project KDN v2.35.0 KDN-AnyTLS (11th Covert Carrier): TLS-in-TLS anti-fingerprinting "
            "carrier with configurable multi-stage padding schemes (default, aggressive-iran-dpi, "
            "low-overhead-mobile), persistent idle-session pool, SHA-256 auth + active-probe HTTP "
            "decoy fallback, sing-box 1.12+/Mihomo config synthesis, and Windows/Linux/Rooted Android plans."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["test", "synth"], "default": "test"},
                "padding_preset": {
                    "type": "string",
                    "enum": ["default", "aggressive-iran-dpi", "low-overhead-mobile"],
                    "default": "default",
                },
                "sni": {"type": "string", "default": "cdn.cloudflare.net"},
                "server": {"type": "string", "default": "edge.example.org"},
                "port": {"type": "integer", "default": 8445},
                "min_idle_session": {"type": "integer", "default": 5},
                "target_os": {"type": "string", "enum": ["linux", "windows", "android-root"], "default": "linux"},
                "push_padding_update": {"type": "boolean", "default": True},
                "feed_policy_controller": {"type": "boolean", "default": True},
            },
        },
    },
    {
        "name": "kdn_bandit_select",
        "description": (
            "Project KDN v2.34.0 Multi-Armed Bandit Adaptive Carrier & Evasion Selector: "
            "runs non-stationary Discounted Thompson Sampling or Discounted UCB1 across "
            "KDN's (carrier, evasion_strategy) arms per ASN, regime, and time-of-day window "
            "with concept-drift shock detection, HMAC-SHA256 signed state export, and "
            "Windows/Linux/Rooted Android runtime plans."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["simulate", "select"], "default": "simulate"},
                "scenario": {
                    "type": "string",
                    "enum": [
                        "iran-evening-dpi-shift",
                        "irancell-cellular-udp-loss",
                        "tci-nin-whitelist-lockdown",
                        "tls-in-tls-dpi-drift",
                        "shatel-quic-throttle-recovery",
                    ],
                    "default": "iran-evening-dpi-shift",
                },
                "algorithm": {
                    "type": "string",
                    "enum": ["discounted_thompson", "discounted_ucb1"],
                    "default": "discounted_thompson",
                },
                "asn": {"type": "string", "default": "AS197207"},
                "regime": {"type": "string", "default": "SNI_DPI_FILTERED"},
                "time_bucket": {
                    "type": "string",
                    "enum": ["off_peak", "daytime", "peak_evening", "midnight_window"],
                    "default": "peak_evening",
                },
                "target_os": {"type": "string", "enum": ["linux", "windows", "android-root"], "default": "linux"},
                "rounds_per_phase": {"type": "integer", "default": 36},
                "discount_gamma": {"type": "number", "default": 0.96},
                "feed_policy_controller": {"type": "boolean", "default": True},
            },
        },
    },
    {
        "name": "kdn_triage_playbook",
        "description": (
            "Project KDN v2.33.0 Local AI Incident Triage & Autonomous Recovery Playbook "
            "Compiler: collapses alert storms into a single root-cause diagnosis, compiles "
            "an HMAC-SHA256 signed multi-step recovery playbook with Windows/Linux/Rooted "
            "Android rollback plans, and executes steps under read_only, dry_run, or "
            "supervised autonomy guardrails."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["execute", "compile"], "default": "execute"},
                "preset": {
                    "type": "string",
                    "enum": [
                        "iran-nin-2026-escalation",
                        "cellular-udp-throttle-storm",
                        "multi-vector-dpi-middlebox",
                        "regional-isp-sni-whitelist-lockdown",
                        "asymmetric-cdn-upload-throttle-and-tls-dpi",
                    ],
                    "default": "iran-nin-2026-escalation",
                },
                "target_os": {"type": "string", "enum": ["linux", "windows", "android-root"], "default": "linux"},
                "autonomy_level": {
                    "type": "string",
                    "enum": ["read_only", "dry_run", "supervised"],
                    "default": "supervised",
                },
                "approve_high_risk": {"type": "boolean", "default": False},
                "execute_mcp": {"type": "boolean", "default": False},
                "jsonl_input": {"type": "string"},
                "feed_policy_controller": {"type": "boolean", "default": True},
            },
        },
    },
    {
        "name": "kdn_oob_rendezvous",
        "description": (
            "Project KDN v2.31.0 Encrypted Peer-to-Peer Bootstrap Rendezvous & Air-Gapped "
            "Optical/Acoustic/LAN Exchange: transfers sealed kdn://boot/v1/ bundles across "
            "isolated Windows, Linux, and Rooted Android devices via Fountain-Coded Animated QR "
            "(LT XOR rateless droplets tolerant to 30%+ drops), Pure-Python Acoustic FSK WAV "
            "(audible 1.8-3.9 kHz or near-ultrasound 15.2-18.2 kHz + CRC-8), and zero-config "
            "LAN UDP X25519 + ChaCha20-Poly1305 with 4-digit SAS verification."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["live_test", "plan"],
                    "default": "live_test",
                },
                "channel": {
                    "type": "string",
                    "enum": ["all", "fountain-qr", "acoustic-fsk", "lan-udp"],
                    "default": "all",
                },
                "target_os": {
                    "type": "string",
                    "enum": ["linux", "windows", "android-root"],
                    "default": "linux",
                },
                "acoustic_profile": {
                    "type": "string",
                    "enum": ["audible", "ultrasound"],
                    "default": "audible",
                },
                "qr_drop_rate": {"type": "number", "default": 0.30},
                "acoustic_noise_stddev": {"type": "number", "default": 0.04},
                "feed_policy_controller": {"type": "boolean", "default": True},
            },
        },
    },
    {
        "name": "kdn_xhttp_dual",
        "description": (
            "v2.37.0 (12th Covert Carrier): Run live 2-port asymmetric KDN-XHTTP v2 Dual-Path CDN "
            "verification (separated uplink/downlink endpoints, randomizable X-Padding, XMUX pool, "
            "active-probe HTTP decoy) or synthesize Xray-core downloadSettings JSON + vless:// URI "
            "and Windows/Linux/Rooted Android runtime plans."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["test", "synth"], "default": "test"},
                "preset": {
                    "type": "string",
                    "enum": ["cdn-asymmetric-iran", "reality-dual-path", "mobile-low-overhead"],
                    "default": "cdn-asymmetric-iran",
                },
                "xhttp_mode": {
                    "type": "string",
                    "enum": ["auto", "packet-up", "stream-up", "stream-one"],
                },
                "payload_bytes": {"type": "integer", "default": 2048},
                "uplink_host": {"type": "string", "default": "104.18.22.44"},
                "downlink_host": {"type": "string", "default": "151.101.65.140"},
                "target_os": {
                    "type": "string",
                    "enum": ["windows", "linux", "android-root"],
                    "default": "linux",
                },
                "feed_policy_controller": {"type": "boolean", "default": True},
            },
        },
    }
]


def _build_synthetic_client_hello(sni: str) -> bytes:
    """Builds a minimal syntactically valid TLS 1.3 ClientHello containing `sni` in extension 0x0000."""
    sni_b = sni.encode("ascii")
    # server_name extension payload: list_len(2) + type(1=0x00) + name_len(2) + name
    sni_entry = b"\x00" + len(sni_b).to_bytes(2, "big") + sni_b
    sni_ext_body = len(sni_entry).to_bytes(2, "big") + sni_entry
    ext_block = b"\x00\x00" + len(sni_ext_body).to_bytes(2, "big") + sni_ext_body
    # ClientHello body: version(2) + random(32) + sid_len(1) + cs_len(2)+cs(2) + comp_len(1)+comp(1) + ext_len(2)+ext
    ch_body = (
        b"\x03\x03"
        + (b"\x42" * 32)
        + b"\x00"
        + b"\x00\x02\x13\x01"
        + b"\x01\x00"
        + len(ext_block).to_bytes(2, "big")
        + ext_block
    )
    hs = b"\x01" + len(ch_body).to_bytes(3, "big") + ch_body
    return b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs


class KDNMCPServer:
    """JSON-RPC 2.0 Model Context Protocol Server for Project KDN."""

    async def handle_jsonrpc(self, req: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        req_id = req.get("id")
        method = req.get("method", "")
        params = req.get("params") or {}

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "kdn-engine-mcp", "version": __version__},
                },
            }

        if method == "notifications/initialized":
            return None

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS_SCHEMA}}

        if method == "tools/call":
            tool_name = params.get("name", "")
            args = params.get("arguments") or {}
            try:
                result_obj = await self.dispatch_tool(tool_name, args)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(result_obj, indent=2)}],
                        "isError": False,
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps({"error": str(exc)})}],
                        "isError": True,
                    },
                }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    async def dispatch_tool(self, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
        if name == "kdn_env_inspect":
            return detect_host_environment()

        if name == "kdn_blackout_probe":
            return await BlackoutAutopsyProbe.run(
                timeout=float(args.get("timeout", 2.0)),
                offline_simulation=args.get("offline_simulation"),
            )

        if name == "kdn_dns_scan":
            raw_list = args.get("resolvers")
            if raw_list:
                cands = []
                for item in raw_list:
                    if ":" in item:
                        h, p = item.rsplit(":", 1)
                        cands.append((h, int(p)))
                    else:
                        cands.append((item, 53))
            else:
                cands = DNSResolverScanner.IRAN_DEFAULT_CANDIDATES
            results = await DNSResolverScanner.scan(
                candidates=cands,
                tunnel_domain=args.get("tunnel_domain"),
                timeout=float(args.get("timeout", 1.5)),
            )
            return {"tested": len(results), "results": results}

        if name == "kdn_keygen":
            seed = args.get("seed_phrase")
            kp = KeyPair.from_seed(seed) if seed else KeyPair.generate()
            return {
                "public_key_hex": kp.public_hex,
                "private_key_hex": kp.private_hex,
                "deterministic": bool(seed),
            }

        if name == "kdn_craft_tls_fragment":
            sni = args.get("sni_hostname", "cloudflare.com")
            ch = _build_synthetic_client_hello(sni)
            frag = TLSFragmenter(
                strategy=args.get("strategy", "sni-split"),
                min_len=int(args.get("min_len", 4)),
                max_len=int(args.get("max_len", 20)),
                min_delay_ms=float(args.get("min_delay_ms", 8.0)),
                max_delay_ms=float(args.get("max_delay_ms", 20.0)),
            )
            plan = frag.plan_fragments(ch)
            return {
                "sni_detected": plan.sni_detected,
                "strategy": plan.strategy,
                "original_bytes": len(ch),
                "fragment_count": len(plan.chunks),
                "chunk_sizes": [len(c) for c in plan.chunks],
                "delays_ms": plan.delays_ms,
                "chunks_hex_preview": [c.hex()[:32] for c in plan.chunks],
            }

        if name == "kdn_craft_dns_qname":
            raw = args["payload_utf8"].encode("utf-8")
            domain = args["tunnel_domain"]
            qname = encode_qname(raw, domain, msg_type=args.get("msg_type", "d"))
            return {
                "qname": qname,
                "wire_length": len(qname) + 2,
                "within_vaydns_101b_clamp": (len(qname) + 2) <= 101,
                "within_rfc1035_253b_limit": len(qname) <= 253,
            }

        if name == "kdn_os_hook_plan":
            op = args["operation"]
            p = args.get("params") or {}
            dry_run = bool(args.get("dry_run", True))
            if op == "tproxy":
                plan = LinuxPlatformDriver.build_tproxy_plan(
                    tproxy_port=int(p.get("tproxy_port", 12345))
                )
            elif op == "chinvat":
                plan = LinuxPlatformDriver.build_chinvat_dns_bridge_plan(
                    stealth_port=int(p.get("stealth_port", 2053)),
                    datacenter_resolver_ip=p.get("datacenter_resolver_ip", "2.188.21.20"),
                )
            elif op == "mss_ttl":
                plan = LinuxPlatformDriver.build_mss_ttl_evasion_plan(
                    iface=p.get("iface", "eth0"), mss=int(p.get("mss", 1280)), ttl=int(p.get("ttl", 64))
                )
            elif op == "win_proxy":
                plan = WindowsPlatformDriver.build_system_proxy_plan(
                    http_port=int(p.get("http_port", 8118))
                )
            elif op == "windivert":
                plan = WindowsPlatformDriver.build_windivert_dpi_evasion_plan(
                    sni_split_bytes=int(p.get("sni_split_bytes", 3)),
                    fake_ttl=int(p.get("fake_ttl", 5)),
                )
            elif op == "win_nrpt":
                plan = WindowsPlatformDriver.build_nrpt_dns_pin_plan(
                    dns_server=p.get("dns_server", "127.0.0.1")
                )
            elif op == "android_uid_tproxy":
                plan = AndroidRootPlatformDriver.build_per_uid_tproxy_plan(
                    kdn_uid=int(p.get("kdn_uid", 10250)),
                    tproxy_port=int(p.get("tproxy_port", 12345)),
                )
            elif op == "android_hotspot_gateway":
                plan = AndroidRootPlatformDriver.build_hotspot_gateway_repeater_plan(
                    hotspot_iface=p.get("hotspot_iface", "wlan1"),
                )
            elif op == "android_wifi_p2p_adb":
                plan = AndroidRootPlatformDriver.build_wifi_p2p_mesh_and_adb_plan(
                    socks_port=int(p.get("socks_port", 1080)),
                )
            else:
                raise ValueError(f"Unsupported operation: {op}")
            return execute_plan(plan, dry_run=dry_run, use_android_su=(args["target_os"] == "android-root"))

        if name == "kdn_benchmark_carriers":
            return await CarrierBenchmarkHarness.run(
                carriers=args.get("carriers"),
                payload_bytes=int(args.get("payload_bytes", 4096)),
            )

        if name == "kdn_build_magisk_module":
            cfg = MagiskModuleConfig(
                kdn_uid=int(args.get("kdn_uid", 10250)),
                tproxy_port=int(args.get("tproxy_port", 12345)),
                dns_port=int(args.get("dns_port", 5353)),
                hotspot_iface=str(args.get("hotspot_iface", "wlan1")),
                enable_hotspot_gateway=bool(args.get("enable_hotspot_gateway", True)),
            )
            out_dir = args.get("output_dir")
            if out_dir:
                written = write_magisk_module(out_dir, cfg)
                return {"written_to": out_dir, "files": written}
            return {"files": build_magisk_module_files(cfg)}

        if name == "kdn_craft_sni_spoof":
            real_sni = str(args.get("real_sni", "blocked.example.com"))
            cfg = SNISpoofConfig(
                fake_sni=str(args.get("fake_sni", "cdn.aparat.com")),
                mode=str(args.get("mode", "wrong-seq")),
                profile=str(args.get("profile", "firefox")),
                seq_offset=int(args.get("seq_offset", 65536)),
                fake_delay_ms=int(args.get("fake_delay_ms", 15)),
                enable_fragment=bool(args.get("enable_fragment", False)),
            )
            real_ch = build_utls_style_client_hello(real_sni, profile=cfg.profile)
            raw_pkt = build_ipv4_tcp_packet(
                "10.0.0.2", "1.1.1.1", 51234, 443, seq=100000, ack=1, flags=0x18, payload=real_ch
            )
            emitted = inject_wrong_seq_client_hello(raw_pkt, cfg)
            return {
                "real_sni": real_sni,
                "fake_sni": cfg.fake_sni,
                "mode": cfg.mode,
                "profile": cfg.profile,
                "packet_count": len(emitted),
                "delays_ms": [d for d, _ in emitted],
                "packet_sizes": [len(p) for _, p in emitted],
            }

        if name == "kdn_scan_snis":
            results = await scan_sni_candidates(
                target_host=str(args["target_host"]),
                target_port=int(args.get("target_port", 443)),
                candidates=args.get("candidates"),
                concurrency=int(args.get("concurrency", 16)),
                timeout=float(args.get("timeout", 3.0)),
            )
            passed = [r.sni for r in results if r.passed]
            return {
                "target_host": args["target_host"],
                "target_port": int(args.get("target_port", 443)),
                "tested": len(results),
                "passed_count": len(passed),
                "passed_snis": passed,
                "results": [r.to_dict() for r in results],
            }

        if name == "kdn_evasion_matrix":
            runner = EvasionMatrixRunner()
            report = await runner.run(target=str(args.get("target", "simulation://iran-filternet")))
            return report.to_dict()

        if name == "kdn_android_netd_bypass":
            fwmark_int, fwmark_hex = normalize_fwmark_32bit(args.get("fwmark", "0x2000"))
            active_table = args.get("active_table")
            if not active_table and args.get("ip_rule_output"):
                active_table = detect_active_egress_table(str(args["ip_rule_output"]))
            active_table = active_table or "wlan0"
            cmds = build_exact_fwmark_bypass_commands(
                fwmark=fwmark_int,
                active_table=active_table,
                pref=int(args.get("pref", 8900)),
                nfqueue_num=int(args.get("nfqueue_num", 200)),
            )
            return {
                "active_table": active_table,
                "fwmark_int": fwmark_int,
                "fwmark_hex": fwmark_hex,
                "termux_ca_bundle": resolve_termux_ca_bundle(),
                "commands": cmds,
            }

        if name == "kdn_craft_quic_masque":
            import os as _os

            qver = str(args.get("quic_version", "v2"))
            ver_int = resolve_quic_version(qver)
            authority = str(args.get("authority", "cloudflare-dns.com"))
            target_host = str(args.get("target_host", "1.1.1.1"))
            target_port = int(args.get("target_port", 443))
            payload_bytes = str(args.get("payload_text", "KDN-MASQUE-PROBE")).encode("utf-8")
            min_bytes = int(args.get("min_initial_bytes", 1200))
            grease = bool(args.get("grease_capsules", True))

            cap = wrap_payload_with_masque_capsules(payload_bytes, add_grease=grease)
            initial_pkt = build_quic_long_header_packet(
                version=ver_int,
                packet_type="initial",
                dcid=_os.urandom(8),
                scid=_os.urandom(8),
                payload=cap,
                packet_number=0,
                min_datagram_size=min_bytes,
            )
            h3_dgram = encode_h3_datagram(0, cap, context_id=0)
            return {
                "quic_version": qver,
                "masque_headers": build_masque_connect_udp_headers(authority, target_host, target_port),
                "initial_inspection": inspect_quic_masque_packet(initial_pkt),
                "h3_datagram_bytes": len(h3_dgram),
                "grease_capsules": grease,
                "initial_preview_hex": initial_pkt[:48].hex(),
            }

        if name == "kdn_dns_benchmark":
            raw_list = args.get("resolvers")
            cands = None
            if raw_list:
                cands = []
                for item in raw_list:
                    if ":" in item:
                        h, port_s = item.rsplit(":", 1)
                        cands.append((h, int(port_s)))
                    else:
                        cands.append((item, 53))
            plan = await AdaptiveDNSBenchmarker.benchmark_pool(
                candidates=cands,
                tunnel_domain=str(args.get("tunnel_domain", "t.kdn.local")),
                timeout=float(args.get("timeout", 1.5)),
                burst_count=int(args.get("burst_count", 6)),
            )
            return plan.to_dict()

        if name == "kdn_synthesize_sidecar":
            from ..carriers.xray_bridge import (
                SidecarProfile,
                XraySingboxBridge,
                generate_reality_identity,
            )

            profile = SidecarProfile(
                server_host=str(args.get("server_host", "203.0.113.10")),
                server_port=int(args.get("server_port", 443)),
                sni=str(args.get("sni", "www.microsoft.com")),
                mode=str(args.get("mode", "reality-xhttp")),
                fingerprint=str(args.get("fingerprint", "chrome")),
                xhttp_mode=str(args.get("xhttp_mode", "packet-up")),
                enable_tls_fragment=bool(args.get("enable_tls_fragment", True)),
                enable_tun=bool(args.get("enable_tun", False)),
                iran_direct_bypass=bool(args.get("iran_direct_bypass", True)),
            )
            seed = args.get("seed")
            ident = generate_reality_identity(seed=str(seed) if seed else None)
            bundle = XraySingboxBridge.synthesize_bundle(
                profile=profile,
                identity=ident,
                include_server=bool(args.get("include_server", True)),
            )
            return bundle.to_dict()

        if name == "kdn_windivert_live_plan":
            from ..evasion.windivert_live import WinDivertLiveConfig, run_windivert_simulation

            ports = tuple(int(x) for x in (args.get("target_ports") or [443, 8443, 2053]))
            cfg = WinDivertLiveConfig(
                mode=str(args.get("mode", "wrong-seq")),
                target_ports=ports,
                fake_sni=str(args.get("fake_sni", "cdn.aparat.com")),
                fake_ttl=int(args.get("fake_ttl", 3)),
                profile=str(args.get("profile", "firefox")),
            )
            return run_windivert_simulation(cfg, sample_snis=args.get("sample_snis"))

        if name == "kdn_package_magisk_zip":
            import tempfile
            from pathlib import Path as _Path
            from ..platforms.android_magisk import package_magisk_zip

            cfg = MagiskModuleConfig(
                kdn_uid=int(args.get("kdn_uid", 10250)),
                tproxy_port=int(args.get("tproxy_port", 12345)),
                dns_port=int(args.get("dns_port", 5353)),
                hotspot_iface=str(args.get("hotspot_iface", "wlan1")),
                enable_hotspot_gateway=bool(args.get("enable_hotspot_gateway", True)),
            )
            out_zip = args.get("output_zip")
            if out_zip:
                return package_magisk_zip(out_zip, cfg)
            with tempfile.TemporaryDirectory(prefix="kdn_magisk_") as td:
                report = package_magisk_zip(_Path(td) / "kdn-magisk-module.zip", cfg)
                report["ephemeral"] = True
                return report

        if name == "kdn_failover_drill":
            from ..router.failover_daemon import FailoverDaemonConfig, run_failover_drill

            cfg = FailoverDaemonConfig(
                policy=str(args.get("policy", "failover")),
                failure_threshold=int(args.get("failure_threshold", 2)),
                cooldown_sec=float(args.get("cooldown_sec", 30.0)),
            )
            return run_failover_drill(
                scenario=str(args.get("scenario", "iran-nin-escalation")),
                config=cfg,
            )

        if name == "kdn_synthesize_tor_bridge":
            from ..carriers.tor_bridge import TorBridgeSpec, synthesize_tor_bundle, validate_bridge_line

            if args.get("bridge_line"):
                return validate_bridge_line(str(args["bridge_line"]))
            spec = TorBridgeSpec(
                transport=str(args.get("transport", "webtunnel")),
                server_ip=str(args.get("server_ip", "198.51.100.42")),
                server_port=int(args.get("server_port", 443)),
                domain=str(args.get("domain", "cdn.example-mirror.org")),
                sni_override=args.get("sni_override"),
                iat_mode=int(args.get("iat_mode", 1)),
                socks_port=int(args.get("socks_port", 9050)),
                kdn_socks_port=int(args.get("kdn_socks_port", 1080)),
                seed=args.get("seed"),
            )
            return synthesize_tor_bundle(spec)

        if name == "kdn_live_failover_test":
            from ..router.live_runtime import run_live_failover_loopback_test

            return await run_live_failover_loopback_test(
                payload_bytes=int(args.get("payload_bytes", 512))
            )

        if name == "kdn_live_dns_striping_failover":
            from ..router.live_runtime import run_live_dns_striping_failover_test

            return await run_live_dns_striping_failover_test(
                payload_bytes=int(args.get("payload_bytes", 256))
            )

        if name == "kdn_live_dtn_mesh_sync":
            from ..carriers.dtn_spool import run_live_dtn_mesh_sync_test

            return await run_live_dtn_mesh_sync_test(
                bundle_count=int(args.get("bundle_count", 2)),
                payload_bytes=int(args.get("payload_bytes", 192)),
            )

        if name == "kdn_live_mesh_discovery":
            from ..carriers.mesh_discovery import run_live_mesh_discovery_test

            return await run_live_mesh_discovery_test(
                bundle_count=int(args.get("bundle_count", 2)),
                payload_bytes=int(args.get("payload_bytes", 160)),
            )

        if name == "kdn_bootstrap_bundle":
            from ..crypto.bootstrap import (
                BootstrapBundle,
                inspect_bootstrap_uri,
                open_bootstrap_bundle,
                run_bootstrap_roundtrip_test,
                seal_bootstrap_bundle,
                split_uri_into_sms_chunks,
            )

            action = str(args.get("action", "selftest")).lower()
            if action == "selftest":
                return run_bootstrap_roundtrip_test(
                    cluster_name=str(args.get("cluster_name", "tehran-nin-survival")),
                    passphrase=str(args.get("passphrase", "kdn-airgap-passphrase-v26")),
                )
            if action == "inspect":
                return inspect_bootstrap_uri(str(args["uri"]))
            if action == "import":
                b = open_bootstrap_bundle(str(args["uri"]), str(args["passphrase"]))
                return {
                    "bundle": b.to_dict(),
                    "generated_cli_up": b.build_cli_up_command(),
                }
            if action == "export":
                pub_hex = str(args.get("exit_pubkey_hex") or KeyPair.generate().public_hex)
                b = BootstrapBundle(
                    cluster_name=str(args.get("cluster_name", "kdn-emergency-cluster")),
                    exit_host=str(args.get("exit_host", "203.0.113.42")),
                    exit_port=int(args.get("exit_port", 8080)),
                    exit_pubkey_hex=pub_hex,
                    primary_carrier=str(args.get("primary_carrier", "fakehttp")),
                    spoof_host=str(args.get("spoof_host", "cdn.aparat.com")),
                    backup_carriers=list(args.get("backup_carriers") or []),
                    dns_tunnel_domain=str(args.get("dns_tunnel_domain", "t.kdn.local")),
                    dns_resolvers=list(args.get("dns_resolvers") or []),
                    chinvat_relays=list(args.get("chinvat_relays") or []),
                )
                uri = seal_bootstrap_bundle(b, str(args.get("passphrase", "kdn-airgap-passphrase-v26")))
                return {
                    "uri": uri,
                    "inspection": inspect_bootstrap_uri(uri),
                    "sms_chunks": split_uri_into_sms_chunks(uri),
                    "generated_cli_up": b.build_cli_up_command(),
                    "bundle_id": b.bundle_id,
                }
            raise ValueError(f"Unsupported bootstrap action: {action}")

        if name == "kdn_live_bonded_striping":
            from ..router.bonder import run_live_bonded_striping_test

            return await run_live_bonded_striping_test(
                payload_bytes=int(args.get("payload_bytes", 4096)),
                chunk_size=int(args.get("chunk_size", 512)),
                max_concurrency=int(args.get("max_concurrency", 6)),
            )

        if name == "kdn_traffic_mimicry":
            from ..evasion.traffic_mimicry import (
                BUILTIN_TRAFFIC_PROFILES,
                audit_kdn_ja4_profiles,
                run_live_traffic_mimicry_test,
            )

            action = str(args.get("action", "selftest")).lower()
            if action == "ja4":
                return audit_kdn_ja4_profiles(sni=str(args.get("sni", "cdn.aparat.com")))
            if action == "profiles":
                return {
                    "count": len(BUILTIN_TRAFFIC_PROFILES),
                    "profiles": {k: v.to_dict() for k, v in BUILTIN_TRAFFIC_PROFILES.items()},
                }
            if action == "selftest":
                chaff = args.get("chaff_ratio")
                return await run_live_traffic_mimicry_test(
                    profile_name=str(args.get("profile", "aparat_hls_video")),
                    payload_bytes=int(args.get("payload_bytes", 24576)),
                    chaff_ratio=float(chaff) if chaff is not None else None,
                    sni=str(args.get("sni", "cdn.aparat.com")),
                )
            raise ValueError(f"Unsupported traffic_mimicry action: {action}")

        if name == "kdn_diagnostic_bundle":
            from ..probe.diagnostic_bundle import (
                collect_diagnostic_bundle,
                export_diagnostic_archive,
                redact_sensitive_data,
                run_diagnostic_bundle_selftest,
                verify_diagnostic_bundle,
            )

            action = str(args.get("action", "selftest")).lower()
            if action == "selftest":
                return await run_diagnostic_bundle_selftest(
                    simulate_regime=str(args.get("simulate_regime", "NIN_INTRANET_ONLY")),
                    mimicry_profile=str(args.get("profile", "aparat_hls_video")),
                    sni=str(args.get("sni", "cdn.aparat.com")),
                )
            if action == "redact_preview":
                cleaned, stats = redact_sensitive_data(
                    args.get("sample_payload") or {},
                    anonymize_ips=bool(args.get("anonymize_ips", True)),
                )
                return {"redacted": cleaned, "stats": stats.to_dict()}
            if action == "verify":
                return verify_diagnostic_bundle(
                    str(args["archive_path"]),
                    signing_key=args.get("signing_key"),
                )
            if action == "export":
                bundle = await collect_diagnostic_bundle(
                    simulate_regime=args.get("simulate_regime", "NIN_INTRANET_ONLY"),
                    mimicry_profile=str(args.get("profile", "aparat_hls_video")),
                    sni=str(args.get("sni", "cdn.aparat.com")),
                    anonymize_ips=bool(args.get("anonymize_ips", True)),
                    signing_key=args.get("signing_key"),
                )
                result = {
                    "manifest": bundle["manifest"],
                    "verification": verify_diagnostic_bundle(bundle, signing_key=args.get("signing_key")),
                    "incident_report_md": bundle["incident_report_md"],
                    "elapsed_ms": bundle["elapsed_ms"],
                }
                if args.get("archive_path"):
                    result["archive"] = export_diagnostic_archive(bundle, str(args["archive_path"]))
                return result
            raise ValueError(f"Unsupported diagnostic_bundle action: {action}")

        if name == "kdn_ooni_ingest":
            from kdn.probe.ooni_bridge import (
                CensorshipIntelligenceEngine,
                generate_sample_ooni_dataset,
                run_ooni_bridge_selftest,
            )

            action = str(args.get("action", "selftest"))
            scenario = str(args.get("scenario", "iran-multi-asn"))
            asn_filter = args.get("asn_filter")
            if action == "selftest":
                return await run_ooni_bridge_selftest(scenario=scenario)
            engine = CensorshipIntelligenceEngine()
            if action == "ingest_sample":
                count = engine.ingest_ooni_jsonl(generate_sample_ooni_dataset(scenario=scenario))
                res = engine.correlate_by_asn(asn_filter=asn_filter)
                res["ingested_count"] = count
                return res
            if action == "ingest_jsonl":
                count = engine.ingest_ooni_jsonl(str(args.get("data", "")))
                res = engine.correlate_by_asn(asn_filter=asn_filter)
                res["ingested_count"] = count
                return res
            if action == "ingest_csv":
                count = engine.ingest_csv(str(args.get("data", "")))
                res = engine.correlate_by_asn(asn_filter=asn_filter)
                res["ingested_count"] = count
                return res
            raise ValueError(f"Unsupported ooni_ingest action: {action}")

        if name == "kdn_policy_autotune":
            from kdn.router.policy_controller import (
                run_live_policy_autotuner_test,
                run_policy_autotuner_scenario,
                score_evasion_candidates,
            )

            action = str(args.get("action", "live_test"))
            if action == "live_test":
                return await run_live_policy_autotuner_test(
                    payload_bytes=int(args.get("payload_bytes", 512))
                )
            if action == "scenario":
                return run_policy_autotuner_scenario(
                    scenario=str(args.get("scenario", "irancell-nov2026-escalation")),
                    target_os=str(args.get("target_os", "linux")),
                )
            if action == "score_candidates":
                ranked = score_evasion_candidates(
                    regime=str(args.get("regime", "SNI_DPI_FILTERED")),
                    constraints={
                        "tls_frag_blocked": bool(args.get("tls_frag_blocked", False)),
                        "packet_count_throttle": bool(args.get("packet_count_throttle", False)),
                        "dns_txt_blocked": bool(args.get("dns_txt_blocked", False)),
                    },
                )
                return {"regime": str(args.get("regime", "SNI_DPI_FILTERED")), "ranked_candidates": ranked}
            raise ValueError(f"Unsupported policy_autotune action: {action}")

        if name == "kdn_sidecar_supervise":
            from kdn.carriers.sidecar_supervisor import (
                build_platform_lifecycle_plan,
                detect_sidecar_binary,
                run_live_sidecar_supervisor_test,
                run_sidecar_supervisor_scenario_async,
            )

            action = str(args.get("action", "live_test"))
            engine = str(args.get("engine", "xray"))
            platform_target = str(args.get("platform_target", "linux"))
            fallback_carrier = str(args.get("fallback_carrier", "fakehttp"))
            if action == "live_test":
                return await run_live_sidecar_supervisor_test(
                    payload_bytes=int(args.get("payload_bytes", 512)),
                    platform_target=platform_target,
                )
            if action == "scenario":
                return await run_sidecar_supervisor_scenario_async(
                    scenario=str(args.get("scenario", "dpi-xhttp-rotation-and-failover")),
                    engine=engine,
                    platform_target=platform_target,
                    fallback_carrier=fallback_carrier,
                )
            if action == "detect_and_plan":
                return {
                    "binary": detect_sidecar_binary(engine=engine, platform_target=platform_target),
                    "lifecycle_plan": build_platform_lifecycle_plan(
                        engine=engine,
                        config_path=f"{engine}_client.json",
                        socks_port=10808,
                        http_port=10809,
                        fallback_carrier=fallback_carrier,
                        platform_target=platform_target,
                    ),
                }
            raise ValueError(f"Unsupported sidecar_supervise action: {action}")

        if name == "kdn_chinvat_orchestrate":
            from kdn.carriers.chinvat_relay import (
                DomesticRelayNode,
                build_chinvat_deployment_plan,
                run_chinvat_scenario_async,
                run_live_chinvat_chain_test,
            )

            action = str(args.get("action", "live_test"))
            platform_target = str(args.get("platform_target", "linux"))
            if action == "live_test":
                return await run_live_chinvat_chain_test(
                    payload_bytes=int(args.get("payload_bytes", 512)),
                    platform_target=platform_target,
                )
            if action == "scenario":
                return await run_chinvat_scenario_async(
                    scenario=str(args.get("scenario", "dc-dns-sinkhole-failover")),
                    platform_target=platform_target,
                )
            if action == "deploy_plan":
                relay = DomesticRelayNode(
                    node_id="ir-domestic-01",
                    host=str(args.get("relay_host", "185.143.232.10")),
                )
                return build_chinvat_deployment_plan(
                    relay,
                    exit_host=str(args.get("exit_host", "198.51.100.42")),
                    platform_target=platform_target,
                )
            raise ValueError(f"Unsupported chinvat_orchestrate action: {action}")

        if name == "kdn_android_adb_bridge":
            from kdn.platforms.android_adb_bridge import (
                run_android_adb_bridge_verification,
                run_live_android_adb_inspect,
            )

            action = str(args.get("action", "verify"))
            if action == "live_adb":
                return run_live_android_adb_inspect(
                    serial=args.get("serial"),
                    auto_heal=bool(args.get("auto_heal", False)),
                    dry_run=bool(args.get("dry_run", True)),
                    kdn_uid=int(args.get("kdn_uid", 10250)),
                    tproxy_port=int(args.get("tproxy_port", 12345)),
                    dns_port=int(args.get("dns_port", 5353)),
                    hotspot_iface=str(args.get("hotspot_iface", "wlan1")),
                )
            if action == "verify":
                return run_android_adb_bridge_verification(
                    scenario=str(args.get("scenario", "netd-drift-private-dns-leak")),
                    auto_heal=bool(args.get("auto_heal", True)),
                    deploy_module=bool(args.get("deploy_module", True)),
                    bind_tunnels=bool(args.get("bind_tunnels", True)),
                    kdn_uid=int(args.get("kdn_uid", 10250)),
                    tproxy_port=int(args.get("tproxy_port", 12345)),
                    dns_port=int(args.get("dns_port", 5353)),
                    hotspot_iface=str(args.get("hotspot_iface", "wlan1")),
                )
            raise ValueError(f"Unsupported android_adb_bridge action: {action}")

        if name == "kdn_dpi_classifier":
            from kdn.probe.dpi_classifier import (
                run_dpi_classifier_scenario_async,
                run_live_dpi_probe_async,
            )

            mode = str(args.get("mode", "scenario"))
            if mode == "live_probe" and args.get("host"):
                return await run_live_dpi_probe_async(
                    host=str(args["host"]),
                    port=int(args.get("port", 443)),
                    sni=args.get("sni"),
                    timeout=float(args.get("timeout", 1.5)),
                    target_os=str(args.get("target_os", "linux")),
                    asn=str(args.get("asn", "AS197207")),
                    feed_policy_controller=bool(args.get("feed_policy_controller", True)),
                )
            if mode == "scenario":
                return await run_dpi_classifier_scenario_async(
                    scenario=str(args.get("scenario", "mci-rst-injection")),
                    target_os=str(args.get("target_os", "linux")),
                    asn=str(args.get("asn", "AS197207")),
                    feed_policy_controller=bool(args.get("feed_policy_controller", True)),
                )
            raise ValueError(f"Unsupported dpi_classifier mode: {mode}")

        if name == "kdn_blockcheck":
            from kdn.probe.blockcheck import (
                run_blockcheck_scenario_async,
                run_live_blockcheck_async,
            )

            mode = str(args.get("mode", "scenario"))
            if mode == "live" and args.get("host"):
                return await run_live_blockcheck_async(
                    host=str(args["host"]),
                    port=int(args.get("port", 443)),
                    target_sni=args.get("target_sni"),
                    target_os=str(args.get("target_os", "linux")),
                    timeout=float(args.get("timeout", 1.5)),
                    asn=str(args.get("asn", "AS197207")),
                    dpi_block_class=args.get("dpi_block_class"),
                    feed_policy_controller=bool(args.get("feed_policy_controller", True)),
                )
            if mode == "scenario":
                return await run_blockcheck_scenario_async(
                    scenario=str(args.get("scenario", "stateful-reassembly-dpi")),
                    target_sni=str(args.get("target_sni") or "blocked.example.com"),
                    target_os=str(args.get("target_os", "linux")),
                    asn=str(args.get("asn", "AS197207")),
                    dpi_block_class=args.get("dpi_block_class"),
                    feed_policy_controller=bool(args.get("feed_policy_controller", True)),
                )
            raise ValueError(f"Unsupported blockcheck mode: {mode}")

        if name == "kdn_cdn_scan":
            from kdn.probe.cdn_scanner import (
                run_cdn_scan_scenario_async,
                run_live_cdn_scan_async,
            )

            mode = str(args.get("mode", "scenario"))
            if mode == "live":
                return await run_live_cdn_scan_async(
                    providers=args.get("providers") or ["cloudflare", "fastly", "gcore"],
                    ports=args.get("ports") or [443],
                    sni=str(args.get("sni", "speed.cloudflare.com")),
                    max_per_provider=int(args.get("max_per_provider", 6)),
                    timeout=float(args.get("timeout", 2.0)),
                    chunk_stall_timeout=float(args.get("chunk_stall_timeout", 1.5)),
                    target_os=str(args.get("target_os", "linux")),
                    asn=str(args.get("asn", "AS197207")),
                    top_n=int(args.get("top_n", 5)),
                    feed_policy_controller=bool(args.get("feed_policy_controller", True)),
                )
            if mode == "scenario":
                return await run_cdn_scan_scenario_async(
                    scenario=str(args.get("scenario", "iran-nov2026-cf-throttle")),
                    sni=str(args.get("sni", "speed.cloudflare.com")),
                    target_os=str(args.get("target_os", "linux")),
                    asn=str(args.get("asn", "AS197207")),
                    top_n=int(args.get("top_n", 5)),
                    feed_policy_controller=bool(args.get("feed_policy_controller", True)),
                )
            raise ValueError(f"Unsupported cdn_scan mode: {mode}")

        if name == "kdn_amneziawg_v2":
            from kdn.carriers.amneziawg_v2 import (
                generate_awg_profile,
                run_live_amneziawg_v2_test,
                synthesize_awg_v2_bundle,
                validate_awg_params,
            )

            mode = str(args.get("mode", "live_test"))
            version = str(args.get("version", "awg-2.0"))
            cps_preset = str(args.get("cps_preset", "quic_initial"))
            target_os = str(args.get("target_os", "linux"))
            seed = args.get("seed")
            if mode == "live_test":
                return await run_live_amneziawg_v2_test(
                    version=version,
                    cps_preset=cps_preset,
                    payload_bytes=int(args.get("payload_bytes", 2048)),
                    target_os=target_os,
                    seed=str(seed) if seed is not None else "kdn-v218-selftest",
                )
            if mode == "synth":
                return synthesize_awg_v2_bundle(
                    version=version,
                    cps_preset=cps_preset,
                    server_host=str(args.get("server_host", "203.0.113.42")),
                    server_port=int(args.get("server_port", 443)),
                    iran_split_tunnel=bool(args.get("iran_split_tunnel", True)),
                    target_os=target_os,
                    seed=str(seed) if seed is not None else None,
                )
            if mode == "validate":
                prof = generate_awg_profile(
                    version=version,
                    cps_preset=cps_preset,
                    seed=str(seed) if seed is not None else None,
                )
                return {"profile": prof.to_dict(), "validation": validate_awg_params(prof)}
            raise ValueError(f"Unsupported amneziawg_v2 mode: {mode}")

        if name == "kdn_hysteria2":
            from kdn.carriers.hysteria2 import (
                Hysteria2Config,
                run_live_hysteria2_test,
                synthesize_hysteria2_bundle,
                validate_hysteria2_config,
            )

            mode = str(args.get("mode", "live_test"))
            obfs_mode = str(args.get("obfs_mode", "gecko"))
            target_os = str(args.get("target_os", "linux"))
            seed = args.get("seed")
            if mode == "live_test":
                return await run_live_hysteria2_test(
                    obfs_mode=obfs_mode,
                    payload_bytes=int(args.get("payload_bytes", 2048)),
                    simulated_loss_rate=float(args.get("simulated_loss_rate", 0.0)),
                    up_mbps=int(args.get("up_mbps", 50)),
                    down_mbps=int(args.get("down_mbps", 100)),
                    target_os=target_os,
                    seed=str(seed) if seed is not None else "kdn-v219-hy2",
                )
            if mode == "synth":
                return synthesize_hysteria2_bundle(
                    server_host=str(args.get("server_host", "203.0.113.42")),
                    server_port=int(args.get("server_port", 443)),
                    sni=str(args.get("sni", "cdn.aparat.com")),
                    obfs_mode=obfs_mode,
                    up_mbps=int(args.get("up_mbps", 50)),
                    down_mbps=int(args.get("down_mbps", 100)),
                    port_hopping_spec=str(args.get("port_hopping_spec", "20000-25000")),
                    target_os=target_os,
                    seed=str(seed) if seed is not None else None,
                )
            if mode == "validate":
                cfg = Hysteria2Config(
                    host=str(args.get("server_host", "203.0.113.42")),
                    port=int(args.get("server_port", 443)),
                    sni=str(args.get("sni", "cdn.aparat.com")),
                    obfs_mode=obfs_mode,
                    up_mbps=int(args.get("up_mbps", 50)),
                    down_mbps=int(args.get("down_mbps", 100)),
                    port_hopping_spec=str(args.get("port_hopping_spec", "20000-25000")),
                )
                return {"config": cfg.to_dict(), "validation": validate_hysteria2_config(cfg)}
            raise ValueError(f"Unsupported hysteria2 mode: {mode}")

        if name == "kdn_live_udp_obfs_failover":
            mode = str(args.get("mode", "live_test"))
            if mode == "live_test":
                from kdn.router.live_runtime import run_live_udp_obfs_failover_test

                return await run_live_udp_obfs_failover_test(
                    payload_bytes=int(args.get("payload_bytes", 1024)),
                    simulated_loss_rate=float(args.get("simulated_loss_rate", 0.15)),
                )
            if mode == "policy_drill":
                from kdn.router.policy_controller import run_policy_autotuner_scenario

                return run_policy_autotuner_scenario(
                    scenario="cellular-loss-udp-escalation",
                    target_os=str(args.get("target_os", "linux")),
                )
            if mode == "failover_drill":
                from kdn.router.failover_daemon import run_failover_drill

                return run_failover_drill(scenario="high-loss-cellular-blackout")
            raise ValueError(f"Unsupported live_udp_obfs_failover mode: {mode}")

        if name == "kdn_ech_bootstrap":
            from kdn.evasion.ech_bootstrap import (
                classify_ech_censorship_scenario,
                run_live_ech_bootstrap_test,
                synthesize_ech_bundle,
            )

            mode = str(args.get("mode", "live_test"))
            inner_sni = str(args.get("inner_sni", "blocked-news.org"))
            public_name = str(args.get("public_name", "cloudflare-ech.com"))
            target_os = str(args.get("target_os", "linux"))
            seed = args.get("seed")
            if mode == "live_test":
                return await run_live_ech_bootstrap_test(
                    inner_sni=inner_sni,
                    public_name=public_name,
                    seed=str(seed) if seed is not None else "kdn-v221-ech",
                )
            if mode == "synth":
                return synthesize_ech_bundle(
                    public_name=public_name,
                    inner_sni=inner_sni,
                    doh_endpoint=str(args.get("doh_endpoint", "https://1.1.1.1/dns-query")),
                    target_os=target_os,
                    seed=str(seed) if seed is not None else None,
                )
            if mode == "scenario":
                return classify_ech_censorship_scenario(
                    scenario=str(args.get("scenario", "iran-dns-type65-stripped")),
                    target_os=target_os,
                    inner_sni=inner_sni,
                    public_name=public_name,
                )
            raise ValueError(f"Unsupported ech_bootstrap mode: {mode}")

        if name == "kdn_ech_splithttp_test":
            from kdn.carriers.splithttp_tls import run_live_ech_splithttp_test
            from kdn.router.policy_controller import run_policy_autotuner_scenario

            mode = str(args.get("mode", "combined"))
            inner_sni = str(args.get("inner_sni", "blocked-news.org"))
            public_name = str(args.get("public_name", "cloudflare-ech.com"))
            payload_bytes = int(args.get("payload_bytes", 1024))
            target_os = str(args.get("target_os", "linux"))
            if mode == "live_test":
                return await run_live_ech_splithttp_test(
                    inner_sni=inner_sni,
                    public_name=public_name,
                    payload_bytes=payload_bytes,
                )
            if mode == "policy_drill":
                return run_policy_autotuner_scenario(
                    scenario="ech-doh-upgrade-and-tspu-pivot",
                    target_os=target_os,
                )
            if mode == "combined":
                live_res = await run_live_ech_splithttp_test(
                    inner_sni=inner_sni,
                    public_name=public_name,
                    payload_bytes=payload_bytes,
                )
                drill_res = run_policy_autotuner_scenario(
                    scenario="ech-doh-upgrade-and-tspu-pivot",
                    target_os=target_os,
                )
                return {
                    "passed": bool(live_res.get("passed")) and bool(drill_res.get("passed")),
                    "mode": "combined",
                    "live_ech_splithttp": live_res,
                    "policy_drill": drill_res,
                }
            raise ValueError(f"Unsupported ech_splithttp_test mode: {mode}")

        if name == "kdn_dns_proxy":
            from ..apps.dns_proxy import (
                run_dns_proxy_scenario,
                run_live_dns_proxy_verification,
            )

            mode = str(args.get("mode", "live_test")).lower()
            scenario = str(args.get("scenario", "iran-isp-sinkhole-shield"))
            domain = str(args.get("domain", "blocked-news.org"))
            domestic_domain = str(args.get("domestic_domain", "cdn.aparat.com"))
            public_name = str(args.get("public_name", "cloudflare-ech.com"))
            target_os = str(args.get("target_os", "linux"))
            feed_policy = bool(args.get("feed_policy_controller", True))
            if mode == "scenario":
                return run_dns_proxy_scenario(
                    scenario=scenario,
                    domain=domain,
                    target_os=target_os,
                    feed_policy_controller=feed_policy,
                )
            if mode == "combined":
                live_res = await run_live_dns_proxy_verification(
                    domain=domain,
                    domestic_domain=domestic_domain,
                    public_name=public_name,
                    target_os=target_os,
                    feed_policy_controller=feed_policy,
                )
                scen_res = run_dns_proxy_scenario(
                    scenario=scenario,
                    domain=domain,
                    target_os=target_os,
                    feed_policy_controller=feed_policy,
                )
                return {
                    "passed": bool(live_res.get("passed") and scen_res.get("passed")),
                    "mode": "combined",
                    "live_verification": live_res,
                    "scenario_verification": scen_res,
                }
            return await run_live_dns_proxy_verification(
                domain=domain,
                domestic_domain=domestic_domain,
                public_name=public_name,
                target_os=target_os,
                feed_policy_controller=feed_policy,
            )

        if name == "kdn_tun_leak_audit":
            from ..apps.tun_leak_audit import (
                run_live_tun_leak_audit,
                run_tun_leak_audit_scenario,
            )

            mode = str(args.get("mode", "live_test")).lower()
            scenario = str(args.get("scenario", "iran-android-tproxy-hardened"))
            domain = str(args.get("domain", "blocked-press.org"))
            target_os = str(args.get("target_os", "linux"))
            simulate_exposed = bool(args.get("simulate_exposed", False))
            feed_policy = bool(args.get("feed_policy_controller", True))
            if mode == "scenario":
                return run_tun_leak_audit_scenario(
                    scenario=scenario,
                    domain=domain,
                    target_os=target_os,
                )
            if mode == "combined":
                live_res = await run_live_tun_leak_audit(
                    domain=domain,
                    target_os=target_os,
                    simulate_exposed=simulate_exposed,
                    feed_policy_controller=feed_policy,
                )
                scen_res = run_tun_leak_audit_scenario(
                    scenario=scenario,
                    domain=domain,
                    target_os=target_os,
                )
                return {
                    "passed": bool(live_res.get("passed") and scen_res.get("passed")),
                    "mode": "combined",
                    "live_audit": live_res,
                    "scenario_audit": scen_res,
                }
            return await run_live_tun_leak_audit(
                domain=domain,
                target_os=target_os,
                simulate_exposed=simulate_exposed,
                feed_policy_controller=feed_policy,
            )

        if name == "kdn_encrypted_dns_race":
            from kdn.probe.encrypted_dns_racer import (
                run_encrypted_dns_race_scenario,
                run_live_encrypted_dns_race_test,
            )

            mode = str(args.get("mode", "live_test"))
            scenario = str(args.get("scenario", "russia-aug2026-doh-dot-block"))
            domain = str(args.get("domain", "blocked-news.org"))
            public_name = str(args.get("public_name", "cloudflare-ech.com"))
            verify_splithttp = bool(args.get("verify_splithttp", True))
            payload_bytes = int(args.get("payload_bytes", 512))
            target_os = str(args.get("target_os", "linux"))
            feed_policy = bool(args.get("feed_policy_controller", True))

            if mode == "live_test":
                return await run_live_encrypted_dns_race_test(
                    domain=domain,
                    public_name=public_name,
                    verify_splithttp=verify_splithttp,
                    payload_bytes=payload_bytes,
                    target_os=target_os,
                    feed_policy_controller=feed_policy,
                    event_bus=None,
                )
            if mode == "scenario":
                return run_encrypted_dns_race_scenario(
                    scenario=scenario,
                    domain=domain,
                    target_os=target_os,
                    feed_policy_controller=feed_policy,
                    event_bus=None,
                )
            if mode == "combined":
                live_res = await run_live_encrypted_dns_race_test(
                    domain=domain,
                    public_name=public_name,
                    verify_splithttp=verify_splithttp,
                    payload_bytes=payload_bytes,
                    target_os=target_os,
                    feed_policy_controller=feed_policy,
                    event_bus=None,
                )
                scen_res = run_encrypted_dns_race_scenario(
                    scenario=scenario,
                    domain=domain,
                    target_os=target_os,
                    feed_policy_controller=feed_policy,
                    event_bus=None,
                )
                return {
                    "passed": bool(live_res.get("passed") and scen_res.get("passed")),
                    "mode": "combined",
                    "live_race": live_res,
                    "scenario_race": scen_res,
                }
            raise ValueError(f"Unsupported encrypted_dns_race mode: {mode}")

        if name == "kdn_split_tunnel":
            from kdn.router.split_tunnel import (
                run_live_split_tunnel_test,
                run_split_tunnel_compile_only,
            )

            mode = str(args.get("mode", "live_test")).lower()
            scenario = str(args.get("scenario", "iran-nin-banking-direct"))
            target_os = args.get("target_os")
            feed_policy = bool(args.get("feed_policy_controller", True))
            if mode == "compile":
                return run_split_tunnel_compile_only(scenario=scenario, target_os=target_os)
            return await run_live_split_tunnel_test(
                scenario=scenario,
                target_os=target_os,
                feed_policy_controller=feed_policy,
            )

        if name == "kdn_ruleset_compile":
            from kdn.router.ruleset_compiler import (
                run_live_ruleset_update_test,
                run_ruleset_compile_only,
            )

            mode = str(args.get("mode", "live_test")).lower()
            profile = str(args.get("profile", "iran-nin-full"))
            target_os = str(args.get("target_os", "linux"))
            feed_policy = bool(args.get("feed_policy_controller", True))
            if mode == "compile":
                return run_ruleset_compile_only(profile=profile, target_os=target_os)
            return await run_live_ruleset_update_test(
                profile=profile,
                target_os=target_os,
                feed_policy_controller=feed_policy,
            )

        if name == "kdn_subscription_sync":
            from kdn.router.subscription_sync import (
                run_live_subscription_sync_test,
                run_subscription_compile_only,
            )

            mode = str(args.get("mode", "live_test")).lower()
            profile = str(args.get("profile", "iran-blackout-resilient"))
            target_os = str(args.get("target_os", "linux"))
            feed_policy = bool(args.get("feed_policy_controller", True))
            if mode == "compile":
                return run_subscription_compile_only(profile=profile, target_os=target_os)
            return await run_live_subscription_sync_test(
                profile=profile,
                target_os=target_os,
                feed_policy_controller=feed_policy,
            )

        if name == "kdn_session_migration":
            from kdn.router.session_migration import (
                run_live_session_migration_test,
                run_session_migration_compile_only,
            )

            mode = str(args.get("mode", "live_test")).lower()
            profile = str(args.get("profile", "stork-post-headers"))
            target_os = str(args.get("target_os", "linux"))
            payload_bytes = int(args.get("payload_bytes", 8192))
            feed_policy = bool(args.get("feed_policy_controller", True))
            if mode == "compile":
                return run_session_migration_compile_only(profile=profile, target_os=target_os)
            return await run_live_session_migration_test(
                profile=profile,
                target_os=target_os,
                payload_bytes=payload_bytes,
                feed_policy_controller=feed_policy,
            )

        if name == "kdn_chaos_suite":
            from kdn.probe.chaos_harness import (
                run_chaos_plan_only,
                run_live_chaos_suite,
            )

            mode = str(args.get("mode", "live_test")).lower().replace("-", "_")
            suite = str(args.get("suite", "iran-2026-stealth-blackout"))
            target_os = str(args.get("target_os", "linux"))
            raw_min = args.get("sla_min_score", args.get("min_score"))
            min_score = float(raw_min) if raw_min is not None else None
            feed_policy = bool(args.get("feed_policy_controller", True))
            if mode == "plan":
                return run_chaos_plan_only(suite=suite, target_os=target_os, min_score=min_score)
            return await run_live_chaos_suite(
                suite=suite,
                target_os=target_os,
                min_score=min_score,
                feed_policy_controller=feed_policy,
            )

        if name == "kdn_oob_rendezvous":
            from kdn.carriers.oob_rendezvous import (
                run_live_oob_rendezvous_test,
                run_oob_rendezvous_plan,
            )

            mode = str(args.get("mode", "live_test")).lower().replace("-", "_")
            channel = str(args.get("channel", "all")).lower()
            target_os = str(args.get("target_os", "linux"))
            acoustic_profile = str(args.get("acoustic_profile", "audible"))
            qr_drop_rate = float(args.get("qr_drop_rate", 0.30))
            acoustic_noise = float(args.get("acoustic_noise_stddev", 0.04))
            feed_policy = bool(args.get("feed_policy_controller", True))
            if mode == "plan":
                return run_oob_rendezvous_plan(
                    channel=channel,
                    target_os=target_os,
                    acoustic_profile=acoustic_profile,
                )
            return await run_live_oob_rendezvous_test(
                channel=channel,
                target_os=target_os,
                acoustic_profile=acoustic_profile,
                qr_drop_rate=qr_drop_rate,
                acoustic_noise_stddev=acoustic_noise,
                feed_policy_controller=feed_policy,
            )

        if name == "kdn_observability_replay":
            from kdn.gui.observability import (
                run_live_observability_replay_test,
                run_observability_plan,
            )

            mode = str(args.get("mode", "live_test")).lower().replace("-", "_")
            preset = str(args.get("preset", "iran-nin-2026-escalation"))
            target_os = str(args.get("target_os", "linux"))
            if mode == "plan":
                return run_observability_plan(preset=preset, target_os=target_os)
            return await run_live_observability_replay_test(
                preset=preset,
                target_os=target_os,
                jsonl_input=args.get("jsonl_input"),
                feed_policy_controller=bool(args.get("feed_policy_controller", True)),
            )

        if name == "kdn_triage_playbook":
            from kdn.mcp.triage_playbook import (
                run_live_triage_playbook_test,
                run_triage_compile,
            )

            mode = str(args.get("mode", "execute")).lower().replace("-", "_")
            preset = str(args.get("preset", "iran-nin-2026-escalation"))
            target_os = str(args.get("target_os", "linux"))
            autonomy_level = str(args.get("autonomy_level", "supervised"))
            if mode == "compile":
                return run_triage_compile(
                    preset=preset,
                    target_os=target_os,
                    autonomy_level=autonomy_level,
                    jsonl_input=args.get("jsonl_input"),
                )
            return await run_live_triage_playbook_test(
                preset=preset,
                target_os=target_os,
                autonomy_level=autonomy_level,
                approve_high_risk=bool(args.get("approve_high_risk", False)),
                execute_mcp=bool(args.get("execute_mcp", False)),
                jsonl_input=args.get("jsonl_input"),
                feed_policy_controller=bool(args.get("feed_policy_controller", True)),
            )

        if name == "kdn_bandit_select":
            from kdn.router.bandit_selector import (
                run_bandit_select,
                run_live_bandit_simulation,
            )

            mode = str(args.get("mode", "simulate")).lower().replace("-", "_")
            algorithm = str(args.get("algorithm", "discounted_thompson")).lower().replace("-", "_")
            target_os = str(args.get("target_os", "linux"))
            discount_gamma = float(args.get("discount_gamma", 0.96))
            if mode == "select":
                return run_bandit_select(
                    asn=str(args.get("asn", "AS197207")),
                    regime=str(args.get("regime", "SNI_DPI_FILTERED")),
                    time_bucket=str(args.get("time_bucket", "peak_evening")),
                    target_os=target_os,
                    algorithm=algorithm,
                    discount_gamma=discount_gamma,
                )
            return await run_live_bandit_simulation(
                scenario=str(args.get("scenario", "iran-evening-dpi-shift")),
                algorithm=algorithm,
                rounds_per_phase=int(args.get("rounds_per_phase", 36)),
                discount_gamma=discount_gamma,
                target_os=target_os,
                feed_policy_controller=bool(args.get("feed_policy_controller", True)),
            )

        if name == "kdn_xhttp_dual":
            from kdn.carriers.xhttp_dual import run_live_xhttp_dual_test, synthesize_xhttp_dual_bundle

            mode = str(args.get("mode", "test")).lower()
            preset = str(args.get("preset", "cdn-asymmetric-iran"))
            xhttp_mode = args.get("xhttp_mode")
            target_os = str(args.get("target_os", "linux"))
            if mode == "synth":
                return synthesize_xhttp_dual_bundle(
                    preset=preset,
                    uplink_host=str(args.get("uplink_host", "104.18.22.44")),
                    downlink_host=str(args.get("downlink_host", "151.101.65.140")),
                    xhttp_mode=str(xhttp_mode) if xhttp_mode else None,
                    target_os=target_os,
                )
            return await run_live_xhttp_dual_test(
                preset=preset,
                xhttp_mode=str(xhttp_mode) if xhttp_mode else None,
                payload_bytes=int(args.get("payload_bytes", 2048)),
                target_os=target_os,
                feed_policy_controller=bool(args.get("feed_policy_controller", True)),
            )

        if name == "kdn_live_xhttp_failover":
            mode = str(args.get("mode", "live_test")).lower()
            if mode == "live_test":
                from kdn.router.live_runtime import run_live_xhttp_dual_failover_test

                return await run_live_xhttp_dual_failover_test(
                    payload_bytes=int(args.get("payload_bytes", 1024)),
                    preset=str(args.get("preset", "cdn-asymmetric-iran")),
                )
            if mode == "failover_drill":
                from kdn.router.failover_daemon import run_failover_drill

                return run_failover_drill(scenario="asymmetric-cdn-dpi-escalation")
            if mode == "bandit_drill":
                from kdn.router.bandit_selector import run_live_bandit_simulation

                return await run_live_bandit_simulation(
                    scenario="asymmetric-upload-throttle-drift",
                    target_os=str(args.get("target_os", "linux")),
                )
            raise ValueError(f"Unsupported kdn_live_xhttp_failover mode: {mode}")

        if name == "kdn_live_tls_in_tls_failover":
            mode = str(args.get("mode", "live_test")).lower()
            if mode == "live_test":
                from kdn.router.live_runtime import run_live_tls_in_tls_failover_test

                return await run_live_tls_in_tls_failover_test(
                    payload_bytes=int(args.get("payload_bytes", 1024)),
                    padding_preset=str(args.get("padding_preset", "aggressive-iran-dpi")),
                )
            if mode == "failover_drill":
                from kdn.router.failover_daemon import run_failover_drill

                return run_failover_drill(scenario="tls-in-tls-dpi-escalation")
            if mode == "bandit_drill":
                from kdn.router.bandit_selector import run_live_bandit_simulation

                return await run_live_bandit_simulation(
                    scenario="tls-in-tls-dpi-drift",
                    target_os=str(args.get("target_os", "linux")),
                )
            raise ValueError(f"Unsupported kdn_live_tls_in_tls_failover mode: {mode}")

        if name == "kdn_anytls":
            from kdn.carriers.anytls import run_live_anytls_test, synthesize_anytls_bundle

            mode = str(args.get("mode", "test")).lower()
            preset = str(args.get("padding_preset", "default"))
            sni = str(args.get("sni", "cdn.cloudflare.net"))
            target_os = str(args.get("target_os", "linux"))
            min_idle = int(args.get("min_idle_session", 5))
            if mode == "synth":
                return synthesize_anytls_bundle(
                    server=str(args.get("server", "edge.example.org")),
                    port=int(args.get("port", 8445)),
                    sni=sni,
                    padding_preset=preset,
                    min_idle_session=min_idle,
                    target_os=target_os,
                )
            return await run_live_anytls_test(
                padding_preset=preset,
                sni=sni,
                target_os=target_os,
                min_idle_session=min_idle,
                push_padding_update=bool(args.get("push_padding_update", True)),
                feed_policy_controller=bool(args.get("feed_policy_controller", True)),
            )

        if name == "kdn_self_test_loopback":
            return await self._run_self_test()

        raise ValueError(f"Unknown MCP tool: {name}")

    async def _run_self_test(self) -> Dict[str, Any]:
        from kdn.apps import KDNExitDispatcher

        kp = KeyPair.generate()
        dispatcher = KDNExitDispatcher(allow_tcp_egress=True)
        results: Dict[str, Any] = {}

        # 1. FakeHTTP Live Loopback
        f_cfg = FakeHTTPConfig(host="127.0.0.1", port=0)
        f_srv = FakeHTTPCarrierServer(f_cfg, kp, dispatcher.handle_stream)
        await f_srv.start()
        try:
            f_cli = FakeHTTPCarrierClient(
                FakeHTTPConfig(host="127.0.0.1", port=f_srv.bound_port), kp.public_bytes
            )
            sess = await f_cli.connect()
            st = await sess.open_stream("subsys:echo")
            await st.write(b"KDN-FAKEHTTP-OK")
            echoed = await st.readexactly(15)
            await st.close()
            await sess.close()
            results["fakehttp"] = {"ok": echoed == b"KDN-FAKEHTTP-OK", "bytes": len(echoed)}
        finally:
            await f_srv.stop()

        # 2. Multi-Hop 3-Node Mesh Loopback
        exit_node = MeshNode(keypair=kp, capabilities=["EXIT_WAN_FULL"], stream_handler=dispatcher.handle_stream)
        relay_node = MeshNode(capabilities=["RELAY"])
        origin_node = MeshNode(capabilities=["CLIENT"])
        await exit_node.start()
        await relay_node.start()
        try:
            sess = await origin_node.dial_multi_hop_circuit(
                [("127.0.0.1", relay_node.bound_port), ("127.0.0.1", exit_node.bound_port)],
                exit_public_key=kp.public_bytes,
            )
            st = await sess.open_stream("subsys:echo")
            await st.write(b"KDN-MESH-3HOP")
            echoed = await st.readexactly(13)
            await st.close()
            await sess.close()
            results["mesh_3hop"] = {
                "ok": echoed == b"KDN-MESH-3HOP",
                "circuits_relayed": relay_node.circuits_relayed,
            }
        finally:
            await relay_node.stop()
            await exit_node.stop()

        return {"all_passed": all(v["ok"] for v in results.values()), "tests": results}

    async def serve_stdio(self) -> None:
        """Runs standard newline-delimited JSON-RPC 2.0 MCP loop over stdin/stdout."""
        loop = asyncio.get_running_loop()
        reader = asyncio.StreamReader()
        protocol = asyncio.StreamReaderProtocol(reader)
        await loop.connect_read_pipe(lambda: protocol, sys.stdin)

        while True:
            line = await reader.readline()
            if not line:
                break
            text = line.decode("utf-8", errors="ignore").strip()
            if not text:
                continue
            try:
                req = json.loads(text)
            except json.JSONDecodeError:
                continue
            resp = await self.handle_jsonrpc(req)
            if resp is not None:
                sys.stdout.write(json.dumps(resp) + "\n")
                sys.stdout.flush()


def main() -> None:
    server = KDNMCPServer()
    asyncio.run(server.serve_stdio())
