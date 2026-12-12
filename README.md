# Project KDN — Kinetic Darknet & Blackout Bypass Engine

> **Extreme low-level networking, covert multi-route carriers, DPI evasion, off-grid mesh routing, and Rooted Android / Linux / Windows kernel hooks — abstracted into an agent-drivable CLI, Model Context Protocol (MCP) server, and interactive experimentation GUI for Local AI.**

When a national internet outage or strict intranet isolation (such as Iran's National Information Network / NIN / Filternet) strikes, raw networking tools are too fragmented and fragile for rapid adaptation. **Project KDN** turns a local AI agent (Ollama, llama.cpp, vLLM, Claude, Gemini) or human operator into a self-healing networking powerhouse.

## Core Architecture

```text
  [Apps: Browser / SSH / SFTP / FTP / curl / Local AI]
                         │
       ┌─────────────────┴──────────────────┐
       │  SOCKS5 · HTTP CONNECT · KDN-SSH   │
       │  KDN-SFTP (SHA-256 Chunked Resume) │
       │  Linux/Win/Rooted-Android TPROXY   │
       └─────────────────┬──────────────────┘
                         │
       ┌─────────────────▼──────────────────┐
       │  MultiRouteBonder + KDNMux + ARQ   │
       │  Noise_NK+PSK X25519 + ChaCha20    │
       │  Zero-Magic Obfuscated Wire Frames │
       └─┬──────────┬──────────┬──────────┬─┘
         │          │          │          │
   [KDN-FakeHTTP] [KDN-DNS] [SplitHTTP] [KDN-Mesh]
   Unencrypted    DNSTT +    Asymmetric  Zero-Trust
   Domestic HTTP  VayDNS     SSE + Frag  Multi-Hop
   Host Mimicry   TXT/AAAA   ClientHello + DTN Spool
```

## Key Capabilities

- **Zero-Fingerprint Cryptography (`kdn/crypto`)**: Ephemeral + static X25519 Noise-like handshake with PSK, HKDF-SHA256 directional key derivation, ChaCha20-Poly1305 AEAD, obfuscated frame lengths (zero static magic bytes), randomized inner padding, and a 128-packet sliding anti-replay window.
- **KDN-FakeHTTP (`kdn/carriers/fakehttp.py`)**: Disguises full-duplex encrypted HTTPS, SSH, SFTP, and SOCKS5 streams as **unencrypted HTTP/1.1** chunked domestic CDN video traffic (`Host: cdn.aparat.com`, `shaparak.ir`, `static.digikala.com`). Unauthenticated DPI active probes automatically receive a realistic Persian ArvanCloud CDN HTML decoy page.
- **KDN-DNS (`kdn/carriers/dns_carrier.py`)**: Fuses **DNSTT** + **VayDNS** — Base32 cache-busted QNAME encoding, VayDNS 101-byte wire-length clamp awareness, per-query ephemeral UDP socket isolation, multi-resolver WDRR striping pool, Selective-Repeat ARQ (`PacketARQSession`), and polymorphic downstream packing across both `TXT` and synthetic IPv6 `AAAA` records.
- **KDN-SplitHTTP & TLS Fragmenter (`kdn/carriers/splithttp_tls.py`, `kdn/evasion`)**: Asymmetric SSE downlink + fragmented POST uplink, TLS ClientHello Extension `0x0000` (SNI) byte-boundary slicer (`sni-split`), TLS `0x16` multi-record splitter (`tls-record-split` / Mirage), and UDP pre-flight noise injector.
- **KDN-Mesh (`kdn/carriers/mesh.py`)**: Reticulum/BATMAN-inspired zero-trust multi-hop relay over LAN / Wi-Fi Direct / ADB USB + Delay-Tolerant Networking (DTN) encrypted store-and-forward spool for total RF/ISP blackouts.
- **Blackout Autopsy Probe (`kdn/probe/autopsy.py`)**: Autonomous diagnostic engine classifying the network into 5 regimes (`OPEN_INTERNET`, `SNI_DPI_FILTERED`, `NIN_INTRANET_ONLY`, `DNS_ONLY_SURVIVAL`, `TOTAL_RF_BLACKOUT`) and synthesizing an actionable bypass chain.
- **Cross-Platform OS Drivers (`kdn/platforms`)**:
  - **Linux**: `nftables` TPROXY, **Chinvat** domestic VPS stealth DNS NAT bridge, MSS/TTL mangling, conntrack tuning.
  - **Windows**: System proxy, WinDivert L3/L4 DPI filter rules, NRPT split-DNS pinning.
  - **Rooted Android (`su` / Magisk / KernelSU)**: Android `netd` fwmark bypass (`ip rule pref 9000`), per-UID `iptables` TPROXY, **Wi-Fi Hotspot Censorship-Bypass Gateway Repeater** (share one rooted phone's tunnel to nearby unrooted phones/laptops), TTL=64 mangling, SELinux `supolicy`, Wi-Fi Direct P2P, and ADB USB reverse tunneling.
- **Local AI MCP Server & Agent-Drivable CLI (`kdn/mcp`, `kdn/cli`)**: Native JSON-RPC 2.0 MCP server (`kdn mcp`) + `--json` deterministic CLI flags + FastAPI local Experimentation GUI (`kdn gui`).

## Quickstart

```bash
pip install -e ".[dev]"

# 1. Run full live loopback self-test (FakeHTTP + 3-Hop Mesh)
kdn selftest

# 2. Run Blackout Autopsy (live or simulated)
kdn --json probe --simulate nin-blackout

# 3. Generate X25519 keys for your Exit Server
kdn keygen --seed "my-emergency-cluster"

# 4. Start an Exit Server (FakeHTTP, DNS, or SplitHTTP)
kdn server --carrier fakehttp --host 0.0.0.0 --port 8080 --seed "my-emergency-cluster" --allow-ssh-exec

# 5. Connect Client & expose local SOCKS5 (:1080) + HTTP CONNECT (:8118)
kdn up --carrier fakehttp --remote-host <EXIT_IP> --remote-port 8080 --server-pubkey <PUBKEY_HEX> --spoof-host cdn.aparat.com

# 6. Launch Local Experimentation GUI Workbench
kdn gui --port 7337

# 7. Attach to Local AI Agent via Model Context Protocol (MCP stdio)
kdn mcp
```

## Testing

```bash
pytest -v tests/test_kdn_engine.py
```

## Documentation

- [Iran National Outage & Blackout Playbook](docs/IRAN_BLACKOUT_PLAYBOOK.md)
- [Rooted Android (`su` / Magisk / KernelSU) Low-Level Guide](docs/ANDROID_ROOT_GUIDE.md)
- [Local AI Agent Skill (`SKILL.md`)](skills/kdn-blackout-networking/SKILL.md)
