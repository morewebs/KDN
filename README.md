<div align="center">

![Project KDN — Kinetic Darknet & National Blackout Bypass Engine](docs/assets/kdn-hero-banner.svg)

<p>
  <a href="https://github.com/morewebs/KDN/commits/main"><img src="https://img.shields.io/badge/version-v6.2.0-06b6d4?style=for-the-badge&logo=github&logoColor=white" alt="Version v6.2.0"/></a>
  <img src="https://img.shields.io/badge/python-3.11%2B-3b82f6?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.11+"/>
  <img src="https://img.shields.io/badge/tests-965%20passing-10b981?style=for-the-badge&logo=pytest&logoColor=white" alt="965 Passing Tests"/>
  <img src="https://img.shields.io/badge/platforms-Windows%20%C2%B7%20Linux%20%C2%B7%20Rooted%20Android-f59e0b?style=for-the-badge" alt="Windows, Linux, Rooted Android"/>
  <img src="https://img.shields.io/badge/Local%20AI-MCP%20JSON--RPC%202.0-8b5cf6?style=for-the-badge" alt="Local AI MCP Server"/>
</p>

<p>
  <strong>Extreme low-level networking, 14 covert multi-route carriers, DPI evasion, off-grid DTN mesh routing, and kernel hooks for Windows, Linux &amp; Rooted Android — unified into an agent-drivable CLI, 152-tool Local AI MCP server, and Live Telemetry v3 Workbench.</strong>
</p>

<p>
  <a href="#architecture">Architecture</a> •
  <a href="#blackout-autopsy--adaptive-bypass">Blackout Regimes</a> •
  <a href="#covert-carriers">Covert Carriers</a> •
  <a href="#gui-workbench--telemetry-v3">Telemetry GUI</a> •
  <a href="#quickstart">Quickstart</a> •
  <a href="#local-ai-mcp--cli">Local AI MCP</a> •
  <a href="#documentation">Docs</a>
</p>

</div>

---

When a national internet outage or strict intranet isolation (such as Iran's National Information Network / NIN / Filternet) strikes, raw networking tools are too fragmented and fragile for rapid adaptation. **Project KDN** turns a local AI agent (**Ollama, llama.cpp, vLLM, Claude, Gemini**) or human operator into a self-healing networking powerhouse capable of probing censorship regimes, selecting winning DPI evasion strategies, and maintaining encrypted connectivity across hostile networks.

## Architecture

<div align="center">

![Project KDN 4-Layer Protocol and Agent Architecture](docs/assets/kdn-architecture.svg)

</div>

## Blackout Autopsy & Adaptive Bypass

The **Blackout Autopsy Probe** (`kdn probe` / `AutonomousBlackoutAgent`) autonomously classifies the live network into 5 censorship regimes and synthesizes the highest-survival carrier + DPI evasion chain with zero manual guesswork:

<div align="center">

![Project KDN 5 Censorship Regimes and Adaptive Bypass Chains](docs/assets/kdn-blackout-regimes.svg)

</div>

## Covert Carriers

| Carrier | Module | Transport & Camouflage | Best Used For |
| :--- | :--- | :--- | :--- |
| **KDN-FakeHTTP** | `kdn/carriers/fakehttp.py` | Unencrypted HTTP/1.1 chunked domestic CDN mimicry (`cdn.aparat.com`, `shaparak.ir`, `static.digikala.com`) + Persian ArvanCloud decoy page on active DPI probes | `NIN_INTRANET_ONLY` & domestic relay hops |
| **KDN-DNS** | `kdn/carriers/dns_carrier.py` | Fuses **DNSTT + VayDNS** — Base32 cache-busted QNAMEs, 101-byte wire clamp, ephemeral UDP sockets, WDRR multi-resolver pool, Selective-Repeat ARQ, `TXT` + synthetic `AAAA` | `DNS_ONLY_SURVIVAL` when TCP/UDP 443 are severed |
| **KDN-VayDNS v2 / NoizDNS + Soar** | `kdn/carriers/vaydns_noiz.py` | 9 switchable DNS RR types (`TXT`, `CAA`, `SRV`, `CNAME`, `AAAA`, `MX`, `NS`, `A`, `NULL`) with sinkhole-aware `RRTypeRotator`, **Soar** UDP/53 -> RFC 1035 TCP/53 fallback & **NoizDNS** decoy padding, cover queries, and jittered timing | Surviving `TXT`/`AAAA` blocks, UDP/53 blackouts & statistical DNSTT DPI |
| **QUIC v1/v2 & MASQUE** | `kdn/carriers/quic_masque.py` | RFC 9000 / 9369 QUIC Initial framing + **RFC 9298 MASQUE CONNECT-UDP** with cryptographic DCID rotation and padding | High-throughput `OPEN_INTERNET` & `SNI_DPI_FILTERED` |
| **AmneziaWG UDP** | `kdn/carriers/amnezia_udp.py` | Obfuscated UDP with configurable pre-flight junk packets (`Jc`/`Jmin`/`Jmax`) and custom header signatures | Breaking stateful UDP DPI fingerprints |
| **AmneziaWG 2.0 / 3.1** | `kdn/carriers/amneziawg_v2.py` | Full AWG 2.0 (`S1`–`S4` padding, dynamic `H1`–`H4` ranges, `I1`–`I5` CPS QUIC/DNS/SIP/STUN/DTLS decoys) & AWG 3.1 (`HeaderProtectionKey` + `ContentPaddingAddition`) + `awg0.conf` synthesizer | Defeating 2026 stateful UDP & mod-16 WireGuard DPI |
| **KDN-XHTTP Dual-Path** | `kdn/carriers/xhttp_dual.py` | Asymmetric XHTTP v2 `downloadSettings` uplink/downlink separation across independent CDNs/SNIs, persistent `XMUX` connection pool, randomizable `X-Padding` (`header`/`query`/`cookie`/`referer`) + Cloudflare decoy & Xray-core JSON synthesis | Defeating asymmetric Iran upload throttling & fixed-padding CDN DPI |
| **KDN-AnyTLS** | `kdn/carriers/anytls.py` | Outer TLS + configurable multi-stage `padding_scheme` (`stop=8`/`10`, `CMD_WASTE`), persistent idle-session pool (`min_idle_session=5`), SHA-256 auth + nginx HTTP decoy fallback, sing-box 1.12+ & Mihomo synthesis | Defeating nested TLS-in-TLS record-length & burst-timing DPI |
| **KDN-ShadowTLS v3** | `kdn/carriers/shadowtls_v3.py` | Real TLS 1.3 handshake hijacking (`SessionID` HMAC multi-user auth), strict anti-downgrade, running-HMAC anti-splice framing (`bad_record_mac`), active-probe passthrough, sing-box 1.12+ & `wildcard_sni` synthesis | Defeating active probing, self-signed cert DPI & MITM splicing |
| **KDN-Hysteria2** | `kdn/carriers/hysteria2.py` | HTTP/3 `POST /auth` -> `233 HyOK` masquerade, **Salamander** BLAKE2b-256 XOR & **Gecko** handshake fragmentation, **Brutal** loss-compensated congestion control, random-interval UDP port hopping & `hysteria2://` synthesizer | Surviving 15–40% Iran cellular UDP throttling & packet loss |
| **KDN-SplitHTTP & TLS** | `kdn/carriers/splithttp_tls.py` | Asymmetric Server-Sent Events (SSE) downlink + fragmented POST uplink + **live RFC 9849 ECH outer-SNI wrapping** (`0xfe0d` + DoH Type 65 bootstrap) + TLS ClientHello SNI & `0x16` multi-record splitting | `SNI_DPI_FILTERED`, ECH-viable edges & CDN traversal |
| **KDN-gRPC (HTTP/2)** | `kdn/carriers/grpc_h2.py` | Bi-directional HTTP/2 gRPC stream framing with length-prefixed protobuf-like envelopes | Corporate / enterprise proxy & HTTP/2 edges |
| **StegoICMP** | `kdn/carriers/stego_icmp.py` | Covert ICMP Echo Request/Reply (`Type 8 / Type 0`) steganographic payload tunneling | Networks blocking TCP/UDP while permitting ping |
| **KDN-Mesh + DTN** | `kdn/carriers/mesh.py` | Reticulum/BATMAN-inspired zero-trust multi-hop relay over LAN / Wi-Fi Direct / ADB USB + encrypted Delay-Tolerant Networking store-and-forward spool | `TOTAL_RF_BLACKOUT` & off-grid peer relays |

## Core Capabilities

- **Offline Multi-OS Atomic Staging Applier, Persistent SQLite `EdgeEpochStore` & Post-Cutover Self-Healing Rollback Executor (`kdn/platforms/v620_atomic_staging_executor.py`)**: Consumes a live `v6.1.0` verified air-gapped SLSA/in-toto DSSE field-import staging plan, persists monotonic anti-rollback epochs and SHA-256 hash-chained receipts in crash-safe WAL-mode SQLite (`PRAGMA journal_mode=WAL`, `PRAGMA synchronous=FULL`, `BEGIN IMMEDIATE`, `PRAGMA wal_checkpoint(TRUNCATE)`), executes atomic multi-OS cutovers across **Linux (`systemd` + `nftables` syntax precheck & atomic swap)**, **Rooted Android (`su` Magisk/KernelSU bootloop-safe selective rollback preserving unrelated modules)**, and **Windows (Task Scheduler 1.2 + WinDivert 2.2 snapshot/restore)** with live post-cutover loopback health probes, emits Ed25519-signed `APPLIED_HEALTHY` / `ROLLED_BACK_ON_HEALTH_FAILURE` receipts, enforces 5 fail-closed adversarial execution gates, and exports Prometheus 0.0.4 metrics (`kdn_v620_atomic_staging_executor` MCP #152, `kdn v620-atomic-staging-executor` CLI #156, `POST /api/v2/eval/v620-atomic-staging-executor`, `GET /api/v2/eval/v620-atomic-staging-executor/prometheus`, `/supervised` Workbench Section 81).
- **Background Bandit Auto-Scheduling & Offline Multi-ISP Field Report Comparator (`kdn/router/supervised_launcher.py`, `kdn/probe/isp_report_comparator.py`)**: Wires `DriftAwareBanditScheduler` as a periodic background task inside `SupervisedRuntimeLauncher` (`kdn up-supervised --enable-bandit --bandit-interval 15`) so live proxy traffic automatically reorders real upstream cores on censorship drift shocks; paired with an offline SHA-256-verified Multi-ISP Field Report Comparator enforcing `evidence_type == "live_isp_measurement"`, replaying empirical transport traces, and synthesizing LaTeX/Markdown paper tables inside `/supervised` (`kdn_compare_isp_reports`, `kdn compare-isp-reports`, `POST /api/v2/eval/compare-isp-reports`, `POST /api/v2/runtime/supervised-bandit-selftest`).
- **Live Drift-Aware Bandit Scheduler & Real-Time SSE Telemetry Stream (`kdn/router/bandit_scheduler.py`, `kdn/gui/v253_routes.py`)**: Closed-loop scheduler reading fresh verified outcomes from WAL-mode `SQLiteOutcomeStore`, scoring endpoints via Garivier-Moulines Discounted UCB1 or Discounted Thompson Sampling, detecting sudden censorship drift shocks (e.g. 10-packet graylist stalls), dynamically reordering `EndpointSupervisor` priorities with anti-flapping hysteresis, and streaming `bandit_tick`/`drift_shock`/`priority_reordered` events over Server-Sent Events (`kdn_bandit_scheduler`, `kdn bandit-scheduler`, `POST /api/v2/runtime/bandit-scheduler`, `GET /api/v2/runtime/bandit-stream`).
- **Config-Driven Supervised Runtime Launcher & Live `/supervised` Drift Workbench (`kdn/router/supervised_launcher.py`, `kdn/gui/static/supervised_workbench.html`)**: Declarative JSON multi-core runtime launcher (`kdn up-supervised`) chaining diverse upstream SOCKS5 cores (`xray`, `sing-box`, `hysteria2`, `obfs4proxy`) with honest readiness auditing, live core-crash failover, WAL-mode SQLite persistence, and zero-PII SHA-256 field-study summary export; paired with an interactive `/supervised` GUI Workbench displaying live real-binary interop verdicts, one-click failover drills, and 4-phase censorship drift benchmark SVG charts + LaTeX tables (`kdn_supervised_launch`, `kdn up-supervised`, `GET /supervised`, `/api/v2/runtime/workbench-state`, `POST /api/v2/runtime/launch-supervised`).
- **Real-Core Subprocess Bridge & 4-Phase Non-Stationary Censorship Drift Evaluator (`kdn/router/core_process_bridge.py`, `kdn/probe/bandit_drift_eval.py`)**: Chains real upstream SOCKS5 cores (`xray`, `sing-box`, `hysteria2`, `obfs4proxy`) into `MultiCoreSupervisedProxyDaemon` with managed subprocess lifecycle and automatic core-crash failover into WAL-mode `SQLiteOutcomeStore`; pairs with a deterministic 4-phase Common-Random-Numbers censorship drift benchmark comparing Static, Round-Robin, Epsilon-Greedy, Stationary UCB1, KDN Discounted UCB, and KDN Discounted Thompson Sampling with publication-ready LaTeX table export (`kdn_core_process_bridge`, `kdn_bandit_drift_eval`, `kdn core-bridge`, `kdn bandit-drift-eval`, `/api/v2/runtime/core-bridge`, `/api/v2/eval/bandit-drift`).
- **Multi-Core Supervised Proxy Daemon, WAL-Mode SQLite Outcome Store & Real-Binary Interop Harness (`kdn/router/supervised_proxy_daemon.py`, `kdn/router/sqlite_outcome_store.py`)**: Dual-protocol local proxy (`RFC 1928 SOCKS5` + `HTTP CONNECT` auto-detected on one port) uniting `EndpointSupervisor`, `ValidatedTransportAdapter`, and `PersistentRuntimeOwner` with mid-transfer stall detection and zero-downtime failover; thread-safe WAL-mode SQLite persistence (`SQLiteOutcomeStore`) rejecting `evidence_type == "simulation"` at the database boundary; and `RealBinaryInteropHarness` probing installed `xray`, `sing-box`, and `hysteria` binaries with honest `independent_interop` vs. `binary_not_installed` verdicts across Windows, Linux, and Rooted Android (`su`) (`kdn_supervised_proxy_daemon`, `kdn_real_binary_interop`, `kdn supervised-proxy`, `kdn interop-check`, `/api/v2/runtime/supervised-proxy`, `/api/v2/runtime/interop-check`, `/api/v2/runtime/sqlite-outcomes`).
- **Zero-Fingerprint Cryptography (`kdn/crypto`)**: Ephemeral + static X25519 Noise-like handshake (`Noise_NK+PSK`), HKDF-SHA256 directional key derivation, ChaCha20-Poly1305 AEAD, obfuscated frame lengths (zero static magic bytes), randomized inner padding, and a 128-packet sliding anti-replay window.
- **DPI Evasion & Active Recon (`kdn/evasion`, `kdn/probe`)**:
  - **Multi-Armed Bandit Adaptive Carrier & Evasion Selector** (`kdn/router/bandit_selector.py`) — runs non-stationary **Discounted Thompson Sampling** and **Discounted UCB1 (D-UCB)** across KDN's `(carrier, evasion_strategy)` arms per `(ASN, regime, time_bucket)` context (`AS197207` MCI, `AS44244` Irancell, `AS58224` TCI, `AS31549` Shatel) with sliding-window concept-drift shock decay, Lantern-style canary exploration, HMAC-SHA256 signed state export/restore, and Windows/Linux/Rooted-Android (`su`) runtime plans (`kdn_bandit_select`, `kdn bandit`, `POST /api/v2/bandit/select`).
  - **Local AI Incident Triage & Autonomous Recovery Playbook Compiler** (`kdn/mcp/triage_playbook.py`) — collapses alert storms (`BlackoutAlertEngine`) and signed JSONL incident timelines into a single root-cause diagnosis (`IRAN_NIN_INTL_BLACKOUT`, `CELLULAR_UDP_LOSS_THROTTLE`, `STATEFUL_DPI_RST_AND_STALL`, `REGIONAL_SNI_WHITELIST_LOCKDOWN`, `ASYMMETRIC_CDN_AND_TLS_IN_TLS_DPI`, `ACTIVE_PROBE_AND_TLS_DOWNGRADE_MITM`, `DNS_ONLY_RR_FILTER_AND_UDP53_BLACKOUT`), compiles HMAC-SHA256-signed multi-step recovery playbooks with explicit Windows/Linux/Rooted-Android (`su`) rollback plans, and executes steps under graduated autonomy guardrails (`read_only`, `dry_run`, `supervised` + `approve_high_risk` gates) (`kdn_triage_playbook`, `kdn triage`, `POST /api/v2/triage/compile`).
  - **Real-Time Censorship Incident Replay & PCAP-Free Live Telemetry Exporter** (`kdn/gui/observability.py`) — exposes zero-dependency Prometheus `/metrics` (text format 0.0.4) & OpenTelemetry OTLP/JSON 2026 correlated `resourceLogs`/`resourceSpans`/`resourceMetrics` with automatic secret redaction, threshold blackout anomaly alerting (`rtt_spike`, `packet_loss_surge`, `dns_sinkhole_storm`, `dpi_rst_burst`, `carrier_flap`), and deterministic HMAC-SHA256 JSONL incident replay through `AutonomousPolicyController` across Windows, Linux, and Rooted Android (`su`).
  - **Encrypted Peer-to-Peer Bootstrap Rendezvous & Air-Gapped Optical/Acoustic/LAN Exchange** (`kdn/carriers/oob_rendezvous.py`) — transfers passphrase-sealed `kdn://boot/v1/` bundles & signed NIN rule-sets across air-gapped Windows, Linux, and Rooted Android (`su`) devices via rateless Fountain-Coded Animated QR droplets (30%+ drop tolerant + mixed-session rejection), pure-Python Acoustic FSK WAV (audible 1.8–3.9 kHz & near-ultrasound 15.2–18.2 kHz + CRC-8), and zero-config LAN UDP X25519 + ChaCha20-Poly1305 with 4-digit SAS verification.
  - **Live QUICstep / Stork Connection Migration & Mid-Stream Stall Session Resumption Engine** (`kdn/router/session_migration.py`) — classifies wire-level QUIC Long-Header vs. 1-RTT Short-Header datagrams, executes RFC 9000 `PATH_CHALLENGE`/`PATH_RESPONSE` + DCID rotation (`post_handshake` QUICstep or `post_headers` Stork with single-timeout refusal revert), recovers IRGFW 10-packet graylist stalls & cellular NAT rebinds via HMAC-SHA256 resumption tickets, and compiles Windows/Linux/Rooted-Android/sing-box/Xray rules.
  - **Autonomous Out-of-Band (OOB) Bridge & Carrier Subscription Sync Engine** (`kdn/router/subscription_sync.py`) — parses Base64/raw share links (`vless://`, `hysteria2://`, `awg://`, `webtunnel://`, `obfs4://`, `kdn://boot/v1/`), SIP008 JSON, sing-box JSON, and Clash YAML with canonical endpoint deduplication and Iran `10.10.34.34-36` sinkhole sanitization; seals & verifies HMAC-SHA256 OOB DNS-TXT and 140-char SMS envelopes; scores nodes via live handshake probing (never raw TCP ping alone) with `ACTIVE -> DEGRADED -> QUARANTINED -> RETIRED` pruning; and exports hot-swappable KDN/sing-box/Xray pools.
  - **Live GeoIP / GeoSite Rule-Set Compiler & Iran NIN Whitelist Auto-Updater** (`kdn/router/ruleset_compiler.py`) — compiles CIDR-collapsed domestic-NIN & censorship rule-sets into sing-box Source Format (`version: 3` + `.srs` compile commands), Xray-core (`domainStrategy: "IPIfNonMatch"` + `iran.dat`), Clash/Mihomo YAML, and Windows/Linux/Rooted-Android rules; seals & verifies HMAC-SHA256 signed offline delta bundles (`kdn://ruleset/v1/...` + SMS chunks) with Iran `10.10.34.34-36` sinkhole sanitization and live hot-reload into `SplitTunnelFlowInspector` & `KDNCensorshipResistantDNSProxy`.
  - **Live Per-App Split-Tunnel Rule Compiler & Real-Time Flow Inspector** (`kdn/router/split_tunnel.py`) — compiles domestic-NIN banking/app (`DIRECT`) vs. international (`TUNNEL`) vs. leak/sinkhole (`BLOCK`) policies across Windows (`process_name`/NRPT/Firewall), Linux (`nftables` `socket cgroupv2` + `meta skuid`), Rooted Android (`su` per-UID `iptables` + `AndroidTProxyShell` `applist.conf`), sing-box (`route.rules`), and Xray-core (`routing.rules`), while inspecting live FakeIP/SNI/app flows and streaming verdicts via Telemetry v3 SSE & `/api/v2/runtime/flows`.
  - **Live Transparent Proxy / TUN-to-FakeIP Bridge & Multi-Vector Leak Self-Audit Harness** (`kdn/apps/tun_leak_audit.py`) — bridges intercepted L3/L4 flows into `FakeIPPool` (`198.18.0.0/15` + `fc00::/18`) with TLS SNI/HTTP Host sniffing, audits 6 real-world blackout leak vectors (plaintext UDP/TCP `:53`, Android Private DNS DoT `:853`, IPv6 dual-stack RDNSS, QUIC UDP `:443` bypass, RFC 5389 WebRTC STUN `:3478/:19302`, and hotspot `wlan1` forwarding), scores 0–100 Leak Immunity, locks in `AutonomousPolicyController` strict kill-switch rules, and synthesizes Windows/Linux/Rooted-Android/sing-box/Xray remediation.
  - **Live Censorship-Resistant Local Stub DNS Proxy (`FakeIP` + Anti-Poisoning + ECH Type 65 Cache)** (`kdn/apps/dns_proxy.py`) — live async UDP + TCP RFC 1035 stub resolver with RFC 2544 FakeIP (`198.18.0.0/15` + `fc00::/18`) wired directly into `SOCKS5ProxyServer` and `HTTPConnectProxyServer` for zero-leak domain reverse-resolution, Iran `10.10.34.34-36` sinkhole blocking with automatic encrypted DoH/DoQ failover, local RFC 9460 Type 65 ECH caching, split-horizon NIN routing, and Windows/Linux/Rooted-Android/Xray/sing-box config synthesis.
  - **Multi-Provider Encrypted DNS Racer (`DoH` / `DoT` / `DoQ` / `Chinvat`) & Selective-ISP Block Classifier** (`encrypted_dns_racer.py`) — concurrently races RFC 8484 DoH, RFC 7858 DoT, RFC 9250 DoQ, and Chinvat domestic-relay DoH providers, classifies per-protocol DPI traps (DoT TCP `RST`, DoH SNI silent drops, Iran `10.10.34.36` sinkholes, Type 65 stripping), rescues `ECHConfigList` directly into `SplitHTTPCarrierClient` and `AutonomousPolicyController`, and synthesizes Windows, Linux, Rooted Android (`su`), Xray-core, and sing-box DNS configs.
  - **Encrypted Client Hello (ECH, RFC 9849) + DNS `HTTPS` RR (RFC 9460 Type 65) & RFC 8484 DoH Bootstrap Engine** (`ech_bootstrap.py`) — encodes/parses `ECHConfigList` (`0xfe0d`) and DNS Type 65 SvcParams (`alpn`/`ipv4hint`/`ech`), seals X25519+ChaCha20-Poly1305 ECH outer/inner TLS 1.3 ClientHellos with DPI blindness auditing, rescues Iran/China Type-65 stripping via DoH/Chinvat, detects Russia TSPU `0xfe0d` drops, and synthesizes Xray-core (`echConfigList`), sing-box (`tls.ech`), browser, and Windows/Linux/Rooted-Android configs.
  - **Multi-CDN Clean Anycast Edge IP Scanner & Stall-Resistant Validator** (`cdn_scanner.py`) — scans official **Cloudflare** (15 IPv4 + IPv6 CIDRs across ports `443`/`8443`/`2053`/`2083`/`2087`/`2096`), **Fastly**, **Gcore**, and **ArvanCloud** anycast ranges via a 3-stage `TCP -> multi-attempt TLS/HTTP /cdn-cgi/trace identity -> sustained-payload stream-stall detection` pipeline, separates `CLEAN` edges from back-to-origin (`ORIGIN_ONLY`) and IRGFW mid-stream throttled (`STALLED`) edges, ranks edges 0–100, exports KDN `splithttp_tls` / `quic_masque` / Xray-core VLESS+XHTTP / sing-box / OS configs, and feeds `AutonomousPolicyController`.
  - **Automated `blockcheck`-Style Live DPI Desync Auto-Discovery & Cross-Platform Rule Synthesizer** (`blockcheck.py`) — sweeps multi-stage desync tactics (`multisplit`, `tlsrec`, `multidisorder`, `fake+badseq`, `fake+low-ttl`, `hostfakesplit`, `fakeddisorder+seqovl`, HTTP `methodeol`/`hostdot`, QUIC v2 fake Initial), ranks the minimal fastest winner, compiles ready-to-run Windows (`WinDivert`), Linux (`nftables` NFQUEUE), and Rooted Android (`su` `iptables` + `netd` + Magisk) rules, and feeds `AutonomousPolicyController`.
  - **PCAP-Free Live DPI Signature Fingerprinter & Censorship-Block Classifier** (`dpi_classifier.py`) — classifies active TCP RST injection post-ClientHello, silent SNI blackholing, 6-10 packet graylist throttling, TLS fragmentation blocking, HTTP blockpage injection, DNS sinkholing, and UDP protocol-whitelist drops purely from userspace sockets (zero root/PCAP) and feeds verdicts directly into `AutonomousPolicyController`.
  - **Pluggable Censorship Telemetry & OONI / CSV / KDN Bundle Bridge** (`ooni_bridge.py`) — ingests OONI Probe JSONL (`df-000-base` / `ts-017`), operator CSV logs, and KDN diagnostic bundles to correlate per-ASN censorship drift (`AS44244` Irancell, `AS197207` MCI, `AS58224` TCI, `AS31549` Shatel), detect Iran DNS sinkholes (`10.10.34.34-36`), rank surviving resolvers/SNIs, and synthesize per-ASN bypass profiles.
  - **Adaptive Traffic Mimicry & JA4/Timing Profile Engine** (`traffic_mimicry.py`) — spec-accurate JA4 TLS ClientHello fingerprinter (with RFC 8701 GREASE filtering), domestic CDN/browser packet-size & IAT profile recorder (`aparat_hls_video`, `digikala_browsing`, `shaparak_api`, `voip_webrtc_media`), lossless traffic shaper + anti-TLS-in-TLS burst jitter, and JSD/Wasserstein ML-evasion scorer.
  - **Wrong-SEQ SNI Spoofing & 6-Strategy Evasion Matrix** (`sni_spoof.py`, `evasion_matrix.py`) — ranks wrong-SEQ fake ClientHello, low-TTL decoy, SNI byte-boundary split, and TLS `0x16` multi-record split.
  - **Zero-Root Async SNI Scanner** (`sni_scanner.py`) — discovers DPI-passing `fake_sni` candidates without elevated privileges.
  - **Adaptive Domestic DNS Benchmarker & Chinvat/VayDNS Optimizer** (`dns_bench.py`) — circuit-breaker `DNSResolverPool` scoring live recursive resolvers by latency, NXDOMAIN hijacking, and tunnel payload survivability.
- **Autonomous Live Evasion Auto-Tuner & Continuous Carrier Policy Controller (`kdn/router/policy_controller.py`)**: Closed-loop policy controller consuming `OONI_INTEL_CORRELATED` and live DPI fault signals (dynamic TLS fragmentation blocking, 6-10 packet graylist throttling, TCP-reassembly NAT, 15–40% cellular UDP loss, DNS sinkholing) to score candidate evasion tactics (including `ech-doh-splithttp`, `hysteria2-gecko-brutal`, and `amneziawg-v2-cps-udp`, with automatic DoH-rescued ECH upgrade and TSPU `0xfe0d` drop pivot), enforce hysteresis/cooldown anti-flapping, hot-reconfigure `LiveFailoverRuntime` + `DNSCarrierClient`, and emit `POLICY_AUTOTUNED` / `POLICY_ROLLBACK` events.
- **Self-Healing Multi-Route Failover Daemon (`kdn/router/failover_daemon.py`)**: Per-carrier circuit-breaker watchdog (`CLOSED` → `DEGRADED` → `OPEN` → `HALF_OPEN` → `CLOSED`), automatic DPI evasion escalation, `NEXTGEN_FAILOVER_LADDER` (`FakeHTTP` → `Hysteria2` Gecko/Brutal → `AmneziaWG 2.0/3.1` CPS), DNS poisoning rotation, ShadowTLS v3 active-probe/TLS-downgrade escalation (`kdn/router/shadowtls_failover.py`), and hysteresis anti-flapping across all 13 benchmarked covert carriers.
- **Tor Pluggable Transport Synthesizer & Validator (`kdn/carriers/tor_bridge.py`)**: Synthesizes and validates censorship-resistant **WebTunnel** (HTTPS/WebSocket + Nginx/Caddy decoy + RFC 6455 active-probe check), **obfs4** (`iat-mode` + Tor-over-Xray-REALITY compatibility), multi-front **Snowflake**, and **Tor-over-KDN-DNS/FakeHTTP** (`kdn-chain` + Android Orbot) bundles.
- **Live Chinvat Domestic Relay Orchestrator & Multi-Hop Chain Health Monitor (`kdn/carriers/chinvat_relay.py`)**: Coordinates zero-trust domestic Iranian VPS relays (stealth UDP DNS NAT + transparent TCP FakeHTTP forwarders) with live `10.10.34.34-36` sinkhole detection, deterministic stealth port-hopping (`2053`/`2083`/`2087`/`2096`/`8443`), `nf_conntrack` tuning, and multi-hop failover across Windows, Linux, and Rooted Android (`su`).
- **Live Rooted Android (`su`) ADB & Magisk/KernelSU Runtime Verification Bridge (`kdn/platforms/android_adb_bridge.py`)**: Audits connected Android devices (USB/wireless ADB), detects Magisk/KernelSU/APatch & kernel netfilter capabilities (`TPROXY`, `MARK`, `TTL`, `owner`, `socket`), catches `netd` policy-routing drift and Private DNS (`DoT:853`) / IPv6 DNS leaks, auto-heals `iptables`/`ip rule` chains, stages SHA-256-verified Magisk `.zip` modules, and binds bidirectional ADB USB reverse/forward tunnels.
- **Live Xray-core / sing-box Process Supervisor & Sidecar Failover Bridge (`kdn/carriers/sidecar_supervisor.py`)**: Managed subprocess lifecycle controller with live RFC 1928 SOCKS5 & HTTP `generate_204` health probing, 4-stage REALITY/XHTTP parameter & non-empty donor SNI rotation, exponential-backoff crash recovery, and automatic failover handoff to native KDN carriers across Windows, Linux, and Rooted Android (`su`/Magisk).
- **Xray-core (REALITY + XHTTP) & sing-box Sidecar Synthesizer (`kdn/carriers/xray_bridge.py`)**: Generates RFC 7748 X25519 REALITY keypairs, ready-to-run Xray-core (`reality-xhttp` with `xmux` + custom padding + TLS fragment dialer, or `reality-vision`) and sing-box (`vless+reality+utls+tun`) configs, plus shareable `vless://` URIs.
- **Cross-Platform OS Kernel Drivers (`kdn/platforms`)**:
  - **Windows**: System proxy, **WinDivert** L3/L4 IPv4/TCP packet slicer & DPI filter rules, and NRPT split-DNS pinning.
  - **Linux**: `nftables` TPROXY, **Chinvat** domestic VPS stealth DNS NAT bridge, MSS/TTL mangling, and conntrack tuning.
  - **Rooted Android (`su` / Magisk / KernelSU)**: One-command **Magisk/KernelSU flashable module builder**, exact `netd` fwmark bypass (`ip rule pref 9000`), per-UID `iptables` TPROXY, Termux/IPv6 leak guard, **Wi-Fi Hotspot Censorship-Bypass Gateway Repeater**, TTL=64 mangling, SELinux `supolicy`, Wi-Fi Direct P2P, and ADB USB reverse tunneling.

## GUI Workbench & Telemetry v3

Launch the local FastAPI workbench (`kdn gui --port 7337`) for real-time **Server-Sent Events (SSE)** telemetry, interactive carrier throughput benchmarks, one-click DPI Evasion Matrix & QUIC/MASQUE crafting, Magisk module generation, and a live Local AI MCP console:

<div align="center">

![Project KDN Live GUI Workbench Telemetry v3 Preview](docs/assets/kdn-workbench-preview.svg)

</div>

## Quickstart

```bash
# Install with dev & GUI dependencies
pip install -e ".[dev]"

# 1. Run full live encrypted loopback self-test (FakeHTTP + 3-Hop Mesh)
kdn selftest

# 2. Run Blackout Autopsy (live or simulated NIN blackout)
kdn --json probe --simulate nin-blackout

# 3. Benchmark live carriers, domestic DNS resolvers, or DPI evasion strategies
kdn bench
kdn dns-bench
kdn matrix

# 4. Generate X25519 keys & start an Exit Server (FakeHTTP, DNS, or SplitHTTP)
kdn keygen --seed "my-emergency-cluster"
kdn server --carrier fakehttp --host 0.0.0.0 --port 8080 --seed "my-emergency-cluster"

# 5. Connect Client & expose local SOCKS5 (:1080) + HTTP CONNECT (:8118)
kdn up --carrier fakehttp --remote-host <EXIT_IP> --remote-port 8080 --server-pubkey <PUBKEY_HEX> --spoof-host cdn.aparat.com --auto-failover --backup-carrier amnezia-udp:<EXIT_IP>:8443

# 6. Launch the Live Telemetry v3 GUI Workbench
kdn gui --port 7337

# 7. Attach to a Local AI Agent via Model Context Protocol (MCP stdio)
kdn mcp
```

## Local AI MCP & CLI

Project KDN exposes **152 native JSON-RPC 2.0 MCP tools** (`kdn/mcp/server.py`) and an **Autonomous Blackout Agent SDK** (`kdn/mcp/agent_sdk.py`), plus deterministic `--json` output across all **156 CLI subcommands**:

<details>
<summary><strong>View all 152 MCP Tools &amp; 156 CLI Commands</strong></summary>

| Category | MCP Tools (`kdn mcp`) | CLI Commands (`kdn --json ...`) |
| :--- | :--- | :--- |
| **Diagnostics & Recon** | `kdn_env_inspect`, `kdn_blackout_probe`, `kdn_scan_snis`, `kdn_dns_scan`, `kdn_dns_benchmark`, `kdn_diagnostic_bundle`, `kdn_ooni_ingest`, `kdn_dpi_classifier`, `kdn_blockcheck`, `kdn_cdn_scan`, `kdn_encrypted_dns_race`, `kdn_fragment_ping_ip_audit`, `kdn_dns_resolver_profiler`, `kdn_udp_fingerprint_audit`, `kdn_telemetry_diff`, `kdn_windivert_audit`, `kdn_agent_bench`, `kdn_sidecar_audit`, `kdn_dns_tun_audit`, `kdn_split_ruleset_audit`, `kdn_oob_bootstrap_audit`, `kdn_session_migration_audit`, `kdn_chaos_sla_audit`, `kdn_ech_dns_audit`, `kdn_nextgen_carrier_audit`, `kdn_dpi_recon_audit`, `kdn_mimicry_relay_audit`, `kdn_mesh_crypto_audit`, `kdn_master_readiness_audit`, `kdn_export_readiness_bundle`, `kdn_dns_mtu_optimize`, `kdn_pq_reality_audit`, `kdn_vless_pq_verify`, `kdn_finalmask_audit`, `kdn_xhttp_xmux_audit`, `kdn_singbox_migration_audit`, `kdn_anytls_masque_audit`, `kdn_active_probe_audit`, `kdn_hysteria2_audit`, `kdn_dns_tunnel_audit`, `kdn_naiveproxy_audit`, `kdn_tor_pt_audit`, `kdn_warp_masque_audit`, `kdn_ss2022_cloak_audit`, `kdn_tuic_juicity_mieru_audit`, `kdn_wg_over_tcp_audit`, `kdn_trojan_cdn_audit`, `kdn_ssh_sslh_chisel_audit`, `kdn_enterprise_tls_vpn_audit`, `kdn_cdn_fronting_worker_audit`, `kdn_v300_blackout_orchestrator`, `kdn_v310_attestation_pack`, `kdn_v320_airgap_attestation`, `kdn_v330_ab_port_prefix`, `kdn_v340_mesh_propagation`, `kdn_v350_pre_blackout_canary` | `env`, `probe`, `scan-snis`, `dns-scan`, `dns-bench`, `dns-race`, `bundle-export`, `ooni-ingest`, `dpi-classify`, `blockcheck`, `cdn-scan`, `frag-ping`, `dns-profile`, `udp-fingerprint-audit`, `telemetry-diff`, `windivert-audit`, `agent-bench`, `sidecar-audit`, `dns-tun-audit`, `split-ruleset-audit`, `oob-bootstrap-audit`, `session-migration-audit`, `chaos-sla-audit`, `ech-dns-audit`, `nextgen-carrier-audit`, `dpi-recon-audit`, `mimicry-relay-audit`, `mesh-crypto-audit`, `master-readiness-audit`, `export-readiness-bundle`, `dns-mtu-optimize`, `pq-reality-audit`, `vless-pq-verify`, `finalmask-audit`, `xhttp-xmux-audit`, `singbox-migration-audit`, `anytls-masque-audit`, `active-probe-audit`, `hysteria2-audit`, `dns-tunnel-audit`, `naiveproxy-audit`, `tor-pt-audit`, `warp-masque-audit`, `ss2022-cloak-audit`, `tuic-juicity-mieru-audit`, `wg-over-tcp-audit`, `trojan-cdn-audit`, `ssh-sslh-chisel-audit`, `enterprise-tls-vpn-audit`, `cdn-fronting-worker-audit`, `v300-blackout-orchestrator`, `v310-attestation-pack`, `v320-airgap-attestation`, `v330-ab-port-prefix`, `v340-mesh-propagation`, `v350-pre-blackout-canary` |
| **DPI Evasion & Carriers** | `kdn_evasion_matrix`, `kdn_craft_sni_spoof`, `kdn_craft_tls_fragment`, `kdn_craft_dns_qname`, `kdn_craft_quic_masque`, `kdn_synthesize_sidecar`, `kdn_sidecar_supervise`, `kdn_chinvat_orchestrate`, `kdn_synthesize_tor_bridge`, `kdn_traffic_mimicry`, `kdn_amneziawg_v2`, `kdn_hysteria2`, `kdn_ech_bootstrap`, `kdn_ech_splithttp_test`, `kdn_anytls`, `kdn_xhttp_dual`, `kdn_shadowtls_v3`, `kdn_vaydns_noiz`, `kdn_v380_crosscore_reality_interop` | `matrix`, `craft-tls`, `craft-dns`, `masque-craft`, `xray-synth`, `sidecar-supervise`, `chinvat-relay`, `tor-synth`, `mimicry-test`, `awg2`, `hy2`, `ech-bootstrap`, `ech-splithttp-test`, `anytls`, `xhttp-dual`, `shadowtls-v3`, `vaydns-noiz`, `v380-crosscore-reality-interop` |
| **Benchmarks & Testing** | `kdn_benchmark_carriers`, `kdn_self_test_loopback`, `kdn_keygen`, `kdn_bootstrap_bundle` | `bench`, `selftest`, `keygen`, `bootstrap-export`, `bootstrap-import` |
| **OS Hooks & Android Root** | `kdn_os_hook_plan`, `kdn_android_netd_bypass`, `kdn_android_adb_bridge`, `kdn_build_magisk_module`, `kdn_package_magisk_zip`, `kdn_windivert_live_plan`, `kdn_android_study_module`, `kdn_host_study_service`, `kdn_android_module_audit`, `kdn_v360_canary_watchdog_pack`, `kdn_v370_canary_fleet_telemetry`, `kdn_v390_windivert_desync_pack`, `kdn_v590_edge_convergence_packager`, `kdn_v600_control_plane_meta_certifier`, `kdn_v610_airgap_slsa_field_importer`, `kdn_v620_atomic_staging_executor` | `os-hook`, `android-netd`, `android-adb`, `magisk-build`, `magisk-zip`, `windivert-live`, `android-study-module`, `host-study-service`, `android-module-audit`, `v360-canary-watchdog-pack`, `v370-canary-fleet-telemetry`, `v390-windivert-desync-pack`, `v590-edge-convergence-packager`, `v600-control-plane-meta-certifier`, `v610-airgap-slsa-field-importer`, `v620-atomic-staging-executor` |
| **Runtime & Failover** | `kdn_failover_drill`, `kdn_live_failover_test`, `kdn_live_dns_striping_failover`, `kdn_live_dtn_mesh_sync`, `kdn_live_mesh_discovery`, `kdn_live_bonded_striping`, `kdn_live_udp_obfs_failover`, `kdn_live_tls_in_tls_failover`, `kdn_live_xhttp_failover`, `kdn_live_shadowtls_failover`, `kdn_live_vaydns_failover`, `kdn_policy_autotune`, `kdn_dns_proxy`, `kdn_tun_leak_audit`, `kdn_split_tunnel`, `kdn_ruleset_compile`, `kdn_subscription_sync`, `kdn_meta_converter`, `kdn_session_migration`, `kdn_chaos_suite`, `kdn_oob_rendezvous`, `kdn_observability_replay`, `kdn_triage_playbook`, `kdn_bandit_select`, `kdn_supervised_proxy_daemon`, `kdn_real_binary_interop`, `kdn_core_process_bridge`, `kdn_bandit_drift_eval`, `kdn_supervised_launch`, `kdn_bandit_scheduler`, `kdn_compare_isp_reports`, `kdn_field_study_runner`, `kdn_study_bundle_importer`, `kdn_paper_artifact_compiler`, `kdn_study_fleet_merger`, `kdn_v400_blackout_drill`, `kdn_v410_discovery_llm_eval`, `kdn_v420_live_llm_sse_ledger`, `kdn_v430_multiturn_ledger_bundle`, `kdn_v440_fleet_ledger_airgap`, `kdn_v450_fleet_ledger_store`, `kdn_v460_drift_bandit_cutover`, `kdn_v470_edge_cutover_agent`, `kdn_v480_rollback_feedback_replanner`, `kdn_v490_canary_wave_rollout`, `kdn_v500_control_plane_recovery`, `kdn_v510_threshold_quorum_rotation`, `kdn_v520_airgap_cosigning_ceremony`, `kdn_v530_hardware_signer_attestation`, `kdn_v540_hardware_driver_bridge`, `kdn_v550_operator_kit_importer`, `kdn_v560_quorum_emergency_cutover`, `kdn_v570_quorum_revocation_gossip`, `kdn_v580_fleet_receipt_convergence` *(+ Prometheus `/metrics` & SSE)* | `daemon`, `policy-tune`, `live-failover-test`, `dns-failover-test`, `dtn-sync-test`, `mesh-discover-test`, `bond-test`, `udp-failover-test`, `tls-failover-test`, `xhttp-failover-test`, `shadowtls-failover-test`, `vaydns-failover-test`, `dns-proxy`, `leak-audit`, `split-tunnel`, `ruleset-compile`, `sub-sync`, `meta-convert`, `migrate-session`, `chaos-test`, `oob-rendezvous`, `observability`, `triage`, `bandit`, `supervised-proxy`, `interop-check`, `core-bridge`, `bandit-drift-eval`, `up-supervised`, `bandit-scheduler`, `compare-isp-reports`, `field-study`, `study-import`, `paper-build`, `study-fleet-merge`, `v400-blackout-drill`, `v410-discovery-llm-eval`, `v420-live-llm-sse-ledger`, `v430-multiturn-ledger-bundle`, `v440-fleet-ledger-airgap`, `v450-fleet-ledger-store`, `v460-drift-bandit-cutover`, `v470-edge-cutover-agent`, `v480-rollback-feedback-replanner`, `v490-canary-wave-rollout`, `v500-control-plane-recovery`, `v510-threshold-quorum-rotation`, `v520-airgap-cosigning-ceremony`, `v530-hardware-signer-attestation`, `v540-hardware-driver-bridge`, `v550-operator-kit-importer`, `v560-quorum-emergency-cutover`, `v570-quorum-revocation-gossip`, `v580-fleet-receipt-convergence`, `server`, `up --auto-failover`, `gui`, `mcp` |

</details>

## Testing

```bash
pytest -v
```

All **965 tests** across crypto, multiplexers, 14 covert carriers, DPI evasion matrix, zero-root SNI scanning, adaptive DNS benchmarking, Magisk/WinDivert/netd platform drivers, End-to-End Censorship Chaos Harness, MCP JSON-RPC, and Telemetry v3 SSE pass cleanly.

## Documentation

- [Iran National Outage & Blackout Playbook](docs/IRAN_BLACKOUT_PLAYBOOK.md)
- [Rooted Android (`su` / Magisk / KernelSU) Low-Level Guide](docs/ANDROID_ROOT_GUIDE.md)
- [Local AI Agent Skill (`SKILL.md`)](skills/kdn-blackout-networking/SKILL.md)
