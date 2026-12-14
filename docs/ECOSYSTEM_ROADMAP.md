# Project KDN — Community Censorship-Bypass Ecosystem Roadmap (v2.47.0+)

Project KDN unifies the highest-impact censorship-bypass, DNS tunneling, WARP/Worker, P2P NAT-traversal, and OS kernel interception techniques from 95+ open-source community projects into a single agent-drivable engine for **Windows, Linux, and Rooted Android (`su`)**.

## Integrated Capabilities Matrix

| Capability Domain | Reference Community Projects | KDN Module(s) | Status |
| :--- | :--- | :--- | :---: |
| **Unified 10-Scheme Share-Link & Multi-Core Config Meta-Converter** | `WhiteDNS/WhiteVPN`, `Freedom-Guard`, `MahsaNG`, `BegzarApp`, `lilendian0x00/xray-knife`, `concord-net/FlClash`, `2dust/v2rayN`, `KaringX/karing` | `kdn/router/meta_converter.py` | **Shipped (`v2.47.0`)** |
| **Real-Core Subprocess Fragment Ping & IP-Security / Clean-IP Analyzer** | `rezakhosh78/SIMORGH`, `SIMORGH-Scanner`, `TheGreatAzizi/IP-Security-Analyzer-Cloudflare-Worker`, `mirarr-app/network-checker`, `dicodePing`, `PingNG`, `SenPaiScanner` | `kdn/probe/fragment_ping.py` | **Shipped (`v2.47.0`)** |
| **Multi-Tunnel Port-53 QNAME Router & RFC 7766 TCP/53 Bridge** | `anonvector/slipgate`, `anonvector/SlipNet`, `net2share/vaydns` | `kdn/carriers/dns_multiplex_router.py`, `kdn/carriers/vaydns_noiz.py` | **Shipped (`v2.46.0`)** |
| **Low-Overhead 8-Byte DNS-Native ARQ & Multi-Resolver Balancer** | `masterking32/MasterDnsVPN`, `code3-dev/DNS-XS`, `xullexer/PYDNS-Scanner`, `Ho3einWave/better-dns-jumper` | `kdn/carriers/dns_multiplex_router.py`, `kdn/probe/dns_bench.py` | **Shipped (`v2.46.0`)** |
| **Zero-VPS Cloudflare Worker/Pages + WARP/MASQUE Handshake Scanner & WARP-in-WARP** | `bia-pain-bache/BPB-Worker-Panel`, `BPB-Warp-Scanner`, `BPB-VPN`, `bepass-org/warp-plus`, `bepass-org/oblivion`, `arshiacomplus/WarpScanner`, `saeedmasoudie/pywarp` | `kdn/carriers/warp_worker.py` | **Shipped (`v2.46.0`)** |
| **L7 Cloudflare + CloudFront Domain Fronting & SIMORGH ServerLess Fragment** | `ehsandftm/CDN-Domain-Fronting-L7-Analyzer`, `rezakhosh78/SIMORGH`, `rezakhosh78/SIMORGH-Scanner`, `patterniha/MITM-DomainFronting` | `kdn/carriers/warp_worker.py`, `kdn/probe/cdn_scanner.py` | **Shipped (`v2.46.0`)** |
| **P2P NAT-Traversal / WebRTC-smux Peer Internet Sharing** | `mahsanet/natproxy`, `urnetwork/android`, `sartoopjj/thefeed` | `kdn/carriers/p2p_nat_and_tg_bridge.py`, `kdn/carriers/mesh.py` | **Shipped (`v2.46.0`)** |
| **Zero-Server Local MTProto-over-WebSocket Telegram Bridge** | `amurcanov/tg-ws-proxy-android` | `kdn/carriers/p2p_nat_and_tg_bridge.py` | **Shipped (`v2.46.0`)** |
| **Linux Per-App `ip netns` Sandbox & Rotating Proxy Pool** | `lilendian0x00/xray-knife`, `SuOracle/GRoute` | `kdn/carriers/p2p_nat_and_tg_bridge.py`, `kdn/router/subscription_sync.py` | **Shipped (`v2.46.0`)** |
| **Windows WinDivert Live SNI-Spoof + `sing-box` Wintun Kill-Switch** | `ZethRise/SpoofGUI`, `therealaleph/sni-spoofing-rust`, `2dust/v2rayN`, `lowercase78/V2RayN-PRO` | `kdn/carriers/p2p_nat_and_tg_bridge.py`, `kdn/platforms/windows.py`, `kdn/evasion/sni_spoof.py` | **Shipped (`v2.46.0`)** |
| **AmneziaWG 2.0 / 3.1 CPS + WireGuard Obfuscation** | `amnezia-vpn/amnezia-client`, `amneziawg-android`, `amneziawg-windows-client`, `wgtunnel/android` | `kdn/carriers/amneziawg_v2.py`, `kdn/carriers/amnezia_udp.py` | **Shipped (`v2.21.0`)** |
| **Xray-core (REALITY/XHTTP Dual-Path) & sing-box / Mihomo Multi-Core Orchestration** | `SagerNet/sing-box`, `kyochikuto/sing-box-plus`, `hiddify/hiddify-app`, `KaringX/karing`, `concord-net/FlClash`, `WhiteDNS/WhiteVPN`, `clash-verge-rev`, `2dust/v2rayNG`, `MatsuriDayo/NekoBoxForAndroid`, `xchacha20-poly1305/husi`, `ExclaveNetwork/Exclave`, `throneproj/Throne` | `kdn/carriers/xhttp_dual.py`, `kdn/carriers/anytls.py`, `kdn/carriers/shadowtls_v3.py`, `kdn/carriers/xray_bridge.py`, `kdn/carriers/sidecar_supervisor.py` | **Shipped (`v2.39.0`–`v2.44.0`)** |
| **Tor Pluggable Transports (WebTunnel, obfs4, Snowflake) & Android Firewall/DNS** | `guardianproject/orbot-android`, `Gedsh/InviZible`, `center2055/OnionHop`, `center2055/BridgeHop`, `celzero/rethink-app` | `kdn/carriers/tor_bridge.py`, `kdn/apps/dns_proxy.py`, `kdn/platforms/android_adb_bridge.py` | **Shipped (`v2.19.0`–`v2.31.0`)** |

## Planned Next Milestones (`v2.48.0`+)

1. **`v2.48.0` — Live Multi-Core Rotating Inbound Proxy + Persistent SQLite Health DB (`xray-knife`, `defyxVPN`, `Happ-proxy`, `NikaNG`, `MarbleNG`, `PattNG`)**: Background health-scored auto-rotation across native KDN + Xray + sing-box + WARP outbounds with instant hot-swap and GUI Telemetry v3 controls.
2. **`v2.49.0` — Full Rooted Android (`su`) Magisk/KernelSU Module v2 with Per-App Split-Tunnel, Built-in DNS-Router & Telegram WS Rescue Daemon**: Bundles `dns_multiplex_router`, `warp_worker`, and `p2p_nat_and_tg_bridge` into the flashable Magisk/KernelSU `.zip` package.
