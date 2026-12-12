# Rooted Android (`su` / Magisk / KernelSU) Low-Level Networking Guide

Android's `netd` daemon enforces strict per-interface policy routing (`fwmark 0x10063` and `ip rule` tables starting around priority `10000+`), which breaks naive Linux `iptables` scripts. Project KDN includes dedicated Rooted Android drivers (`AndroidRootPlatformDriver`) engineered specifically for Magisk and KernelSU devices.

## 1. Per-UID Transparent TPROXY + `netd` Fwmark Bypass

Generate or apply with:
```bash
kdn os-hook --os android-root --op android_uid_tproxy
# Add --apply on a rooted Android shell (Termux + tsu/su) to execute live
```

What it does:
1. Injects SELinux live rules via `supolicy --live` permitting `net_admin` and `net_raw`.
2. Inserts `ip rule add pref 9000 fwmark 0x2000/0x2000 lookup 200` to preempt `netd` policy routing.
3. Excludes KDN's own Linux UID (`-m owner --uid-owner <kdn_uid>`) so KDN's outbound covert carrier sockets never loop back into TPROXY.
4. Normalizes outbound IPv4 TTL to `64` (`iptables -t mangle -A POSTROUTING -j TTL --ttl-set 64`) to defeat cellular carrier tethering and hop-count DPI heuristics.

## 2. Turning One Rooted Phone into a Blackout-Bypassing Wi-Fi Hotspot Gateway

During an outage, if **one** rooted Android phone achieves a working `KDN-DNS` or `KDN-FakeHTTP` tunnel, it can act as a transparent Wi-Fi gateway for nearby unrooted phones and laptops:

```bash
kdn os-hook --os android-root --op android_hotspot_gateway
```

All connected hotspot clients on `wlan1` / `ap0` have their `UDP/53` and `TCP` traffic transparently redirected into KDN's local tunnel ports with zero client configuration required.

## 3. Off-Grid Wi-Fi Direct P2P Mesh & ADB USB Reverse Bridge

When cellular towers are completely cut:
```bash
kdn os-hook --os android-root --op android_wifi_p2p_adb
```
- Uses `wpa_cli -i p2p0 p2p_group_add` + `p2p_find` to form direct phone-to-phone Wi-Fi links for `KDN-Mesh`.
- Uses `adb reverse tcp:1080 tcp:1080` so a Windows or Linux laptop connected via USB cable shares KDN's SOCKS5 proxy over USB with zero Wi-Fi RF emissions.
