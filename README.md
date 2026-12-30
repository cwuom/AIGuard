# AIGuard

English | [简体中文](README.zh-CN.md)

AIGuard is a strict egress-routing client with one job: ensuring that traffic for designated AI and cloud services never leaks over the local default interface—not during a network switch, not when the lid wakes up on a new Wi-Fi, and not if the routing core crashes.

It bundles the [mihomo](https://github.com/MetaCubeX/mihomo) core, takes over traffic with a TUN device, and places an OS-level firewall underneath so that a crashed core or a hijacked route fails closed instead of leaking. There are three clients:

- macOS 26+ on Apple Silicon (SwiftUI, lives in the menu bar). This is the main one.
- Android 10+ with KernelSU (or Magisk `service.d`), arm64. Early build.
- Windows 10 21H2+ / Windows 11, x64 or ARM64. Early build.

The UI is in Chinese for now.

## How it works

You import a remote routing profile. All policy-routed traffic, designated AI services included, goes through a single outbound group ("节点选择"), and endpoints whose names match excluded regions are automatically filtered out. The default "auto" group uses a fallback strategy, so the egress IP only changes when the active endpoint actually fails.

A TLS connection is kept open through the tunnel and pinged every 2 seconds. Each probe also verifies the egress region. Two consecutive failures, or an egress IP landing in an excluded region, trips the fuse.

Routing modes:

| Mode | Designated AI traffic | Local-region traffic | Everything else |
|---|---|---|---|
| Smart (default) | routed | direct | routed |
| Global | routed | routed | routed |
| Direct, AI blocked | rejected | direct | rejected (can be set to direct) |

Designated AI rules never resolve to DIRECT in any mode. If hotel Wi-Fi requires a captive portal, the "hotel Wi-Fi login" button temporarily allows general traffic to go direct for 5 minutes using DHCP-provided DNS while keeping AI endpoints blocked.

## The fuse

When the fuse trips, only allowlisted local-region ranges remain reachable. The core only permits configured direct-route rulesets, and the firewall (pf, iptables, or WFP) independently enforces the local IPv4 allowlist (~6,000 ranges), so isolation still holds even if the core or TUN fails. The only exception is allowing the core itself to reach your configured outbound endpoints and profile server for recovery. You can also switch the fuse to "cut everything" mode, leaving only loopback, LAN, and DHCP.

| Trigger | What happens | Released when |
|---|---|---|
| Startup, mode change | allowlist | 4 good heartbeats and egress region check passes |
| Lid closed / sleep | everything cut before sleep, then allowlist | at least 8 s after wake, then the same check |
| Network change (Wi-Fi, IP) | same as sleep, no debounce | same |
| Core exits or hangs, TUN route lost | allowlist; core is restarted after 8 s of lost route | core and TUN are back and verified |
| 2 heartbeat failures in a row, endpoint unreachable | allowlist | automatically (or manually, if you prefer) |
| Egress lands in an excluded region | allowlist, optionally switch to a compliant endpoint | a new egress check passes |
| Public IPv6 is reachable | allowlist | IPv6 is blocked again |
| Manual | allowlist | manual release |

On a trip, browsers are closed once and target AI processes are terminated every 3 seconds until the fuse is released. Processes are matched by whole-word keywords (claude, anthropic, openai, chatgpt, codex, cursor, copilot, gemini, ollama, etc.) against the app path and process name. For node and python, it inspects the script actually being executed, catching CLI tools and editor extensions without touching file arguments (e.g., `vim ~/.claude/x`) or system processes.

If another TUN client keeps hijacking the route, the core is rebuilt with 1, 2, 4 ... minute back-off, up to 5 times per incident, before prompting for manual intervention.

## Leak protection

- DNS: every network service's DNS is pinned to the TUN address (`172.19.0.2`). Local-region domains resolve via local DoH, routed domains resolve via upstream DoH through the tunnel, and designated AI domains receive fake IPs and are never resolved locally. Plain DNS on 53/853 attempting to bypass the TUN is dropped. Original settings are backed up and restored when disabled or uninstalled.
- The host firewall restricts public IPv6 egress. AIGuard checks public IPv6 connectivity every 30 seconds. On macOS, automatic IPv6 services switch to link-local mode to preserve Xcode device debugging and Bonjour. Services disabled by older builds migrate using saved settings. Manual and originally disabled services keep their settings.
- WebRTC and UDP: in proxy mode no UDP leaves directly except to LAN addresses. A page can point the browser at a STUN server inside mainland China, and a direct reply would hand it your real IP, so all remaining UDP and the STUN/TURN ports (3478, 3479, 5349, 5350, 19302-19309, TCP included) go through the proxy, or are rejected while the fuse is tripped. QUIC is rejected everywhere and browsers fall back to TCP. Restricting public IPv6 addresses reduces exposure through WebRTC. The TUN and fake-ip range sit in private space (`172.19.0.0/16`) rather than the usual `198.18.0.0/16`, so the TUN address WebRTC sees is an ordinary LAN address instead of the well-known Clash one. Android keeps IPv6 available for 464XLAT, IMS, unidentified cellular networks and native tethering. The firewall still restricts public IPv6 egress from regular apps.
- Bypassing the TUN: user processes attempting to bypass the TUN interface are dropped. These rules persist even if the daemon crashes.

## Android hotspot and LAN

Upgrade the daemon in Settings after installing the APK. All three switches default to off on new installations and upgrades from versions without these switches.

- **Automatic hotspot and USB proxy** routes forwarded IPv4 traffic through the tunnel. Enabling it also turns on hotspot protection. With protection off, forwarded traffic follows the phone’s routing policy and may connect directly over IPv6 or after a tunnel failure.
- **Hotspot protection** blocks direct public forwarding independently of the phone’s leak guard. With automatic proxying enabled, public traffic goes through a node even when its domain is unknown. Losing the proxy can interrupt ordinary sites too. Protection stays on when you turn off automatic proxying, so clients then need the explicit proxy. Turn both off for native tethering.
- **Share proxy on LAN** offers HTTP and SOCKS5 over TCP on trusted networks. Use the private address shown in Settings, port `7890`, user `lan` and the separate password. Toggling sharing off and on rotates the password. Direct mode and missing nodes cause requests to be rejected. Other devices must opt in.

Native tethering preserves system tethering DNS and IPv6 on identified tethering links. WebRTC may see the uplink address. Disabling the daemon removes forwarding protection.

**Stop Wi-Fi, USB and Bluetooth tethering before enabling protection.** The daemon saves the original `tether_offload_disabled` setting, disables hardware offload and checks the result. Existing sessions may retain their previous behavior. If a restart warning appears, stop all tethering and wait until the warning clears before sharing again. Disabling protection, disabling the daemon or uninstalling the daemon through the app restores the saved value, including an absent key. Failed restores retain the backup and the running daemon retries them.

Reading back the setting only confirms the stored value. Vendor implementations and [Android eBPF forwarding](https://source.android.com/docs/core/ota/modular-system/tethering#ebpf-tethering-offload) can affect enforcement. Avoid relying on protection while a warning is active. The phone cannot control clients using a different gateway or their own mobile data. Traffic from the phone still follows the enabled AI categories and custom rules. Unrecognized destinations may match direct routes.

## The rule list

14 categories and 440+ rules built from community domain rulesets. Besides major AI providers, coding tools, and model hosts, it includes strict auxiliary categories: Google account services, X/Twitter, third-party risk/auth/payment/telemetry endpoints (Sentry, Datadog, Statsig, Sift, Arkose, Stripe, Auth0, Intercom, etc.), and NTP. Each category can be toggled independently, and custom domains are supported.

## Install

Close other TUN-based network clients first. Two TUN devices will conflict over the routing table, and AIGuard will warn you if a conflict is detected.

macOS: open the DMG, drag AIGuard to Applications, launch it, click "安装并启动" (install and start), and enter your password. Paste your profile URL on the "订阅" (profile) page. The app is ad-hoc signed, so the first launch may require right-click → Open.

Android: install the APK, grant root access to AIGuard in KernelSU, open the app, tap "安装守护进程" (install daemon), and import your profile under Settings.

Windows: extract to a user-writable directory, run `AIGuard.exe`, click "安装并启动", and accept the UAC prompt. Binaries install to `C:\Program Files\AIGuard`, with settings and logs in `C:\ProgramData\AIGuard`.
