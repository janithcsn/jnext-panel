# JNext Panel v2

All-in-One Xray (VLESS / VMess / Trojan / Shadowsocks-2022 / REALITY) + Dynamic SSH/Stunnel VPN Control Panel with a clean 3X-UI-style Sidebar Dashboard.

## One-Click Install (Ubuntu 22.04 / 24.04)

```bash
bash <(curl -Ls https://raw.githubusercontent.com/janithcsn/jnext-panel/main/install.sh)
```

## Key Features
- **Zero-Lag FastAPI SPA Dashboard:** Instant inbound & client management with pre-restart `xray run -test` validation.
- **Exact Traffic Tracking:** Polls Xray's native gRPC `StatsService` API (eliminates fake usage spikes).
- **Multi-Protocol Support:** VLESS (WS, gRPC, XHTTP, TCP+REALITY XTLS-Vision), VMess, Trojan, Shadowsocks 2022/AEAD, plus **TCP BBR** auto-enabled.
- **Dynamic SSH & Stunnel Ports:** Open any custom Direct SSH or Stunnel SSL port with automatic port-conflict checks and UFW firewall rules.
- **Dedicated SSL Manager:** 1-click Let's Encrypt (Certbot) for Grey Cloud domains (`vpn.jnext.me`) + Cloudflare 15-Year Origin Cert support for Orange Cloud CDN (`ap.jnext.me` / `*.jnext.me`).
- **Customer Usage Portal (`/sub/{token}`):** Interactive dark-mode usage page for browsers + auto-detected Subscription endpoint with traffic/expiry headers for v2rayNG & Hiddify.
