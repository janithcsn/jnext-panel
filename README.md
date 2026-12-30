# JNext Panel v4.1 (WARP + TikTok + Speed Edition)

All-in-One Xray-core + SSH/Stunnel + Cloudflare WARP Proxy VPN Control Center for Ubuntu 22.04 and 24.04.

## V4 අලුත් Features සහ Bug Fixes

1. **Built-in Cloudflare WARP Manager (Gemini / TikTok / ChatGPT / Claude / Netflix Unblock)**
   - Xray v25+ සඳහා නිවැරදි flat SOCKS5 outbound (`address: 127.0.0.1`, `port: 40000`) ස්වයංක්‍රීයව හඳුනාගැනීම.
   - SSH/PuTTY disconnect නොවන ආරක්ෂිත **Proxy Mode** එකෙන් 1-Click Install / Repair සහ Rotate WARP IP.
   - Panel UI එකේම **WARP & Speed** tab එකෙන් WARP ON/OFF කිරීම, live `warp=on` & Exit IP බැලීම, සහ WARP routing domains edit කිරීම.
   - Direct outbound සඳහා `UseIPv4` force කිරීම මගින් IPv6 geo-location ප්‍රශ්න නිරාකරණය.
   - **TikTok Full Support:** TikTok domains සියල්ල (`tiktok.com`, `tiktokv.com`, `tiktokcdn.com`, `byteoversea.com` ආදිය) WARP හරහා route කිරීම සහ **Block QUIC (UDP 443)** මගින් TikTok buffering/no-internet ගැටළුව සම්පූර්ණයෙන් නිරාකරණය.

2. **සුපිරි Speed Upgrades (`performance.sh` v4 + Xray Tuning)**
   - BBR + `fq` qdisc + TCP Fast Open (`tcp_fastopen=3`) + MTU Probing + 16MB socket buffers (පරණ values backup කරමින්).
   - Xray inbounds/outbounds සඳහා `tcpFastOpen` + `tcpKeepAliveInterval` low-latency tuning.
   - 1-Click Inbound Presets වලට **VLESS XHTTP + TLS (Fast CDN)** එකතු කිරීම.

3. **Stability & Security Fixes**
   - **Let's Encrypt Auto-Renew Hook:** දින 90කින් SSL renew වෙන විට `/opt/jnext/certs/`, Xray, Stunnel4, සහ Nginx ස්වයංක්‍රීයව sync වීම.
   - **Ubuntu 24.04 Compatibility:** `ssh.socket` drop-in sync (custom Direct SSH ports සඳහා) සහ Nginx 1.25+ `http2 on;` syntax support.
   - **Safe `access.log` Truncation:** Disk space leak නොවෙන ලෙස in-place truncation සහ 500+ clients වලදීත් වේගවත් online user tracking.
   - **Security:** `/api/login` brute-force rate limiting (429), Nginx HTTPS `X-Forwarded-Proto` secure cookie support, සහ inbound toggle/delete DB rollback.
   - **Customer Portal (`/sub/{token}`):** `ACTIVE` / `QUOTA USED` / `EXPIRED` / `LOCKED` නිවැරදිව පෙන්වීම සහ Direct / CDN config switcher.

---

## දැනට තියෙන V2 / V3 VPS එක V4 වලට Upgrade කිරීම

1. මුලින්ම Panel එකෙන් **Backup DB** download කරලා තියාගන්න.
2. `jnext-panel-v4.zip` එක extract කරලා ඇතුළේ තියෙන files සහ folders (`.github` ඇතුළුව) ඔයාගේ GitHub repo එකේ root එකට upload/push කරන්න.
3. PuTTY එකේ පහළ commands run කරලා preflight check එක කරන්න:

```bash
work=$(mktemp -d)
git clone --depth 1 --branch main https://github.com/janithcsn/jnext-panel.git "$work/repo" &&
cd "$work/repo" &&
sudo bash upgrade.sh --check
```

4. **`Preflight passed. No panel switch.`** ආවට පස්සේ actual upgrade එක run කරන්න:

```bash
sudo bash upgrade.sh
sudo bash performance.sh
sudo systemctl status jnext-panel --no-pager
```

> **සටහන:** ඔයාගේ VPS එකේ දැනටමත් Cloudflare WARP (`127.0.0.1:40000`) run වෙනවා නම් `upgrade.sh` මගින් එය ස්වයංක්‍රීයව හඳුනාගෙන V4 හි WARP routing enable කරයි.

---

## අලුත් VPS එකක Fresh Install කිරීම

```bash
work=$(mktemp -d)
git clone --depth 1 --branch main https://github.com/janithcsn/jnext-panel.git "$work/repo" &&
cd "$work/repo" &&
sudo bash install.sh
```

## Testing

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt httpx==0.28.1 playwright
for f in *.sh; do bash -n "$f"; done
python -m compileall -q panel tests
python -m unittest discover -s tests -v
node tests/ui.cjs
PYTHONPATH=. python tests/browser.py
sudo env PYTHONPATH="$PWD" unshare --net python3 tests/netcheck.py
```
