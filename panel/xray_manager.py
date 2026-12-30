import base64
import ipaddress
import json
import logging
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
import uuid
from datetime import datetime
from pathlib import Path
from urllib.parse import quote

from .database import db_session, get_setting
from .plans import status
from .warp_manager import get_warp_config

xlock = threading.RLock()

XRAY_BIN = os.environ.get("XRAY_BIN", "/usr/local/bin/xray")
XRAY_CONFIG = os.environ.get("XRAY_CONFIG", "/usr/local/etc/xray/config.json")
XRAY_ACCESS_LOG = os.environ.get("XRAY_ACCESS_LOG", "/var/log/xray/access.log")
XRAY_API_ADDR = "127.0.0.1:10085"

CF_NETWORKS = [
    ipaddress.ip_network(cidr) for cidr in [
        "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
        "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
        "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
        "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
        "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
        "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32"
    ]
]

_xray_flat_socks_cache = None


def is_cloudflare_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str.strip("[]"))
        return any(addr in net for net in CF_NETWORKS)
    except Exception:
        return False


def _use_flat_socks_outbound() -> bool:
    """
    Xray-core v25+ removed SOCKS outbound 'settings.servers' in favor of flat
    'settings': {'address': ..., 'port': ...}. Detect version once and default
    to the modern flat format when Xray >= 25 or unavailable in unit tests.
    """
    global _xray_flat_socks_cache
    if _xray_flat_socks_cache is not None:
        return _xray_flat_socks_cache
    if not os.path.exists(XRAY_BIN):
        return True
    try:
        r = subprocess.run([XRAY_BIN, "version"], capture_output=True, text=True, timeout=4)
        out = (r.stdout or "") + " " + (r.stderr or "")
        m = re.search(r"Xray\s+(\d+)\.(\d+)", out, re.IGNORECASE)
        if m:
            major = int(m.group(1))
            _xray_flat_socks_cache = major >= 25
            return _xray_flat_socks_cache
    except Exception:
        pass
    _xray_flat_socks_cache = True
    return True


def generate_reality_keys() -> dict:
    """Generates X25519 keypair using xray x25519 (compatible with old and v25+ Xray output)."""
    try:
        r = subprocess.run([XRAY_BIN, "x25519"], capture_output=True, text=True, timeout=5)
        out = r.stdout + "\n" + r.stderr
        priv_m = re.search(r"Private\s*key:\s*(\S+)", out, re.IGNORECASE)
        pub_m = re.search(r"(?:Public\s*key|Password):\s*(\S+)", out, re.IGNORECASE)
        if priv_m and pub_m:
            return {
                "private_key": priv_m.group(1).strip(),
                "public_key": pub_m.group(1).strip(),
                "short_id": secrets.token_hex(4),
            }
    except Exception:
        pass
    from fastapi import HTTPException
    raise HTTPException(503, "Could not generate a valid key pair using the installed Xray binary")


def generate_ss_key(method: str) -> str:
    if "aes-128" in method:
        return base64.b64encode(secrets.token_bytes(16)).decode()
    if "2022" in method:
        return base64.b64encode(secrets.token_bytes(32)).decode()
    return secrets.token_urlsafe(16)


def ufw_allow_port(port: int, include_udp: bool = False):
    try:
        subprocess.run(["ufw", "allow", f"{port}/tcp"], capture_output=True, timeout=5)
        if include_udp:
            subprocess.run(["ufw", "allow", f"{port}/udp"], capture_output=True, timeout=5)
    except Exception:
        pass


def build_xray_config() -> dict:
    """Builds a clean, standards-compliant Xray v25+ config.json with WARP split-routing & speed sockopt."""
    cert_path = get_setting("ssl_cert_path", "/opt/jnext/certs/fullchain.pem")
    key_path = get_setting("ssl_key_path", "/opt/jnext/certs/privkey.pem")
    warp_cfg = get_warp_config()
    now_ms = int(time.time() * 1000)

    direct_outbound = {
        "tag": "direct",
        "protocol": "freedom",
        "settings": {
            "domainStrategy": "UseIPv4" if warp_cfg["direct_ipv4_only"] else "AsIs",
        },
        "streamSettings": {
            "sockopt": {
                "tcpFastOpen": True,
                "tcpKeepAliveInterval": 30,
            }
        },
    }

    outbounds = [direct_outbound]
    routing_rules = [
        {"type": "field", "inboundTag": ["api"], "outboundTag": "api"},
        {
            "type": "field",
            "ip": ["geoip:private"],
            "outboundTag": "blocked",
        },
    ]

    # Blocking QUIC (UDP 443) forces TikTok/YouTube/browsers to use fast TCP/HTTP2,
    # preventing stalls over Cloudflare WARP SOCKS5 and WS/XHTTP CDN transports.
    if warp_cfg.get("block_quic", True):
        routing_rules.append({
            "type": "field",
            "network": "udp",
            "port": "443",
            "outboundTag": "blocked",
        })

    if warp_cfg["enabled"] and warp_cfg["domains"]:
        if _use_flat_socks_outbound():
            warp_settings = {"address": "127.0.0.1", "port": int(warp_cfg["port"])}
        else:
            warp_settings = {"servers": [{"address": "127.0.0.1", "port": int(warp_cfg["port"])}]}
        outbounds.append({
            "tag": "warp",
            "protocol": "socks",
            "settings": warp_settings,
        })
        routing_rules.append({
            "type": "field",
            "outboundTag": "warp",
            "domain": list(warp_cfg["domains"]),
        })

    outbounds.append({"tag": "blocked", "protocol": "blackhole"})

    config = {
        "log": {
            "loglevel": "warning",
            "access": XRAY_ACCESS_LOG,
            "error": "/var/log/xray/error.log",
        },
        "api": {
            "tag": "api",
            "services": ["StatsService", "HandlerService"],
        },
        "stats": {},
        "policy": {
            "levels": {
                "0": {
                    "statsUserUplink": True,
                    "statsUserDownlink": True,
                    "statsUserOnline": True,
                }
            },
            "system": {
                "statsInboundUplink": True,
                "statsInboundDownlink": True,
            },
        },
        "inbounds": [
            {
                "tag": "api",
                "listen": "127.0.0.1",
                "port": 10085,
                "protocol": "dokodemo-door",
                "settings": {"address": "127.0.0.1"},
            }
        ],
        "outbounds": outbounds,
        "routing": {
            "domainStrategy": "IPIfNonMatch" if (warp_cfg["enabled"] and warp_cfg["domains"]) else "AsIs",
            "rules": routing_rules,
        },
    }

    with db_session() as conn:
        inbounds = conn.execute("SELECT * FROM inbounds WHERE enable = 1 ORDER BY id ASC").fetchall()
        for ib in inbounds:
            clients_rows = conn.execute(
                "SELECT * FROM clients WHERE inbound_id = ? AND enable = 1",
                (ib["id"],),
            ).fetchall()

            active_clients = []
            for c in clients_rows:
                if c["expiry_time"] > 0 and c["expiry_time"] <= now_ms:
                    continue
                if c["limit_gb"] > 0 and (c["up"] + c["down"]) >= int(c["limit_gb"] * (1024 ** 3)):
                    continue
                active_clients.append(c)

            proto = ib["protocol"].lower()
            net = ib["network"].lower()
            sec = ib["security"].lower()

            if proto == "vless":
                xray_clients = []
                for c in active_clients:
                    entry = {"id": c["uuid"], "email": c["email"], "level": 0}
                    if net == "tcp" and sec in ("reality", "tls") and c["flow"]:
                        entry["flow"] = c["flow"]
                    xray_clients.append(entry)
                settings = {"clients": xray_clients, "decryption": "none"}

            elif proto == "vmess":
                xray_clients = [
                    {"id": c["uuid"], "alterId": 0, "email": c["email"], "level": 0}
                    for c in active_clients
                ]
                settings = {"clients": xray_clients}

            elif proto == "trojan":
                xray_clients = [
                    {"password": c["uuid"], "email": c["email"], "level": 0}
                    for c in active_clients
                ]
                settings = {"clients": xray_clients}

            elif proto == "shadowsocks":
                method = ib["ss_method"] or "2022-blake3-aes-128-gcm"
                if "2022" in method:
                    xray_clients = [
                        {"password": c["uuid"], "email": c["email"], "level": 0}
                        for c in active_clients
                    ]
                    settings = {
                        "method": method,
                        "password": ib["ss_server_key"] or generate_ss_key(method),
                        "clients": xray_clients,
                        "network": "tcp,udp",
                    }
                else:
                    xray_clients = [
                        {"password": c["uuid"], "method": method, "email": c["email"], "level": 0}
                        for c in active_clients
                    ]
                    settings = {"clients": xray_clients, "network": "tcp,udp"}
            else:
                continue

            stream = {
                "network": net,
                "security": sec,
                "sockopt": {
                    "tcpFastOpen": True,
                    "tcpKeepAliveInterval": 30,
                },
            }

            if net == "ws":
                ws_cfg = {"path": ib["ws_path"] or "/"}
                if ib["ws_host"]:
                    ws_cfg["headers"] = {"Host": ib["ws_host"]}
                stream["wsSettings"] = ws_cfg
            elif net == "grpc":
                stream["grpcSettings"] = {"serviceName": ib["grpc_service"] or "jnext-grpc"}
            elif net == "xhttp":
                stream["xhttpSettings"] = {"path": ib["ws_path"] or "/", "mode": "auto"}
            elif net == "tcp":
                stream["tcpSettings"] = {"header": {"type": "none"}}

            if sec == "tls":
                stream["tlsSettings"] = {
                    "serverName": ib["sni"] or get_setting("direct_domain", ""),
                    "minVersion": "1.2",
                    "alpn": ["h2", "http/1.1"] if net != "ws" else ["http/1.1"],
                    "certificates": [
                        {
                            "certificateFile": cert_path,
                            "keyFile": key_path,
                        }
                    ],
                }
            elif sec == "reality":
                dest = ib["reality_dest"] or "www.microsoft.com:443"
                sni_list = [s.strip() for s in (ib["reality_sni"] or "www.microsoft.com").split(",") if s.strip()]
                short_ids = [s.strip() for s in (ib["reality_shortid"] or "").split(",") if s.strip()]
                if not short_ids:
                    short_ids = [""]
                stream["realitySettings"] = {
                    "show": False,
                    "dest": dest,
                    "xver": 0,
                    "serverNames": sni_list,
                    "privateKey": ib["reality_privkey"],
                    "shortIds": short_ids,
                }

            ib_obj = {
                "tag": ib["tag"],
                "listen": ib["listen"] or "0.0.0.0",
                "port": int(ib["port"]),
                "protocol": proto,
                "settings": settings,
                "sniffing": {
                    "enabled": True,
                    "destOverride": ["http", "tls", "quic"],
                    "routeOnly": False,
                },
            }
            if proto != "shadowsocks":
                ib_obj["streamSettings"] = stream

            config["inbounds"].append(ib_obj)

    return config


def apply_xray_config():
    with xlock:
        target = Path(XRAY_CONFIG)
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(dir=target.parent) as folder:
                candidate = Path(folder) / "config.json"
                candidate.write_text(json.dumps(build_xray_config(), indent=2))
                candidate.chmod(0o600)
                test = subprocess.run(
                    [XRAY_BIN, "run", "-test", "-c", str(candidate)],
                    capture_output=True, text=True, timeout=10
                )
                if test.returncode:
                    return False, "Xray validation failed: " + (test.stderr or test.stdout)[-400:]
                if target.exists() and target.read_bytes() == candidate.read_bytes():
                    if subprocess.run(["systemctl", "is-active", "--quiet", "xray"], timeout=5).returncode == 0:
                        return True, "No Xray restart needed"
                old = Path(folder) / "previous"
                if target.exists():
                    shutil.copy2(target, old)
                os.replace(candidate, target)
                try:
                    subprocess.run(["systemctl", "restart", "xray"], check=True, capture_output=True, timeout=15)
                    time.sleep(0.35)
                    subprocess.run(["systemctl", "is-active", "--quiet", "xray"], check=True, timeout=5)
                except Exception:
                    if old.exists():
                        os.replace(old, target)
                        subprocess.run(["systemctl", "restart", "xray"], timeout=15)
                    else:
                        target.unlink(missing_ok=True)
                    raise
            return True, "Xray configuration applied"
        except Exception as exc:
            logging.exception("Applying Xray config")
            return False, str(exc)


def update_plan(client_id, body=None):
    from fastapi import HTTPException
    with xlock:
        with db_session() as conn:
            row = conn.execute("SELECT * FROM clients WHERE id=?", (client_id,)).fetchone()
            if not row:
                raise HTTPException(404, "Client not found")
            if body:
                patch = body.model_dump(exclude_none=True, exclude={"expiry_date", "expiry_days"})
                patch["expiry_time"] = body.expiry(row["expiry_time"])
            else:
                patch = dict(up=0, down=0)
            current = {**dict(row), **patch}
            patch["auto_block"] = int(status(current) in ("Expired", "Quota used"))
            sql = "UPDATE clients SET " + ",".join(k + "=?" for k in patch) + " WHERE id=?"
            conn.execute(sql, (*patch.values(), client_id))
        if bool(row["enable"] and not row["auto_block"]) != bool(status(current) == "Active"):
            ok, msg = apply_xray_config()
            if not ok:
                with db_session() as conn:
                    conn.execute(sql, (*(row[k] for k in patch), client_id))
                raise HTTPException(503, msg)
        return {"ok": True, "message": "Client updated" if body else "Usage reset"}


def delete_client(client_id):
    with xlock:
        from .plans import ClientUpdateReq
        update_plan(client_id, ClientUpdateReq(enable=False))
        with db_session() as conn:
            conn.execute("DELETE FROM clients WHERE id=?", (client_id,))
        return {"ok": True, "message": "Client deleted"}


def collect_xray_stats():
    with xlock:
        _read_stats()
        now = int(time.time() * 1000)
        changes = []
        with db_session() as conn:
            for row in conn.execute("SELECT enable,expiry_time,up,down,limit_gb,id,auto_block FROM clients"):
                blocked = int(status(row, now) in ("Expired", "Quota used"))
                if blocked != row["auto_block"]:
                    changes.append((blocked, row["id"]))
        if changes:
            ok, msg = apply_xray_config()
            if ok:
                with db_session() as conn:
                    conn.executemany("UPDATE clients SET auto_block=? WHERE id=?", changes)
            else:
                logging.error("Will retry Xray policy: %s", msg)


def _trim_access_log_safely(path: str, max_bytes: int = 8 * 1024 * 1024, keep_bytes: int = 512 * 1024):
    """Truncates access.log in-place (preserving inode) so Xray's open file handle never leaks disk space."""
    try:
        if not os.path.exists(path) or os.path.getsize(path) <= max_bytes:
            return
        with open(path, "r+b") as f:
            f.seek(-keep_bytes, os.SEEK_END)
            tail_data = f.read()
            nl = tail_data.find(b"\n")
            if nl != -1:
                tail_data = tail_data[nl + 1:]
            f.seek(0)
            f.write(tail_data)
            f.truncate()
    except Exception:
        pass


def _read_stats():
    if not os.path.exists(XRAY_BIN):
        return

    try:
        r = subprocess.run(
            [XRAY_BIN, "api", "statsquery", f"--server={XRAY_API_ADDR}", "-pattern", "", "-reset=true"],
            capture_output=True, text=True, timeout=5
        )
        if r.returncode != 0 or not r.stdout.strip():
            return
        data = json.loads(r.stdout)
        stats_list = data.get("stat", [])
        if not stats_list:
            _trim_access_log_safely(XRAY_ACCESS_LOG)
            return

        user_deltas = {}
        inbound_deltas = {}

        for item in stats_list:
            name = item.get("name", "")
            val = int(item.get("value", 0))
            if val <= 0:
                continue
            parts = name.split(">>>")
            if len(parts) != 4:
                continue
            kind, identifier, _, direction = parts
            if kind == "user":
                if identifier not in user_deltas:
                    user_deltas[identifier] = [0, 0]
                if direction == "uplink":
                    user_deltas[identifier][0] += val
                elif direction == "downlink":
                    user_deltas[identifier][1] += val
            elif kind == "inbound":
                if identifier not in inbound_deltas:
                    inbound_deltas[identifier] = [0, 0]
                if direction == "uplink":
                    inbound_deltas[identifier][0] += val
                elif direction == "downlink":
                    inbound_deltas[identifier][1] += val

        with db_session() as conn:
            for email, (up_d, down_d) in user_deltas.items():
                conn.execute(
                    "UPDATE clients SET up = up + ?, down = down + ? WHERE email = ?",
                    (up_d, down_d, email),
                )
            for tag, (up_d, down_d) in inbound_deltas.items():
                conn.execute(
                    "UPDATE inbounds SET up = up + ?, down = down + ? WHERE tag = ?",
                    (up_d, down_d, tag),
                )

        _trim_access_log_safely(XRAY_ACCESS_LOG)

    except Exception:
        logging.exception("Xray stats")


_online_cache = {}
_online_lock = threading.Lock()


def get_online_clients_map(window_seconds=60):
    with _online_lock:
        timestamp, value = _online_cache.get(window_seconds, (-100, {}))
        if time.monotonic() - timestamp >= 3.5:
            value = _online_scan(window_seconds)
            _online_cache[window_seconds] = time.monotonic(), value
        return value


def _online_scan(window_seconds: int = 60) -> dict:
    """
    Returns accurate online IPs per client email:
    { "client@jnext": [{"ip": "1.2.3.4", "is_cf": False, "last_seen": 1700000000}] }
    Scans access.log first (scales to 500+ users) and enriches active users via statsonlineiplist.
    """
    online_map = {}
    now = time.time()

    if os.path.exists(XRAY_ACCESS_LOG):
        try:
            with open(XRAY_ACCESS_LOG, "rb") as f:
                f.seek(0, os.SEEK_END)
                size = f.tell()
                f.seek(max(0, size - 256 * 1024))
                lines = f.read().decode("utf-8", errors="ignore").splitlines()

            line_re = re.compile(
                r"^(\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})(?:\.\d+)?\s+from\s+(?:tcp:|udp:)?(\[?[0-9a-fA-F:.]+\]?):\d+\s+accepted.*email:\s*(\S+)"
            )
            log_seen = {}
            for line in lines[-2000:]:
                m = line_re.search(line)
                if not m:
                    continue
                ts_str, raw_ip, email = m.group(1), m.group(2).strip("[]"), m.group(3)
                if raw_ip in ("127.0.0.1", "::1"):
                    continue
                try:
                    dt = datetime.strptime(ts_str, "%Y/%m/%d %H:%M:%S")
                    ts = dt.timestamp()
                except Exception:
                    continue
                if (now - ts) <= window_seconds:
                    log_seen.setdefault(email, {})[raw_ip] = int(ts)

            for email, ip_dict in log_seen.items():
                online_map[email] = [
                    {"ip": ip, "is_cf": is_cloudflare_ip(ip), "last_seen": ts}
                    for ip, ts in ip_dict.items()
                ]
        except Exception:
            pass

    try:
        if os.path.exists(XRAY_BIN):
            with db_session() as conn:
                all_enabled = [r["email"] for r in conn.execute("SELECT email FROM clients WHERE enable = 1").fetchall()]
            candidates = list(online_map.keys())
            if len(all_enabled) <= 15:
                for e in all_enabled:
                    if e not in candidates:
                        candidates.append(e)
            deadline = time.monotonic() + 1.5
            for email in candidates[:15]:
                if time.monotonic() >= deadline:
                    break
                r = subprocess.run(
                    [XRAY_BIN, "api", "statsonlineiplist", f"--server={XRAY_API_ADDR}", f"--email={email}"],
                    capture_output=True, text=True, timeout=1.2
                )
                if r.returncode == 0 and r.stdout.strip():
                    data = json.loads(r.stdout)
                    ips = data.get("ips") or {}
                    filtered = [
                        {"ip": ip, "is_cf": is_cloudflare_ip(ip), "last_seen": int(ts)}
                        for ip, ts in ips.items()
                        if ip not in ("127.0.0.1", "::1")
                    ]
                    if filtered:
                        online_map[email] = filtered
    except Exception:
        pass

    return online_map


def generate_client_uri(inbound: dict, client: dict, template: dict = None, server_ip: str = "") -> str:
    """Generates exact VLESS, VMess, Trojan, or Shadowsocks client URI with optional ISP template override."""
    proto = inbound["protocol"].lower()
    net = inbound["network"].lower()
    sec = inbound["security"].lower()

    default_addr = get_setting("direct_domain", "") or server_ip or "127.0.0.1"
    addr = template["address"] if (template and template.get("address")) else default_addr
    port = int(template["port_override"]) if (template and int(template.get("port_override") or 0) > 0) else int(inbound["port"])
    host = template["host"] if (template and template.get("host")) else (inbound["ws_host"] or addr)
    sni = template["sni"] if (template and template.get("sni")) else (inbound["sni"] or addr)
    fp = template["fingerprint"] if (template and template.get("fingerprint")) else "chrome"
    allow_insecure = bool(template.get("allow_insecure")) if template else False

    addr_fmt = f"[{addr}]" if (":" in addr and not addr.startswith("[")) else addr
    label = f"JNext-{client['email']}"
    if template and template.get("name"):
        label = f"{label}-{template['name']}"
    remark = quote(label, safe="")

    if proto == "vless":
        params = ["encryption=none", f"type={net}", f"security={sec}"]
        if net == "ws":
            params.append(f"path={quote(inbound['ws_path'] or '/', safe='')}")
            if host:
                params.append(f"host={quote(host, safe='')}")
        elif net == "grpc":
            params.append(f"serviceName={quote(inbound['grpc_service'] or 'jnext-grpc', safe='')}")
        elif net == "xhttp":
            params.append(f"path={quote(inbound['ws_path'] or '/', safe='')}")
            params.append("mode=auto")
            if host:
                params.append(f"host={quote(host, safe='')}")

        if sec == "tls":
            if sni:
                params.append(f"sni={quote(sni, safe='')}")
            params.append(f"fp={fp}")
            if allow_insecure:
                params.append("allowInsecure=1")
            if net == "tcp" and client.get("flow"):
                params.append(f"flow={client['flow']}")
        elif sec == "reality":
            r_sni = (inbound["reality_sni"] or "www.microsoft.com").split(",")[0].strip()
            r_sid = (inbound["reality_shortid"] or "").split(",")[0].strip()
            params.append(f"sni={quote(r_sni, safe='')}")
            params.append(f"pbk={inbound['reality_pubkey']}")
            params.append(f"sid={r_sid}")
            params.append(f"fp={fp}")
            if client.get("flow"):
                params.append(f"flow={client['flow']}")

        return f"vless://{client['uuid']}@{addr_fmt}:{port}?{'&'.join(params)}#{remark}"

    elif proto == "vmess":
        vmess_obj = {
            "v": "2",
            "ps": label,
            "add": addr.strip("[]"),
            "port": str(port),
            "id": client["uuid"],
            "aid": "0",
            "scy": "auto",
            "net": net,
            "type": "none",
            "host": host if net in ("ws", "xhttp") else "",
            "path": (inbound["ws_path"] or "/") if net in ("ws", "xhttp") else (inbound["grpc_service"] if net == "grpc" else ""),
            "tls": "tls" if sec == "tls" else "",
            "sni": sni if sec == "tls" else "",
            "fp": fp if sec == "tls" else "",
        }
        b64 = base64.b64encode(json.dumps(vmess_obj, separators=(",", ":")).encode("utf-8")).decode("utf-8")
        return f"vmess://{b64}"

    elif proto == "trojan":
        params = [f"type={net}", f"security={sec}"]
        if net in ("ws", "xhttp"):
            params.append(f"path={quote(inbound['ws_path'] or '/', safe='')}")
            if net == "xhttp":
                params.append("mode=auto")
            if host:
                params.append(f"host={quote(host, safe='')}")
        elif net == "grpc":
            params.append(f"serviceName={quote(inbound['grpc_service'] or 'jnext-grpc', safe='')}")
        if sec == "tls":
            if sni:
                params.append(f"sni={quote(sni, safe='')}")
            params.append(f"fp={fp}")
            if allow_insecure:
                params.append("allowInsecure=1")
        return f"trojan://{quote(client['uuid'], safe='')}@{addr_fmt}:{port}?{'&'.join(params)}#{remark}"

    elif proto == "shadowsocks":
        method = inbound["ss_method"] or "2022-blake3-aes-128-gcm"
        if "2022" in method:
            cred = f"{method}:{inbound['ss_server_key']}:{client['uuid']}"
        else:
            cred = f"{method}:{client['uuid']}"
        b64 = base64.b64encode(cred.encode("utf-8")).decode("utf-8")
        return f"ss://{b64}@{addr_fmt}:{port}#{remark}"

    return ""
