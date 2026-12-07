import os
import re
import json
import time
import uuid
import base64
import secrets
import shutil
import ipaddress
import subprocess
from datetime import datetime
from urllib.parse import quote
from .database import db_session, get_setting

XRAY_BIN = os.environ.get("XRAY_BIN", "/usr/local/bin/xray")
XRAY_CONFIG = os.environ.get("XRAY_CONFIG", "/usr/local/etc/xray/config.json")
XRAY_ACCESS_LOG = os.environ.get("XRAY_ACCESS_LOG", "/var/log/xray/access.log")
XRAY_API_ADDR = "127.0.0.1:10085"

# Common Cloudflare IPv4/IPv6 ranges to distinguish CF proxy IPs from Direct IPs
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


def is_cloudflare_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str.strip("[]"))
        return any(addr in net for net in CF_NETWORKS)
    except Exception:
        return False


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
    # Fallback pure-random placeholder if xray isn't installed in dev env
    return {
        "private_key": base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("="),
        "public_key": base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("="),
        "short_id": secrets.token_hex(4),
    }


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
    """Builds a clean, standards-compliant Xray config.json with gRPC Stats API enabled."""
    cert_path = get_setting("ssl_cert_path", "/opt/jnext/certs/fullchain.pem")
    key_path = get_setting("ssl_key_path", "/opt/jnext/certs/privkey.pem")
    now_ms = int(time.time() * 1000)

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
        "outbounds": [
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "blocked", "protocol": "blackhole"},
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [
                {"type": "field", "inboundTag": ["api"], "outboundTag": "api"},
                {
                    "type": "field",
                    "ip": ["geoip:private"],
                    "outboundTag": "blocked",
                },
            ],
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
                # Skip expired or over-limit clients
                if c["expiry_time"] > 0 and c["expiry_time"] < now_ms:
                    continue
                if c["limit_gb"] > 0 and (c["up"] + c["down"]) >= int(c["limit_gb"] * (1024 ** 3)):
                    continue
                active_clients.append(c)

            proto = ib["protocol"].lower()
            net = ib["network"].lower()
            sec = ib["security"].lower()

            # Build protocol settings
            if proto == "vless":
                xray_clients = []
                for c in active_clients:
                    entry = {"id": c["uuid"], "email": c["email"], "level": 0}
                    # XTLS-Vision flow is ONLY valid on TCP + Reality/TLS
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

            # Build streamSettings
            stream = {"network": net, "security": sec}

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
                },
            }
            if proto != "shadowsocks":
                ib_obj["streamSettings"] = stream

            config["inbounds"].append(ib_obj)

    return config


def apply_xray_config() -> tuple[bool, str]:
    """Validates config with `xray run -test` BEFORE overwriting and restarting Xray."""
    config = build_xray_config()
    tmp_path = "/tmp/xray_test_config.json"
    with open(tmp_path, "w") as f:
        json.dump(config, f, indent=2)

    # Validate syntax with Xray binary if present
    if os.path.exists(XRAY_BIN):
        test = subprocess.run(
            [XRAY_BIN, "run", "-test", "-c", tmp_path],
            capture_output=True, text=True, timeout=10
        )
        if test.returncode != 0:
            err = (test.stderr or test.stdout or "Unknown Xray config validation error").strip()
            return False, f"Xray config validation failed: {err}"

    os.makedirs(os.path.dirname(XRAY_CONFIG), exist_ok=True)
    shutil.copy2(tmp_path, XRAY_CONFIG)

    # Restart Xray safely
    r = subprocess.run(["systemctl", "restart", "xray"], capture_output=True, text=True, timeout=15)
    if r.returncode != 0:
        return False, f"Xray restart failed: {r.stderr.strip()}"
    return True, "Xray configuration validated and applied successfully"


def collect_xray_stats():
    """
    Polls Xray gRPC Stats API with -reset=true to get 100% exact byte deltas.
    Eliminates log-parsing fake 300MBps spikes forever.
    """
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
            return

        user_deltas = {}     # email -> [up, down]
        inbound_deltas = {}  # tag -> [up, down]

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

        need_reload = False
        now_ms = int(time.time() * 1000)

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

            # Enforce traffic limits and expiry dates automatically
            over_clients = conn.execute("""
                SELECT id FROM clients
                WHERE enable = 1 AND (
                    (limit_gb > 0 AND (up + down) >= CAST(limit_gb * 1073741824 AS INTEGER))
                    OR (expiry_time > 0 AND expiry_time < ?)
                )
            """, (now_ms,)).fetchall()
            if over_clients:
                ids = [(row["id"],) for row in over_clients]
                conn.executemany("UPDATE clients SET enable = 0 WHERE id = ?", ids)
                need_reload = True

        if need_reload:
            apply_xray_config()

        # Keep access.log small (< 8MB) so Linode storage never fills up
        if os.path.exists(XRAY_ACCESS_LOG) and os.path.getsize(XRAY_ACCESS_LOG) > 8 * 1024 * 1024:
            with open(XRAY_ACCESS_LOG, "rb") as f:
                f.seek(-512 * 1024, os.SEEK_END)
                tail_data = f.read()
            with open(XRAY_ACCESS_LOG, "wb") as f:
                f.write(tail_data)

    except Exception:
        pass


def get_online_clients_map(window_seconds: int = 60) -> dict:
    """
    Returns accurate online IPs per client email:
    { "client@jnext": [{"ip": "1.2.3.4", "is_cf": False, "last_seen": 1700000000}] }
    Combines Xray statsonlineiplist API with a strict sliding-window access.log parser.
    """
    online_map = {}
    now = time.time()

    # 1. Try Xray native statsonlineiplist for all enabled clients (most accurate, real-time)
    try:
        with db_session() as conn:
            emails = [r["email"] for r in conn.execute("SELECT email FROM clients WHERE enable = 1").fetchall()]
        if os.path.exists(XRAY_BIN) and emails:
            # Quick check if statsonlineiplist is supported on this Xray binary
            for email in emails:
                r = subprocess.run(
                    [XRAY_BIN, "api", "statsonlineiplist", f"--server={XRAY_API_ADDR}", f"--email={email}"],
                    capture_output=True, text=True, timeout=1.5
                )
                if r.returncode == 0 and r.stdout.strip():
                    data = json.loads(r.stdout)
                    ips = data.get("ips") or {}
                    if ips:
                        online_map[email] = [
                            {"ip": ip, "is_cf": is_cloudflare_ip(ip), "last_seen": int(ts)}
                            for ip, ts in ips.items()
                            if ip not in ("127.0.0.1", "::1")
                        ]
    except Exception:
        pass

    # 2. Supplement/Fallback using strict 60-second sliding window from access.log
    if os.path.exists(XRAY_ACCESS_LOG):
        try:
            with open(XRAY_ACCESS_LOG, "rb") as f:
                f.seek(0, os.SEEK_END)
                size = f.tell()
                f.seek(max(0, size - 256 * 1024))
                lines = f.read().decode("utf-8", errors="ignore").splitlines()

            # Pattern: 2026/12/07 14:22:10.123456 from [tcp:]1.2.3.4:54321 accepted ... email: test
            line_re = re.compile(
                r"^(\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})(?:\.\d+)?\s+from\s+(?:tcp:|udp:)?(\[?[0-9a-fA-F:.]+\]?):\d+\s+accepted.*email:\s*(\S+)"
            )
            log_seen = {}  # email -> {ip: last_ts}
            for line in lines[-1500:]:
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
                if email not in online_map:
                    online_map[email] = [
                        {"ip": ip, "is_cf": is_cloudflare_ip(ip), "last_seen": ts}
                        for ip, ts in ip_dict.items()
                    ]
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

    # Format IPv6 address with brackets if needed
    addr_fmt = f"[{addr}]" if (":" in addr and not addr.startswith("[")) else addr
    remark = quote(f"JNext-{client['email']}", safe="")

    if proto == "vless":
        params = [f"encryption=none", f"type={net}", f"security={sec}"]
        if net == "ws":
            params.append(f"path={quote(inbound['ws_path'] or '/', safe='')}")
            if host:
                params.append(f"host={quote(host, safe='')}")
        elif net == "grpc":
            params.append(f"serviceName={quote(inbound['grpc_service'] or 'jnext-grpc', safe='')}")
        elif net == "xhttp":
            params.append(f"path={quote(inbound['ws_path'] or '/', safe='')}")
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
            params.append(f"sni={quote(r_sni, safe='')}")
            params.append(f"pbk={inbound['reality_pubkey']}")
            params.append(f"sid={inbound['reality_shortid']}")
            params.append(f"fp={fp}")
            if client.get("flow"):
                params.append(f"flow={client['flow']}")

        return f"vless://{client['uuid']}@{addr_fmt}:{port}?{'&'.join(params)}#{remark}"

    elif proto == "vmess":
        vmess_obj = {
            "v": "2",
            "ps": f"JNext-{client['email']}",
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
        if net == "ws":
            params.append(f"path={quote(inbound['ws_path'] or '/', safe='')}")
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
