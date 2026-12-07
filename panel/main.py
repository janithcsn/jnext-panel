import os
import hmac
import time
import uuid
import json
import base64
import hashlib
import secrets
import shutil
import asyncio
import subprocess
from datetime import datetime
from typing import Optional
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response, HTTPException, Depends, UploadFile, File
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, FileResponse, PlainTextResponse
from pydantic import BaseModel

from .database import (
    DB_PATH, init_db, db_session, get_setting, set_setting,
    get_all_settings, hash_password, verify_password
)
from .system_monitor import (
    get_system_stats, get_listening_ports, check_port_availability, get_server_ip
)
from .xray_manager import (
    apply_xray_config, collect_xray_stats, get_online_clients_map,
    generate_reality_keys, generate_ss_key, generate_client_uri, ufw_allow_port,
    XRAY_ACCESS_LOG
)
from .ssh_manager import (
    apply_ssh_and_stunnel_ports, create_system_ssh_user,
    toggle_system_ssh_user, delete_system_ssh_user, kick_ssh_user,
    get_online_ssh_sessions, sync_ssh_limits
)
from .ssl_manager import (
    get_cert_info, issue_letsencrypt_cert, save_custom_cert, configure_panel_nginx_https
)

TEMPLATES_DIR = os.path.join(os.path.dirname(__file__), "templates")
SESSION_COOKIE = "jnext_session"
_server_ip_cache = ""


async def _stats_collector_loop():
    while True:
        try:
            await asyncio.to_thread(collect_xray_stats)
        except Exception:
            pass
        await asyncio.sleep(5)


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _server_ip_cache
    init_db()
    _server_ip_cache = await asyncio.to_thread(get_server_ip)
    task = asyncio.create_task(_stats_collector_loop())
    yield
    task.cancel()


app = FastAPI(title="JNext Panel v2", version="2.0.0", lifespan=lifespan)


# --- Auth Helpers ---
def _sign_token(username: str) -> str:
    secret = get_setting("secret_key", "fallback-secret").encode()
    exp = int(time.time()) + 86400 * 7
    payload = f"{username}|{exp}"
    sig = hmac.new(secret, payload.encode(), hashlib.sha256).hexdigest()
    return base64.urlsafe_b64encode(f"{payload}|{sig}".encode()).decode()


def _verify_token(token: str) -> Optional[str]:
    if not token:
        return None
    try:
        raw = base64.urlsafe_b64decode(token.encode()).decode()
        username, exp_str, sig = raw.split("|", 2)
        if int(exp_str) < int(time.time()):
            return None
        secret = get_setting("secret_key", "fallback-secret").encode()
        expected = hmac.new(secret, f"{username}|{exp_str}".encode(), hashlib.sha256).hexdigest()
        if hmac.compare_digest(sig, expected):
            return username
    except Exception:
        return None
    return None


def require_auth(request: Request) -> str:
    token = request.cookies.get(SESSION_COOKIE, "")
    user = _verify_token(token)
    if not user:
        raise HTTPException(status_code=401, detail="Unauthorized")
    return user


def _load_template(filename: str) -> str:
    with open(os.path.join(TEMPLATES_DIR, filename), "r", encoding="utf-8") as f:
        return f.read()


# --- Page Routes ---
@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    if _verify_token(request.cookies.get(SESSION_COOKIE, "")):
        return RedirectResponse("/", status_code=302)
    return HTMLResponse(_load_template("login.html"))


@app.get("/", response_class=HTMLResponse)
async def dashboard_page(request: Request):
    if not _verify_token(request.cookies.get(SESSION_COOKIE, "")):
        return RedirectResponse("/login", status_code=302)
    return HTMLResponse(_load_template("index.html"))


class LoginReq(BaseModel):
    username: str
    password: str


@app.post("/api/login")
async def api_login(body: LoginReq, response: Response):
    admin_user = get_setting("admin_user", "admin")
    admin_hash = get_setting("admin_pass_hash", "")
    if body.username.strip() != admin_user or not verify_password(body.password, admin_hash):
        raise HTTPException(status_code=401, detail="Invalid username or password")
    token = _sign_token(admin_user)
    response.set_cookie(
        key=SESSION_COOKIE,
        value=token,
        httponly=True,
        samesite="lax",
        max_age=86400 * 7,
    )
    return {"ok": True, "username": admin_user}


@app.post("/api/logout")
async def api_logout(response: Response):
    response.delete_cookie(SESSION_COOKIE)
    return {"ok": True}


# --- System & Monitoring API ---
@app.get("/api/system/stats")
async def api_system_stats(user: str = Depends(require_auth)):
    stats = await asyncio.to_thread(get_system_stats)
    with db_session() as conn:
        ib_cnt = conn.execute("SELECT COUNT(*) FROM inbounds").fetchone()[0]
        cl_cnt = conn.execute("SELECT COUNT(*) FROM clients").fetchone()[0]
        ssh_cnt = conn.execute("SELECT COUNT(*) FROM ssh_users").fetchone()[0]
        tot_traffic = conn.execute("SELECT COALESCE(SUM(up),0) as u, COALESCE(SUM(down),0) as d FROM clients").fetchone()
    online_map = await asyncio.to_thread(get_online_clients_map, 60)
    ssh_online = await asyncio.to_thread(get_online_ssh_sessions)
    stats["summary"] = {
        "inbounds": ib_cnt,
        "clients": cl_cnt,
        "ssh_users": ssh_cnt,
        "online_xray_clients": len(online_map),
        "online_ssh_users": len(ssh_online),
        "total_client_up": tot_traffic["u"],
        "total_client_down": tot_traffic["d"],
        "server_ip": _server_ip_cache,
        "direct_domain": get_setting("direct_domain", "vpn.jnext.me"),
        "cdn_domain": get_setting("cdn_domain", "ap.jnext.me"),
    }
    return stats


@app.get("/api/system/ports")
async def api_system_ports(user: str = Depends(require_auth)):
    return {"ports": await asyncio.to_thread(get_listening_ports)}


@app.get("/api/system/check-port/{port}")
async def api_check_port(port: int, user: str = Depends(require_auth)):
    res = await asyncio.to_thread(check_port_availability, port)
    with db_session() as conn:
        ib = conn.execute("SELECT remark FROM inbounds WHERE port = ?", (port,)).fetchone()
        sp = conn.execute("SELECT remark, mode FROM ssh_ports WHERE port = ?", (port,)).fetchone()
    if ib:
        res = {"available": False, "reason": f"Already used by JNext Inbound: {ib['remark']}", "process": "xray"}
    elif sp:
        res = {"available": False, "reason": f"Already used by JNext SSH ({sp['mode']}): {sp['remark']}", "process": sp["mode"]}
    return res


@app.post("/api/system/service/{service_name}/{action}")
async def api_service_action(service_name: str, action: str, user: str = Depends(require_auth)):
    if service_name not in ("xray", "stunnel4", "nginx", "ssh"):
        raise HTTPException(status_code=400, detail="Unsupported service")
    if action not in ("restart", "start", "stop"):
        raise HTTPException(status_code=400, detail="Unsupported action")
    if service_name == "ssh" and action == "stop":
        raise HTTPException(status_code=400, detail="Stopping SSH is blocked to prevent lockout")

    if service_name == "xray" and action == "restart":
        ok, msg = await asyncio.to_thread(apply_xray_config)
        if not ok:
            raise HTTPException(status_code=500, detail=msg)
        return {"ok": True, "message": msg}

    r = await asyncio.to_thread(
        subprocess.run, ["systemctl", action, service_name], capture_output=True, text=True, timeout=15
    )
    if r.returncode != 0:
        raise HTTPException(status_code=500, detail=r.stderr.strip() or f"Failed to {action} {service_name}")
    return {"ok": True, "message": f"{service_name} {action}ed successfully"}


@app.get("/api/system/logs")
async def api_system_logs(source: str = "xray-error", lines: int = 120, user: str = Depends(require_auth)):
    lines = max(20, min(500, lines))
    if source == "xray-access":
        path = XRAY_ACCESS_LOG
        if os.path.exists(path):
            r = subprocess.run(["tail", "-n", str(lines), path], capture_output=True, text=True)
            return {"log": r.stdout or "(empty)"}
        return {"log": "(no access log yet)"}
    elif source == "xray-error":
        path = "/var/log/xray/error.log"
        if os.path.exists(path):
            r = subprocess.run(["tail", "-n", str(lines), path], capture_output=True, text=True)
            return {"log": r.stdout or "(no errors)"}
        return {"log": "(no error log yet)"}
    elif source == "panel":
        r = subprocess.run(["journalctl", "-u", "jnext-panel", "-n", str(lines), "--no-pager"], capture_output=True, text=True)
        return {"log": r.stdout or "(no panel logs)"}
    return {"log": "Unknown log source"}


# --- Inbounds API ---
class InboundReq(BaseModel):
    remark: str
    protocol: str  # vless, vmess, trojan, shadowsocks
    port: int
    network: str = "ws"       # ws, grpc, tcp, xhttp
    security: str = "tls"     # none, tls, reality
    ws_path: str = "/"
    ws_host: str = ""
    grpc_service: str = "jnext-grpc"
    sni: str = ""
    reality_dest: str = "www.microsoft.com:443"
    reality_sni: str = "www.microsoft.com"
    reality_privkey: str = ""
    reality_pubkey: str = ""
    reality_shortid: str = ""
    ss_method: str = "2022-blake3-aes-128-gcm"
    ss_server_key: str = ""
    enable: bool = True


@app.get("/api/inbounds/reality-keygen")
async def api_reality_keygen(user: str = Depends(require_auth)):
    return await asyncio.to_thread(generate_reality_keys)


@app.get("/api/inbounds/ss-keygen")
async def api_ss_keygen(method: str = "2022-blake3-aes-128-gcm", user: str = Depends(require_auth)):
    return {"key": generate_ss_key(method)}


@app.get("/api/inbounds")
async def api_list_inbounds(user: str = Depends(require_auth)):
    with db_session() as conn:
        rows = conn.execute("""
            SELECT i.*, COUNT(c.id) as client_count
            FROM inbounds i
            LEFT JOIN clients c ON c.inbound_id = i.id
            GROUP BY i.id
            ORDER BY i.id DESC
        """).fetchall()
    return {"inbounds": [dict(r) for r in rows]}


@app.post("/api/inbounds")
async def api_create_inbound(body: InboundReq, user: str = Depends(require_auth)):
    proto = body.protocol.lower()
    if proto not in ("vless", "vmess", "trojan", "shadowsocks"):
        raise HTTPException(status_code=400, detail="Unsupported protocol")

    # Strict port availability check before saving
    chk = await asyncio.to_thread(check_port_availability, body.port)
    if not chk["available"]:
        raise HTTPException(status_code=409, detail=chk["reason"])

    tag = f"inbound-{proto}-{body.port}"
    r_priv, r_pub, r_sid = body.reality_privkey, body.reality_pubkey, body.reality_shortid
    if body.security == "reality" and (not r_priv or not r_pub):
        keys = await asyncio.to_thread(generate_reality_keys)
        r_priv, r_pub, r_sid = keys["private_key"], keys["public_key"], keys["short_id"]

    ss_key = body.ss_server_key
    if proto == "shadowsocks" and not ss_key:
        ss_key = generate_ss_key(body.ss_method)

    try:
        with db_session() as conn:
            cur = conn.execute("""
                INSERT INTO inbounds (
                    tag, remark, protocol, port, network, security,
                    ws_path, ws_host, grpc_service, sni,
                    reality_dest, reality_sni, reality_privkey, reality_pubkey, reality_shortid,
                    ss_method, ss_server_key, enable
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                tag, body.remark.strip(), proto, body.port, body.network.lower(), body.security.lower(),
                body.ws_path or "/", body.ws_host.strip(), body.grpc_service or "jnext-grpc", body.sni.strip(),
                body.reality_dest.strip(), body.reality_sni.strip(), r_priv, r_pub, r_sid,
                body.ss_method, ss_key, 1 if body.enable else 0
            ))
            new_id = cur.lastrowid
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Database error (Port may already exist): {e}")

    await asyncio.to_thread(ufw_allow_port, body.port, proto == "shadowsocks")
    ok, msg = await asyncio.to_thread(apply_xray_config)
    if not ok:
        # Clean rollback on Xray validation failure so panel never breaks
        with db_session() as conn:
            conn.execute("DELETE FROM inbounds WHERE id = ?", (new_id,))
        raise HTTPException(status_code=400, detail=msg)

    return {"ok": True, "id": new_id, "message": f"Inbound '{body.remark}' created on port {body.port}"}


@app.put("/api/inbounds/{inbound_id}/toggle")
async def api_toggle_inbound(inbound_id: int, user: str = Depends(require_auth)):
    with db_session() as conn:
        row = conn.execute("SELECT enable FROM inbounds WHERE id = ?", (inbound_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Inbound not found")
        new_val = 0 if row["enable"] else 1
        conn.execute("UPDATE inbounds SET enable = ? WHERE id = ?", (new_val, inbound_id))
    ok, msg = await asyncio.to_thread(apply_xray_config)
    if not ok:
        raise HTTPException(status_code=500, detail=msg)
    return {"ok": True, "enable": bool(new_val)}


@app.delete("/api/inbounds/{inbound_id}")
async def api_delete_inbound(inbound_id: int, user: str = Depends(require_auth)):
    with db_session() as conn:
        row = conn.execute("SELECT id FROM inbounds WHERE id = ?", (inbound_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Inbound not found")
        conn.execute("DELETE FROM inbounds WHERE id = ?", (inbound_id,))
    ok, msg = await asyncio.to_thread(apply_xray_config)
    if not ok:
        raise HTTPException(status_code=500, detail=msg)
    return {"ok": True, "message": "Inbound and its clients deleted"}


# --- Clients API ---
class ClientReq(BaseModel):
    inbound_id: int
    email: str
    uuid: str = ""
    flow: str = ""
    limit_gb: float = 0
    expiry_days: int = 30        # >0 sets expiry from now, 0 = unlimited
    ip_limit: int = 0
    note: str = ""
    enable: bool = True


class ClientUpdateReq(BaseModel):
    limit_gb: float = 0
    expiry_days: Optional[int] = None   # None = keep existing, 0 = unlimited, >0 = set days from now
    ip_limit: int = 0
    note: str = ""
    enable: bool = True


@app.get("/api/clients")
async def api_list_clients(inbound_id: Optional[int] = None, user: str = Depends(require_auth)):
    with db_session() as conn:
        if inbound_id:
            rows = conn.execute("""
                SELECT c.*, i.remark as inbound_remark, i.protocol, i.port, i.network, i.security,
                       i.ws_path, i.ws_host, i.grpc_service, i.sni, i.reality_sni, i.reality_pubkey,
                       i.reality_shortid, i.ss_method, i.ss_server_key
                FROM clients c JOIN inbounds i ON c.inbound_id = i.id
                WHERE c.inbound_id = ?
                ORDER BY c.id DESC
            """, (inbound_id,)).fetchall()
        else:
            rows = conn.execute("""
                SELECT c.*, i.remark as inbound_remark, i.protocol, i.port, i.network, i.security,
                       i.ws_path, i.ws_host, i.grpc_service, i.sni, i.reality_sni, i.reality_pubkey,
                       i.reality_shortid, i.ss_method, i.ss_server_key
                FROM clients c JOIN inbounds i ON c.inbound_id = i.id
                ORDER BY c.id DESC
            """).fetchall()

    online_map = await asyncio.to_thread(get_online_clients_map, 60)
    result = []
    for r in rows:
        d = dict(r)
        ips = online_map.get(d["email"], [])
        d["online"] = len(ips) > 0
        d["online_ips"] = ips
        d["default_uri"] = generate_client_uri(d, d, None, _server_ip_cache)
        result.append(d)
    return {"clients": result}


@app.post("/api/clients")
async def api_create_client(body: ClientReq, user: str = Depends(require_auth)):
    email = body.email.strip().replace(" ", "_")
    if not email:
        raise HTTPException(status_code=400, detail="Client name/email is required")

    with db_session() as conn:
        ib = conn.execute("SELECT * FROM inbounds WHERE id = ?", (body.inbound_id,)).fetchone()
        if not ib:
            raise HTTPException(status_code=404, detail="Selected inbound does not exist")

        client_secret = body.uuid.strip()
        if not client_secret:
            if ib["protocol"] == "shadowsocks":
                client_secret = generate_ss_key(ib["ss_method"])
            elif ib["protocol"] == "trojan":
                client_secret = secrets.token_urlsafe(12)
            else:
                client_secret = str(uuid.uuid4())

        flow = body.flow.strip()
        if ib["protocol"] == "vless" and ib["network"] == "tcp" and ib["security"] == "reality" and not flow:
            flow = "xtls-rprx-vision"

        sub_token = secrets.token_urlsafe(16)
        expiry_ms = int((time.time() + body.expiry_days * 86400) * 1000) if body.expiry_days > 0 else 0

        try:
            cur = conn.execute("""
                INSERT INTO clients (inbound_id, email, uuid, sub_token, flow, limit_gb, expiry_time, ip_limit, enable, note)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                body.inbound_id, email, client_secret, sub_token, flow,
                body.limit_gb, expiry_ms, body.ip_limit, 1 if body.enable else 0, body.note.strip()
            ))
            new_id = cur.lastrowid
        except Exception as e:
            raise HTTPException(status_code=400, detail=f"Client name '{email}' already exists or DB error: {e}")

    ok, msg = await asyncio.to_thread(apply_xray_config)
    if not ok:
        with db_session() as conn:
            conn.execute("DELETE FROM clients WHERE id = ?", (new_id,))
        raise HTTPException(status_code=400, detail=msg)

    return {"ok": True, "id": new_id, "message": f"Client '{email}' created successfully"}


@app.put("/api/clients/{client_id}")
async def api_update_client(client_id: int, body: ClientUpdateReq, user: str = Depends(require_auth)):
    with db_session() as conn:
        row = conn.execute("SELECT * FROM clients WHERE id = ?", (client_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Client not found")
        expiry_ms = row["expiry_time"]
        if body.expiry_days is not None:
            expiry_ms = int((time.time() + body.expiry_days * 86400) * 1000) if body.expiry_days > 0 else 0
        conn.execute("""
            UPDATE clients SET limit_gb = ?, expiry_time = ?, ip_limit = ?, note = ?, enable = ?
            WHERE id = ?
        """, (body.limit_gb, expiry_ms, body.ip_limit, body.note.strip(), 1 if body.enable else 0, client_id))

    ok, msg = await asyncio.to_thread(apply_xray_config)
    if not ok:
        raise HTTPException(status_code=500, detail=msg)
    return {"ok": True, "message": "Client updated"}


@app.post("/api/clients/{client_id}/reset")
async def api_reset_client_traffic(client_id: int, user: str = Depends(require_auth)):
    with db_session() as conn:
        conn.execute("UPDATE clients SET up = 0, down = 0, enable = 1 WHERE id = ?", (client_id,))
    await asyncio.to_thread(apply_xray_config)
    return {"ok": True, "message": "Client traffic reset to 0"}


@app.delete("/api/clients/{client_id}")
async def api_delete_client(client_id: int, user: str = Depends(require_auth)):
    with db_session() as conn:
        conn.execute("DELETE FROM clients WHERE id = ?", (client_id,))
    await asyncio.to_thread(apply_xray_config)
    return {"ok": True, "message": "Client deleted"}


@app.get("/api/clients/{client_id}/link")
async def api_client_link(client_id: int, template_id: Optional[int] = None, user: str = Depends(require_auth)):
    with db_session() as conn:
        row = conn.execute("""
            SELECT c.*, i.remark as inbound_remark, i.protocol, i.port, i.network, i.security,
                   i.ws_path, i.ws_host, i.grpc_service, i.sni, i.reality_sni, i.reality_pubkey,
                   i.reality_shortid, i.ss_method, i.ss_server_key
            FROM clients c JOIN inbounds i ON c.inbound_id = i.id
            WHERE c.id = ?
        """, (client_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Client not found")
        tmpl = None
        if template_id:
            t_row = conn.execute("SELECT * FROM isp_templates WHERE id = ?", (template_id,)).fetchone()
            if t_row:
                tmpl = dict(t_row)
    uri = generate_client_uri(dict(row), dict(row), tmpl, _server_ip_cache)
    return {"uri": uri, "sub_token": row["sub_token"]}


# --- ISP Templates API ---
class TemplateReq(BaseModel):
    name: str
    address: str
    host: str = ""
    sni: str = ""
    port_override: int = 0
    fingerprint: str = "chrome"
    allow_insecure: bool = False


@app.get("/api/templates")
async def api_list_templates(user: str = Depends(require_auth)):
    with db_session() as conn:
        rows = conn.execute("SELECT * FROM isp_templates ORDER BY id ASC").fetchall()
    return {"templates": [dict(r) for r in rows]}


@app.post("/api/templates")
async def api_create_template(body: TemplateReq, user: str = Depends(require_auth)):
    try:
        with db_session() as conn:
            conn.execute("""
                INSERT INTO isp_templates (name, address, host, sni, port_override, fingerprint, allow_insecure)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                body.name.strip(), body.address.strip(), body.host.strip(), body.sni.strip(),
                body.port_override, body.fingerprint.strip() or "chrome", 1 if body.allow_insecure else 0
            ))
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Template name already exists: {e}")
    return {"ok": True, "message": "ISP template saved"}


@app.delete("/api/templates/{tid}")
async def api_delete_template(tid: int, user: str = Depends(require_auth)):
    with db_session() as conn:
        conn.execute("DELETE FROM isp_templates WHERE id = ?", (tid,))
    return {"ok": True}


# --- SSH & Stunnel API ---
class SshPortReq(BaseModel):
    port: int
    mode: str      # direct or stunnel
    remark: str = ""


class SshUserReq(BaseModel):
    username: str
    password: str
    max_logins: int = 2
    expiry_date: str = ""
    note: str = ""


@app.get("/api/ssh/overview")
async def api_ssh_overview(user: str = Depends(require_auth)):
    with db_session() as conn:
        ports = [dict(r) for r in conn.execute("SELECT * FROM ssh_ports ORDER BY port ASC").fetchall()]
        users = [dict(r) for r in conn.execute("SELECT * FROM ssh_users ORDER BY id DESC").fetchall()]
    online = await asyncio.to_thread(get_online_ssh_sessions)
    for u in users:
        u["online_count"] = online.get(u["username"], 0)
    return {"ports": ports, "users": users}


@app.post("/api/ssh/ports")
async def api_add_ssh_port(body: SshPortReq, user: str = Depends(require_auth)):
    mode = body.mode.lower()
    if mode not in ("direct", "stunnel"):
        raise HTTPException(status_code=400, detail="Mode must be 'direct' or 'stunnel'")
    chk = await asyncio.to_thread(check_port_availability, body.port)
    if not chk["available"]:
        raise HTTPException(status_code=409, detail=chk["reason"])

    try:
        with db_session() as conn:
            cur = conn.execute(
                "INSERT INTO ssh_ports (port, mode, remark, enable) VALUES (?, ?, ?, 1)",
                (body.port, mode, body.remark.strip() or f"{mode.upper()} Port {body.port}")
            )
            pid = cur.lastrowid
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Port already registered: {e}")

    ok, msg = await asyncio.to_thread(apply_ssh_and_stunnel_ports)
    if not ok:
        with db_session() as conn:
            conn.execute("DELETE FROM ssh_ports WHERE id = ?", (pid,))
        raise HTTPException(status_code=500, detail=msg)
    return {"ok": True, "message": f"{mode.upper()} port {body.port} added & firewall opened"}


@app.delete("/api/ssh/ports/{port_id}")
async def api_delete_ssh_port(port_id: int, user: str = Depends(require_auth)):
    with db_session() as conn:
        row = conn.execute("SELECT port, mode FROM ssh_ports WHERE id = ?", (port_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Port not found")
        if row["port"] == 22 and row["mode"] == "direct":
            raise HTTPException(status_code=400, detail="Port 22 cannot be removed to prevent PuTTY lockout")
        conn.execute("DELETE FROM ssh_ports WHERE id = ?", (port_id,))
    ok, msg = await asyncio.to_thread(apply_ssh_and_stunnel_ports)
    if not ok:
        raise HTTPException(status_code=500, detail=msg)
    return {"ok": True, "message": "SSH port removed"}


@app.post("/api/ssh/users")
async def api_create_ssh_user(body: SshUserReq, user: str = Depends(require_auth)):
    ok, msg = await asyncio.to_thread(
        create_system_ssh_user, body.username.strip(), body.password, body.expiry_date.strip()
    )
    if not ok:
        raise HTTPException(status_code=400, detail=msg)
    try:
        with db_session() as conn:
            conn.execute("""
                INSERT INTO ssh_users (username, password, max_logins, expiry_date, enable, note)
                VALUES (?, ?, ?, ?, 1, ?)
            """, (body.username.strip(), body.password, body.max_logins, body.expiry_date.strip(), body.note.strip()))
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"DB error: {e}")
    await asyncio.to_thread(sync_ssh_limits)
    return {"ok": True, "message": msg}


@app.put("/api/ssh/users/{uid}/toggle")
async def api_toggle_ssh_user(uid: int, user: str = Depends(require_auth)):
    with db_session() as conn:
        row = conn.execute("SELECT username, enable FROM ssh_users WHERE id = ?", (uid,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="SSH user not found")
        new_val = 0 if row["enable"] else 1
        conn.execute("UPDATE ssh_users SET enable = ? WHERE id = ?", (new_val, uid))
    await asyncio.to_thread(toggle_system_ssh_user, row["username"], bool(new_val))
    return {"ok": True, "enable": bool(new_val)}


@app.post("/api/ssh/users/{uid}/kick")
async def api_kick_ssh_user(uid: int, user: str = Depends(require_auth)):
    with db_session() as conn:
        row = conn.execute("SELECT username FROM ssh_users WHERE id = ?", (uid,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="SSH user not found")
    await asyncio.to_thread(kick_ssh_user, row["username"])
    return {"ok": True, "message": f"Disconnected all sessions for {row['username']}"}


@app.delete("/api/ssh/users/{uid}")
async def api_delete_ssh_user(uid: int, user: str = Depends(require_auth)):
    with db_session() as conn:
        row = conn.execute("SELECT username FROM ssh_users WHERE id = ?", (uid,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="SSH user not found")
        conn.execute("DELETE FROM ssh_users WHERE id = ?", (uid,))
    await asyncio.to_thread(delete_system_ssh_user, row["username"])
    return {"ok": True, "message": f"SSH user '{row['username']}' deleted"}


# --- SSL Manager API ---
class LetsEncryptReq(BaseModel):
    domain: str
    email: str = ""


class CustomCertReq(BaseModel):
    cert_pem: str
    key_pem: str
    mode: str = "cloudflare-origin"


class PanelHttpsReq(BaseModel):
    enable: bool
    https_port: int = 2053


@app.get("/api/ssl/info")
async def api_ssl_info(user: str = Depends(require_auth)):
    return await asyncio.to_thread(get_cert_info)


@app.post("/api/ssl/letsencrypt")
async def api_ssl_letsencrypt(body: LetsEncryptReq, user: str = Depends(require_auth)):
    ok, msg = await asyncio.to_thread(issue_letsencrypt_cert, body.domain, body.email)
    if not ok:
        raise HTTPException(status_code=400, detail=msg)
    return {"ok": True, "message": msg}


@app.post("/api/ssl/custom")
async def api_ssl_custom(body: CustomCertReq, user: str = Depends(require_auth)):
    ok, msg = await asyncio.to_thread(save_custom_cert, body.cert_pem, body.key_pem, body.mode)
    if not ok:
        raise HTTPException(status_code=400, detail=msg)
    return {"ok": True, "message": msg}


@app.post("/api/ssl/panel-https")
async def api_ssl_panel_https(body: PanelHttpsReq, user: str = Depends(require_auth)):
    ok, msg = await asyncio.to_thread(configure_panel_nginx_https, body.enable, body.https_port)
    if not ok:
        raise HTTPException(status_code=400, detail=msg)
    return {"ok": True, "message": msg}


# --- Settings & Backup API ---
class SettingsReq(BaseModel):
    direct_domain: Optional[str] = None
    cdn_domain: Optional[str] = None
    sub_base_url: Optional[str] = None
    new_admin_user: Optional[str] = None
    new_admin_pass: Optional[str] = None


@app.get("/api/settings")
async def api_get_settings(user: str = Depends(require_auth)):
    s = get_all_settings()
    s.pop("admin_pass_hash", None)
    s.pop("secret_key", None)
    return s


@app.post("/api/settings")
async def api_save_settings(body: SettingsReq, user: str = Depends(require_auth)):
    if body.direct_domain is not None:
        set_setting("direct_domain", body.direct_domain.strip())
    if body.cdn_domain is not None:
        set_setting("cdn_domain", body.cdn_domain.strip())
    if body.sub_base_url is not None:
        set_setting("sub_base_url", body.sub_base_url.strip().rstrip("/"))
    if body.new_admin_user and body.new_admin_user.strip():
        set_setting("admin_user", body.new_admin_user.strip())
    if body.new_admin_pass and len(body.new_admin_pass) >= 4:
        set_setting("admin_pass_hash", hash_password(body.new_admin_pass))
    return {"ok": True, "message": "Settings saved successfully"}


@app.get("/api/backup")
async def api_backup_db(user: str = Depends(require_auth)):
    if not os.path.exists(DB_PATH):
        raise HTTPException(status_code=404, detail="Database not found")
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    return FileResponse(DB_PATH, filename=f"jnext_backup_{ts}.db", media_type="application/octet-stream")


@app.post("/api/restore")
async def api_restore_db(file: UploadFile = File(...), user: str = Depends(require_auth)):
    data = await file.read()
    if not data.startswith(b"SQLite format 3"):
        raise HTTPException(status_code=400, detail="Invalid SQLite backup file")
    backup_prev = f"{DB_PATH}.pre_restore.bak"
    if os.path.exists(DB_PATH):
        shutil.copy2(DB_PATH, backup_prev)
    with open(DB_PATH, "wb") as f:
        f.write(data)
    await asyncio.to_thread(apply_xray_config)
    await asyncio.to_thread(apply_ssh_and_stunnel_ports)
    return {"ok": True, "message": "Database restored & services reloaded!"}


# --- Customer Subscription & Usage Portal ---
@app.get("/sub/{token}")
async def customer_sub_portal(token: str, request: Request, raw: int = 0):
    with db_session() as conn:
        row = conn.execute("""
            SELECT c.*, i.remark as inbound_remark, i.protocol, i.port, i.network, i.security,
                   i.ws_path, i.ws_host, i.grpc_service, i.sni, i.reality_sni, i.reality_pubkey,
                   i.reality_shortid, i.ss_method, i.ss_server_key
            FROM clients c JOIN inbounds i ON c.inbound_id = i.id
            WHERE c.sub_token = ?
        """, (token,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Subscription link not found")
        templates = [dict(t) for t in conn.execute("SELECT * FROM isp_templates ORDER BY id ASC").fetchall()]

    d = dict(row)
    uris = [generate_client_uri(d, d, None, _server_ip_cache)]
    for t in templates:
        # Only apply Cloudflare CDN templates to WS/gRPC/XHTTP inbounds
        if d["network"] in ("ws", "grpc", "xhttp") and d["security"] == "tls":
            u = generate_client_uri(d, d, t, _server_ip_cache)
            if u not in uris:
                uris.append(u)

    ua = (request.headers.get("user-agent") or "").lower()
    is_browser = any(b in ua for b in ("mozilla", "chrome", "safari", "firefox", "edge")) and not any(
        app_ua in ua for app_ua in ("v2ray", "clash", "hiddify", "nekobox", "sing-box", "shadowrocket", "streisand", "karing", "happ")
    )

    total_bytes = int(d["limit_gb"] * (1024 ** 3)) if d["limit_gb"] > 0 else 0
    exp_sec = int(d["expiry_time"] / 1000) if d["expiry_time"] > 0 else 0
    userinfo_hdr = f"upload={d['up']}; download={d['down']}; total={total_bytes}; expire={exp_sec}"

    if raw == 1 or not is_browser:
        payload = base64.b64encode("\n".join(uris).encode("utf-8")).decode("utf-8")
        return PlainTextResponse(
            content=payload,
            headers={
                "Subscription-Userinfo": userinfo_hdr,
                "Profile-Update-Interval": "6",
                "Profile-Title": f"base64:{base64.b64encode(('JNext-' + d['email']).encode()).decode()}",
            },
        )

    # Browser view -> sleek dark customer usage page
    html = _load_template("sub.html")
    client_json = json.dumps({
        "email": d["email"],
        "protocol": d["protocol"].upper(),
        "network": d["network"].upper(),
        "enable": bool(d["enable"]),
        "up": d["up"],
        "down": d["down"],
        "limit_gb": d["limit_gb"],
        "expiry_time": d["expiry_time"],
        "sub_url": str(request.url).split("?")[0],
        "default_uri": uris[0],
        "all_uris": uris,
    })
    return HTMLResponse(html.replace("__JNEXT_SUB_DATA__", client_json))
