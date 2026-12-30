import sqlite3
import os
import secrets
import hashlib
import json
from contextlib import contextmanager

DB_PATH = os.environ.get("JNEXT_DB_PATH", "/opt/jnext/data/jnext.db")

V40_DEFAULT_WARP_DOMAINS = [
    "domain:gemini.google.com",
    "domain:generativelanguage.googleapis.com",
    "domain:aistudio.google.com",
    "domain:alkalimakersuite-pa.clients6.google.com",
    "domain:proactivebackend-pa.googleapis.com",
    "domain:bard.google.com",
    "domain:makersuite.google.com",
    "domain:geller-pa.googleapis.com",
    "domain:google.com",
    "domain:googleapis.com",
    "domain:openai.com",
    "domain:chatgpt.com",
    "domain:oaistatic.com",
    "domain:oaiusercontent.com",
    "domain:claude.ai",
    "domain:anthropic.com",
    "domain:perplexity.ai",
    "domain:netflix.com",
    "domain:nflxvideo.net",
]

TIKTOK_WARP_DOMAINS = [
    "domain:tiktok.com",
    "domain:tiktokv.com",
    "domain:tiktokcdn.com",
    "domain:tiktokcdn-us.com",
    "domain:tiktokcdn-eu.com",
    "domain:tiktokw.us",
    "domain:tiktokw.eu",
    "domain:ttwstatic.com",
    "domain:musical.ly",
    "domain:byteoversea.com",
    "domain:ibytedtos.com",
    "domain:ibyteimg.com",
    "domain:sgsnssdk.com",
    "domain:isnssdk.com",
    "domain:ipstatp.com",
    "domain:pstatp.com",
    "domain:byteintl.com",
    "domain:bytedance.com",
]

DEFAULT_WARP_DOMAINS = V40_DEFAULT_WARP_DOMAINS + TIKTOK_WARP_DOMAINS


def hash_password(password: str, salt: str = None) -> str:
    if salt is None:
        salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100000)
    return f"{salt}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        salt, hex_dk = stored_hash.split("$", 1)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100000)
        return secrets.compare_digest(dk.hex(), hex_dk)
    except Exception:
        return False


def get_conn():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=30, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


@contextmanager
def db_session():
    conn = get_conn()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db():
    with db_session() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS inbounds (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tag TEXT UNIQUE NOT NULL,
            remark TEXT NOT NULL,
            protocol TEXT NOT NULL,           -- vless, vmess, trojan, shadowsocks
            listen TEXT DEFAULT '0.0.0.0',
            port INTEGER UNIQUE NOT NULL,
            network TEXT DEFAULT 'ws',        -- ws, grpc, tcp, xhttp
            security TEXT DEFAULT 'tls',      -- none, tls, reality
            ws_path TEXT DEFAULT '/',
            ws_host TEXT DEFAULT '',
            grpc_service TEXT DEFAULT 'jnext-grpc',
            sni TEXT DEFAULT '',
            reality_dest TEXT DEFAULT 'www.microsoft.com:443',
            reality_sni TEXT DEFAULT 'www.microsoft.com',
            reality_privkey TEXT DEFAULT '',
            reality_pubkey TEXT DEFAULT '',
            reality_shortid TEXT DEFAULT '',
            ss_method TEXT DEFAULT '2022-blake3-aes-128-gcm',
            ss_server_key TEXT DEFAULT '',
            enable INTEGER DEFAULT 1,
            up INTEGER DEFAULT 0,
            down INTEGER DEFAULT 0,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS clients (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            inbound_id INTEGER NOT NULL,
            email TEXT UNIQUE NOT NULL,
            uuid TEXT NOT NULL,               -- UUID for VLESS/VMess, password for Trojan/SS
            sub_token TEXT UNIQUE NOT NULL,
            flow TEXT DEFAULT '',             -- e.g. xtls-rprx-vision
            limit_gb REAL DEFAULT 0,          -- 0 = unlimited
            up INTEGER DEFAULT 0,
            down INTEGER DEFAULT 0,
            expiry_time INTEGER DEFAULT 0,    -- Unix timestamp ms (0 = never)
            ip_limit INTEGER DEFAULT 0,       -- 0 = unlimited
            enable INTEGER DEFAULT 1,
            note TEXT DEFAULT '',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (inbound_id) REFERENCES inbounds(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS ssh_ports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            port INTEGER UNIQUE NOT NULL,
            mode TEXT NOT NULL,               -- direct, stunnel
            remark TEXT DEFAULT '',
            enable INTEGER DEFAULT 1,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS ssh_users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            max_logins INTEGER DEFAULT 2,
            expiry_date TEXT DEFAULT '',      -- YYYY-MM-DD or empty
            enable INTEGER DEFAULT 1,
            note TEXT DEFAULT '',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS isp_templates (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT UNIQUE NOT NULL,
            address TEXT NOT NULL,            -- e.g. ap.jnext.me or IPv6 CF IP
            host TEXT DEFAULT '',             -- e.g. vpn.jnext.me
            sni TEXT DEFAULT '',              -- e.g. ap.jnext.me
            port_override INTEGER DEFAULT 0,  -- 0 = use inbound port
            fingerprint TEXT DEFAULT 'chrome',
            allow_insecure INTEGER DEFAULT 0,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        """)

        if conn.execute("PRAGMA user_version").fetchone()[0] > 4:
            raise ValueError("Database belongs to a newer panel")
        conn.execute("BEGIN IMMEDIATE")
        for table, additions in {
            "clients": {"auto_block": "INTEGER DEFAULT 0"},
            "ssh_users": {
                "up": "INTEGER DEFAULT 0", "down": "INTEGER DEFAULT 0",
                "limit_gb": "REAL DEFAULT 0", "os_uid": "INTEGER",
                "meter_key": "TEXT DEFAULT ''", "last_up": "INTEGER DEFAULT 0",
                "last_down": "INTEGER DEFAULT 0", "applied": "TEXT DEFAULT ''",
                "usage_token": "TEXT DEFAULT ''"
            }
        }.items():
            fields = {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
            for name, spec in additions.items():
                if name not in fields:
                    conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {spec}")
        for row in conn.execute("SELECT id FROM ssh_users WHERE usage_token = ''"):
            conn.execute("UPDATE ssh_users SET usage_token=? WHERE id=?",
                         (secrets.token_urlsafe(24), row[0]))
        conn.execute("UPDATE ssh_users SET password='' WHERE password <> ''")
        conn.execute("PRAGMA user_version=4")

        defaults = {
            "admin_user": "admin",
            "admin_pass_hash": hash_password(os.environ.get("JNEXT_INITIAL_PASSWORD") or secrets.token_urlsafe(24)),
            "secret_key": secrets.token_hex(32),
            "panel_port": "8888",
            "panel_https_port": "2053",
            "panel_https_enabled": "0",
            "direct_domain": "vpn.jnext.me",
            "cdn_domain": "ap.jnext.me",
            "ssl_cert_path": "/opt/jnext/certs/fullchain.pem",
            "ssl_key_path": "/opt/jnext/certs/privkey.pem",
            "ssl_mode": "self-signed",
            "sub_base_url": "",
            "warp_enabled": "0",
            "warp_port": "40000",
            "warp_domains": json.dumps(DEFAULT_WARP_DOMAINS),
            "direct_ipv4_only": "1",
            "block_quic": "1",
        }
        for k, v in defaults.items():
            conn.execute("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)", (k, v))

        # Auto-upgrade unmodified v4.0 default WARP domains to include TikTok
        existing_wd = conn.execute("SELECT value FROM settings WHERE key = 'warp_domains'").fetchone()
        if existing_wd:
            try:
                cur_list = json.loads(existing_wd["value"])
                if cur_list == V40_DEFAULT_WARP_DOMAINS:
                    conn.execute(
                        "UPDATE settings SET value = ? WHERE key = 'warp_domains'",
                        (json.dumps(DEFAULT_WARP_DOMAINS),),
                    )
            except Exception:
                pass

        cnt = conn.execute("SELECT COUNT(*) FROM ssh_ports").fetchone()[0]
        if cnt == 0:
            conn.execute("INSERT OR IGNORE INTO ssh_ports (port, mode, remark, enable) VALUES (22, 'direct', 'System SSH', 1)")
            conn.execute("INSERT OR IGNORE INTO ssh_ports (port, mode, remark, enable) VALUES (445, 'stunnel', 'Stunnel SSL Default', 1)")

        t_cnt = conn.execute("SELECT COUNT(*) FROM isp_templates").fetchone()[0]
        if t_cnt == 0:
            conn.execute("""
                INSERT OR IGNORE INTO isp_templates (name, address, host, sni, port_override, fingerprint, allow_insecure)
                VALUES
                ('Direct (Grey Cloud)', 'vpn.jnext.me', 'vpn.jnext.me', 'vpn.jnext.me', 0, 'chrome', 0),
                ('Cloudflare CDN (Orange)', 'ap.jnext.me', 'ap.jnext.me', 'ap.jnext.me', 2096, 'chrome', 0),
                ('SL Mobitel/Dialog CDN', 'ap.jnext.me', 'vpn.jnext.me', 'ap.jnext.me', 2096, 'chrome', 1)
            """)


def get_setting(key: str, default: str = "") -> str:
    with db_session() as conn:
        row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else default


def set_setting(key: str, value: str):
    with db_session() as conn:
        conn.execute(
            "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, str(value)),
        )


def get_all_settings() -> dict:
    with db_session() as conn:
        rows = conn.execute("SELECT key, value FROM settings").fetchall()
        return {r["key"]: r["value"] for r in rows}
