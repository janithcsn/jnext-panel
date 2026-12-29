import tempfile
import os
import re
import shutil
import subprocess
from datetime import datetime
from .database import get_setting, set_setting
from .ssh_manager import sync_stunnel_pem

CERT_DIR = "/opt/jnext/certs"
FULLCHAIN_PATH = f"{CERT_DIR}/fullchain.pem"
PRIVKEY_PATH = f"{CERT_DIR}/privkey.pem"
NGINX_PANEL_CONF = "/etc/nginx/sites-available/jnext-panel"
NGINX_PANEL_LINK = "/etc/nginx/sites-enabled/jnext-panel"


def get_cert_info() -> dict:
    cert_path = get_setting("ssl_cert_path", FULLCHAIN_PATH)
    key_path = get_setting("ssl_key_path", PRIVKEY_PATH)
    mode = get_setting("ssl_mode", "self-signed")

    info = {
        "exists": os.path.exists(cert_path) and os.path.exists(key_path),
        "mode": mode,
        "cert_path": cert_path,
        "key_path": key_path,
        "subject": "Not Configured",
        "issuer": "-",
        "not_after": "-",
        "days_left": 0,
        "sans": [],
        "direct_domain": get_setting("direct_domain", "vpn.jnext.me"),
        "cdn_domain": get_setting("cdn_domain", "ap.jnext.me"),
        "panel_https_enabled": get_setting("panel_https_enabled", "0") == "1",
        "panel_https_port": int(get_setting("panel_https_port", "2053")),
    }
    if not info["exists"]:
        return info

    try:
        r = subprocess.run(
            ["openssl", "x509", "-in", cert_path, "-noout", "-subject", "-issuer", "-enddate", "-ext", "subjectAltName"],
            capture_output=True, text=True, timeout=5
        )
        out = r.stdout
        subj = re.search(r"subject=(.+)", out)
        iss = re.search(r"issuer=(.+)", out)
        end = re.search(r"notAfter=(.+)", out)
        if subj:
            info["subject"] = subj.group(1).strip()
        if iss:
            info["issuer"] = iss.group(1).strip()
        if end:
            end_str = end.group(1).strip()
            info["not_after"] = end_str
            try:
                exp_dt = datetime.strptime(end_str, "%b %d %H:%M:%S %Y %Z")
                info["days_left"] = max(0, (exp_dt - datetime.utcnow()).days)
            except Exception:
                pass
        sans = re.findall(r"DNS:([^,\s]+)", out)
        info["sans"] = sans
    except Exception:
        pass

    return info


def issue_letsencrypt_cert(domain: str, email: str = "") -> tuple[bool, str]:
    """
    Issues a real Let's Encrypt certificate for a DNS-Only (Grey Cloud) domain like vpn.jnext.me.
    Temporarily uses port 80 via certbot standalone (or webroot if nginx is running).
    """
    domain = domain.strip().lower()
    if not re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", domain):
        return False, "Invalid domain format (e.g., vpn.jnext.me)"

    os.makedirs(CERT_DIR, exist_ok=True)
    os.makedirs("/var/www/html", exist_ok=True)
    subprocess.run(["ufw", "allow", "80/tcp"], capture_output=True, timeout=5)

    # Stop nginx momentarily so standalone certbot on port 80 never conflicts
    nginx_was_active = subprocess.run(["systemctl", "is-active", "nginx"], capture_output=True, text=True).stdout.strip() == "active"
    if nginx_was_active:
        subprocess.run(["systemctl", "stop", "nginx"], capture_output=True, timeout=10)

    cmd = [
        "certbot", "certonly", "--standalone",
        "--non-interactive", "--agree-tos",
        "--force-renewal", "-d", domain,
    ]
    if email and "@" in email:
        cmd.extend(["--email", email.strip()])
    else:
        cmd.append("--register-unsafely-without-email")

    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=90)
    finally:
        if nginx_was_active:
            subprocess.run(["systemctl", "start", "nginx"], capture_output=True, timeout=10)

    if r.returncode != 0:
        err = (r.stderr or r.stdout).strip()
        return False, f"Certbot failed (Make sure {domain} is Grey Cloud / DNS-Only pointing to this server IP): {err}"

    le_cert = f"/etc/letsencrypt/live/{domain}/fullchain.pem"
    le_key = f"/etc/letsencrypt/live/{domain}/privkey.pem"
    if not (os.path.exists(le_cert) and os.path.exists(le_key)):
        return False, "Certificate files not found after Certbot run"

    shutil.copy2(le_cert, FULLCHAIN_PATH)
    shutil.copy2(le_key, PRIVKEY_PATH)
    os.chmod(PRIVKEY_PATH, 0o600)

    set_setting("direct_domain", domain)
    set_setting("ssl_cert_path", FULLCHAIN_PATH)
    set_setting("ssl_key_path", PRIVKEY_PATH)
    set_setting("ssl_mode", "letsencrypt")

    _sync_services_after_ssl()
    return True, f"Let's Encrypt SSL issued successfully for {domain}!"


def save_custom_cert(cert_pem: str, key_pem: str, mode: str = "cloudflare-origin") -> tuple[bool, str]:
    """
    Saves a Cloudflare Origin Certificate (covers *.jnext.me + jnext.me for 15 years)
    or any custom PEM certificate/key pair after validating with OpenSSL.
    """
    cert_pem = cert_pem.strip()
    key_pem = key_pem.strip()
    if "BEGIN CERTIFICATE" not in cert_pem or "BEGIN" not in key_pem or "PRIVATE KEY" not in key_pem:
        return False, "Invalid PEM format. Make sure both Certificate and Private Key include BEGIN/END headers."

    os.makedirs(CERT_DIR, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=CERT_DIR) as folder:
        tmp_cert = os.path.join(folder,'cert.pem')
        tmp_key = os.path.join(folder,'key.pem')
        with open(tmp_cert, "w") as f:
            f.write(cert_pem + "\n")
        with open(tmp_key, "w") as f:
            f.write(key_pem + "\n")
    
        # Validate certificate format
        chk = subprocess.run(["openssl", "x509", "-in", tmp_cert, "-noout"], capture_output=True, text=True, timeout=5)
        if chk.returncode != 0:
            return False, f"Invalid Certificate PEM: {chk.stderr.strip()}"
    
        # Validate private key format
        kchk = subprocess.run(["openssl", "pkey", "-in", tmp_key, "-noout"], capture_output=True, text=True, timeout=5)
        if kchk.returncode != 0:
            return False, f"Invalid Private Key PEM: {kchk.stderr.strip()}"
    
        import ssl
        try:
            ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(tmp_cert,tmp_key,password='')
        except (ssl.SSLError,OSError):
            return False, "Certificate and private key must match"
        os.chmod(tmp_key,0o600)
        shutil.copy2(tmp_cert, FULLCHAIN_PATH)
        shutil.copy2(tmp_key, PRIVKEY_PATH)
        os.chmod(PRIVKEY_PATH, 0o600)
    
    set_setting("ssl_cert_path", FULLCHAIN_PATH)
    set_setting("ssl_key_path", PRIVKEY_PATH)
    set_setting("ssl_mode", mode)

    _sync_services_after_ssl()
    return True, "SSL Certificate saved and synced to Xray, Stunnel, and Panel HTTPS!"


def configure_panel_nginx_https(enable: bool, https_port: int = 2053) -> tuple[bool, str]:
    panel_port = int(get_setting("panel_port", "8888"))
    domain = get_setting("direct_domain", "_") or "_"
    cert_path = get_setting("ssl_cert_path", FULLCHAIN_PATH)
    key_path = get_setting("ssl_key_path", PRIVKEY_PATH)

    if enable:
        if not (os.path.exists(cert_path) and os.path.exists(key_path)):
            return False, "SSL certificate missing. Issue Let's Encrypt or save Cloudflare Origin Cert first."

        nginx_conf = f"""server {{
    listen {https_port} ssl http2;
    listen [::]:{https_port} ssl http2;
    server_name {domain} _;

    ssl_certificate {cert_path};
    ssl_certificate_key {key_path};
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers on;

    location / {{
        proxy_pass http://127.0.0.1:{panel_port};
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }}
}}
"""
        os.makedirs("/etc/nginx/sites-available", exist_ok=True)
        os.makedirs("/etc/nginx/sites-enabled", exist_ok=True)
        with open(NGINX_PANEL_CONF, "w") as f:
            f.write(nginx_conf)
        if not os.path.exists(NGINX_PANEL_LINK):
            os.symlink(NGINX_PANEL_CONF, NGINX_PANEL_LINK)

        test = subprocess.run(["nginx", "-t"], capture_output=True, text=True, timeout=5)
        if test.returncode != 0:
            return False, f"Nginx test failed: {test.stderr.strip()}"

        subprocess.run(["ufw", "allow", f"{https_port}/tcp"], capture_output=True, timeout=5)
        subprocess.run(["systemctl", "restart", "nginx"], capture_output=True, timeout=10)
        set_setting("panel_https_enabled", "1")
        set_setting("panel_https_port", str(https_port))
        return True, f"Panel HTTPS enabled on port {https_port}"
    else:
        if os.path.exists(NGINX_PANEL_LINK):
            os.remove(NGINX_PANEL_LINK)
        subprocess.run(["systemctl", "reload", "nginx"], capture_output=True, timeout=5)
        set_setting("panel_https_enabled", "0")
        return True, "Panel HTTPS disabled (HTTP still accessible)"


def _sync_services_after_ssl():
    sync_stunnel_pem()
    subprocess.run(["systemctl", "restart", "stunnel4"], capture_output=True, timeout=10)
    subprocess.run(["systemctl", "restart", "xray"], capture_output=True, timeout=10)
    if get_setting("panel_https_enabled", "0") == "1":
        configure_panel_nginx_https(True, int(get_setting("panel_https_port", "2053")))
