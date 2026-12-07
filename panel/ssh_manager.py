import os
import re
import subprocess
from .database import db_session, get_setting

SSHD_PORTS_CONF = "/etc/ssh/sshd_config.d/99-jnext-ports.conf"
STUNNEL_CONF = "/etc/stunnel/stunnel.conf"
STUNNEL_PEM = "/etc/stunnel/stunnel.pem"
LIMITS_CONF = "/etc/security/limits.d/99-jnext.conf"


def sync_stunnel_pem():
    """Combines active SSL cert + key into /etc/stunnel/stunnel.pem for Stunnel4."""
    cert_path = get_setting("ssl_cert_path", "/opt/jnext/certs/fullchain.pem")
    key_path = get_setting("ssl_key_path", "/opt/jnext/certs/privkey.pem")
    if os.path.exists(cert_path) and os.path.exists(key_path):
        os.makedirs("/etc/stunnel", exist_ok=True)
        with open(cert_path, "r") as cf, open(key_path, "r") as kf:
            combined = cf.read().strip() + "\n" + kf.read().strip() + "\n"
        with open(STUNNEL_PEM, "w") as out:
            out.write(combined)
        os.chmod(STUNNEL_PEM, 0o600)


def apply_ssh_and_stunnel_ports() -> tuple[bool, str]:
    """
    Dynamically configures ANY custom Direct SSH ports and Stunnel SSL ports,
    opens them in UFW, and reloads sshd & stunnel4 safely.
    """
    with db_session() as conn:
        rows = conn.execute("SELECT * FROM ssh_ports WHERE enable = 1 ORDER BY port ASC").fetchall()

    direct_ports = [int(r["port"]) for r in rows if r["mode"] == "direct"]
    stunnel_ports = [int(r["port"]) for r in rows if r["mode"] == "stunnel"]

    # Always keep port 22 in direct_ports so admin never gets locked out of PuTTY
    if 22 not in direct_ports:
        direct_ports.insert(0, 22)

    # 1. Configure SSHD direct ports
    os.makedirs(os.path.dirname(SSHD_PORTS_CONF), exist_ok=True)
    sshd_lines = [
        "# Managed by JNext Panel v2",
        "ClientAliveInterval 30",
        "ClientAliveCountMax 3",
        "PasswordAuthentication yes",
    ]
    for p in sorted(set(direct_ports)):
        sshd_lines.append(f"Port {p}")
        subprocess.run(["ufw", "allow", f"{p}/tcp"], capture_output=True, timeout=5)

    with open(SSHD_PORTS_CONF, "w") as f:
        f.write("\n".join(sshd_lines) + "\n")

    # Validate sshd config before reload
    chk = subprocess.run(["sshd", "-t"], capture_output=True, text=True, timeout=5)
    if chk.returncode != 0:
        return False, f"SSHD config error: {chk.stderr.strip()}"
    subprocess.run(["systemctl", "reload", "ssh"], capture_output=True, timeout=5)
    subprocess.run(["systemctl", "reload", "sshd"], capture_output=True, timeout=5)

    # 2. Configure Stunnel4 dynamic SSL ports
    sync_stunnel_pem()
    os.makedirs("/etc/stunnel", exist_ok=True)
    os.makedirs("/var/run/stunnel4", exist_ok=True)

    stunnel_lines = [
        "# Managed by JNext Panel v2",
        "pid = /var/run/stunnel4/stunnel.pid",
        f"cert = {STUNNEL_PEM}",
        "client = no",
        "socket = a:SO_REUSEADDR=1",
        "socket = l:TCP_NODELAY=1",
        "socket = r:TCP_NODELAY=1",
        "",
    ]
    for p in sorted(set(stunnel_ports)):
        stunnel_lines.extend([
            f"[ssh_ssl_{p}]",
            f"accept = 0.0.0.0:{p}",
            "connect = 127.0.0.1:22",
            "",
        ])
        subprocess.run(["ufw", "allow", f"{p}/tcp"], capture_output=True, timeout=5)

    with open(STUNNEL_CONF, "w") as f:
        f.write("\n".join(stunnel_lines))

    if stunnel_ports:
        r = subprocess.run(["systemctl", "restart", "stunnel4"], capture_output=True, text=True, timeout=10)
        if r.returncode != 0:
            return False, f"Stunnel restart failed: {r.stderr.strip()}"
    else:
        subprocess.run(["systemctl", "stop", "stunnel4"], capture_output=True, timeout=5)

    return True, "SSH & Stunnel ports applied successfully"


def sync_ssh_limits():
    with db_session() as conn:
        users = conn.execute("SELECT username, max_logins FROM ssh_users WHERE enable = 1").fetchall()
    os.makedirs(os.path.dirname(LIMITS_CONF), exist_ok=True)
    lines = ["# Managed by JNext Panel v2"]
    for u in users:
        if u["max_logins"] > 0:
            lines.append(f"{u['username']} hard maxlogins {int(u['max_logins'])}")
    with open(LIMITS_CONF, "w") as f:
        f.write("\n".join(lines) + "\n")


def create_system_ssh_user(username: str, password: str, expiry_date: str = "") -> tuple[bool, str]:
    if not re.match(r"^[a-zA-Z0-9_-]{3,24}$", username):
        return False, "Username must be 3-24 characters (letters, numbers, _, -)"
    if username in ("root", "ubuntu", "admin", "www-data", "nobody", "daemon"):
        return False, "Reserved system username cannot be used"

    # Create nologin user (safe for SSH tunneling without shell access)
    check = subprocess.run(["id", username], capture_output=True)
    if check.returncode != 0:
        r = subprocess.run(
            ["useradd", "-M", "-s", "/usr/sbin/nologin", username],
            capture_output=True, text=True, timeout=5
        )
        if r.returncode != 0:
            return False, f"useradd failed: {r.stderr.strip()}"

    # Set password
    p = subprocess.run(
        ["chpasswd"], input=f"{username}:{password}\n", text=True, capture_output=True, timeout=5
    )
    if p.returncode != 0:
        return False, f"chpasswd failed: {p.stderr.strip()}"

    # Set expiry date if given (YYYY-MM-DD)
    if expiry_date and re.match(r"^\d{4}-\d{2}-\d{2}$", expiry_date):
        subprocess.run(["chage", "-E", expiry_date, username], capture_output=True, timeout=5)
    else:
        subprocess.run(["chage", "-E", "-1", username], capture_output=True, timeout=5)

    subprocess.run(["usermod", "-U", username], capture_output=True, timeout=5)
    sync_ssh_limits()
    return True, f"SSH user '{username}' created"


def toggle_system_ssh_user(username: str, enable: bool):
    flag = "-U" if enable else "-L"
    subprocess.run(["usermod", flag, username], capture_output=True, timeout=5)
    if not enable:
        kick_ssh_user(username)


def delete_system_ssh_user(username: str):
    kick_ssh_user(username)
    subprocess.run(["userdel", "-f", username], capture_output=True, timeout=5)
    sync_ssh_limits()


def kick_ssh_user(username: str):
    subprocess.run(["pkill", "-u", username], capture_output=True, timeout=5)


def get_online_ssh_sessions() -> dict:
    """Returns active SSH sessions per username: {username: count}."""
    sessions = {}
    try:
        # Match sshd child processes like: sshd: username@notty or sshd: username@pts/0
        r = subprocess.run(["ps", "-eo", "user,args"], capture_output=True, text=True, timeout=3)
        for line in r.stdout.splitlines():
            m = re.search(r"sshd:\s+([a-zA-Z0-9_-]+)@", line)
            if m:
                uname = m.group(1)
                sessions[uname] = sessions.get(uname, 0) + 1
    except Exception:
        pass
    return sessions
