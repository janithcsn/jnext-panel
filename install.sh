#!/bin/bash
set -euo pipefail

REPO_URL="https://github.com/janithcsn/jnext-panel.git"
INSTALL_DIR="/opt/jnext"
APP_DIR="$INSTALL_DIR/app"
VENV_DIR="$INSTALL_DIR/venv"

if [[ $EUID -ne 0 ]]; then
   echo "Please run as root (use: sudo bash install.sh)"
   exit 1
fi

echo "=================================================="
echo "     Installing JNext Panel v2 (All-in-One)       "
echo "=================================================="

# 1. Enable TCP BBR & Network Speed Optimizations
echo "[1/7] Enabling TCP BBR congestion control..."
cat << 'EOF' > /etc/sysctl.d/99-jnext-bbr.conf
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
net.core.rmem_max=16777216
net.core.wmem_max=16777216
net.ipv4.tcp_fastopen=3
EOF
sysctl --system >/dev/null 2>&1 || true

# 2. Install Dependencies
echo "[2/7] Installing system packages..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y git curl unzip openssl python3 python3-venv python3-pip stunnel4 nginx certbot ufw

# Remove default nginx port 80 site so Certbot standalone works cleanly
rm -f /etc/nginx/sites-enabled/default

# 3. Install Xray-core
echo "[3/7] Installing Xray-core..."
bash -c "$(curl -L https://github.com/XTLS/Xray-install/raw/main/install-release.sh)" @ install
mkdir -p /etc/systemd/system/xray.service.d /var/log/xray "$INSTALL_DIR/certs" "$INSTALL_DIR/data" /var/run/stunnel4 /etc/ssh/sshd_config.d
touch /var/log/xray/access.log /var/log/xray/error.log
chmod 755 /var/log/xray && chmod 644 /var/log/xray/*.log
printf "[Service]\nUser=root\nLimitNOFILE=1048576\n" > /etc/systemd/system/xray.service.d/root.conf

# 4. Clone / Update JNext Panel Repository
echo "[4/7] Downloading JNext Panel v2 from GitHub..."
if [[ -d "$APP_DIR/.git" ]]; then
    git -C "$APP_DIR" fetch --all
    git -C "$APP_DIR" reset --hard origin/main
else
    rm -rf "$APP_DIR"
    git clone "$REPO_URL" "$APP_DIR"
fi

# 5. Setup Python Virtual Environment (Ubuntu 22.04 & 24.04 PEP-668 Safe)
echo "[5/7] Setting up Python virtual environment..."
python3 -m venv "$VENV_DIR"
"$VENV_DIR/bin/pip" install --upgrade pip >/dev/null
"$VENV_DIR/bin/pip" install -r "$APP_DIR/requirements.txt"

# 6. Generate Fallback SSL Cert (Replaced once you use SSL Manager)
echo "[6/7] Initializing SSL, Database, Xray & Stunnel..."
if [[ ! -f "$INSTALL_DIR/certs/fullchain.pem" ]]; then
    openssl req -new -x509 -days 3650 -nodes \
        -out "$INSTALL_DIR/certs/fullchain.pem" \
        -keyout "$INSTALL_DIR/certs/privkey.pem" \
        -subj "/CN=vpn.jnext.me" >/dev/null 2>&1
    chmod 600 "$INSTALL_DIR/certs/privkey.pem"
fi

if [[ -f /etc/default/stunnel4 ]]; then
    sed -i 's/ENABLED=0/ENABLED=1/g' /etc/default/stunnel4
fi

# Bootstrap SQLite DB, Xray base config & Stunnel config
PYTHONPATH="$APP_DIR" "$VENV_DIR/bin/python" -c "
from panel.database import init_db
from panel.xray_manager import apply_xray_config
from panel.ssh_manager import apply_ssh_and_stunnel_ports
init_db()
ok, msg = apply_xray_config()
print('Xray Init:', ok, msg)
ok2, msg2 = apply_ssh_and_stunnel_ports()
print('SSH/Stunnel Init:', ok2, msg2)
"

# 7. Create Systemd Service & Configure UFW Firewall
echo "[7/7] Configuring systemd service & UFW firewall..."
cat << EOF > /etc/systemd/system/jnext-panel.service
[Unit]
Description=JNext Panel v2 — FastAPI VPN Control Center
After=network.target xray.service

[Service]
Type=simple
WorkingDirectory=$APP_DIR
Environment="JNEXT_DB_PATH=$INSTALL_DIR/data/jnext.db"
ExecStart=$VENV_DIR/bin/uvicorn panel.main:app --host 0.0.0.0 --port 8888 --workers 1
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable xray stunnel4 nginx jnext-panel >/dev/null 2>&1 || true
systemctl restart xray stunnel4 nginx jnext-panel

ufw allow 22/tcp >/dev/null 2>&1 || true
ufw allow 80/tcp >/dev/null 2>&1 || true
ufw allow 443/tcp >/dev/null 2>&1 || true
ufw allow 445/tcp >/dev/null 2>&1 || true
ufw allow 2053/tcp >/dev/null 2>&1 || true
ufw allow 8888/tcp >/dev/null 2>&1 || true
ufw --force enable >/dev/null 2>&1 || true

IP=$(curl -4 -s --max-time 5 https://api.ipify.org || hostname -I | awk '{print $1}')

echo ""
echo "=================================================="
echo "   JNext Panel v2 Installed Successfully!         "
echo "=================================================="
echo "  Panel URL : http://$IP:8888"
echo "  Username  : admin"
echo "  Password  : jnext@2026  (Change immediately in Panel Settings!)"
echo "  Next Step : Go to 'SSL Manager' tab to issue Let's Encrypt"
echo "              for vpn.jnext.me or paste Cloudflare Origin Cert."
echo "=================================================="
