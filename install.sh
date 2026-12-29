#!/bin/bash
set -euo pipefail
umask 077

REPO_URL="https://github.com/janithcsn/jnext-panel.git"
INSTALL_DIR="/opt/jnext"
APP_DIR="$INSTALL_DIR/app"
VENV_DIR="$INSTALL_DIR/venv"

if [[ $EUID -ne 0 ]]; then
   echo "Please run as root (use: sudo bash install.sh)"
   exit 1
fi

source_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
if [[ ! -f "$source_dir/panel/meter.py" ]]; then
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    git clone --depth 1 "$REPO_URL" "$tmp/repo"
    [[ -f "$tmp/repo/panel/meter.py" ]] || { echo 'Publish V3 to GitHub first'; exit 1; }
    bash "$tmp/repo/install.sh"
    exit
fi
cd "$source_dir"
if [[ -f "$INSTALL_DIR/data/jnext.db" ]]; then
    exec bash "$source_dir/upgrade.sh"
fi
[[ ! -e "$APP_DIR" ]] || { echo 'Existing app found without database. Inspect before installing.'; exit 1; }
echo "Installing JNext Panel v3"
# 2. Install Dependencies
echo "[2/7] Installing system packages..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y git curl unzip openssl python3 python3-venv python3-pip stunnel4 nginx certbot ufw nftables iproute2 openssh-server

PYTHONPATH="$source_dir" unshare --net python3 tests/netcheck.py
bash performance.sh
# 3. Install Xray-core
echo "[3/7] Installing Xray-core..."
if [[ ! -x /usr/local/bin/xray ]]; then
    curl -fsSL https://github.com/XTLS/Xray-install/raw/main/install-release.sh -o "$INSTALL_DIR-xray.sh"
    bash "$INSTALL_DIR-xray.sh" install
    rm "$INSTALL_DIR-xray.sh"
fi
mkdir -p /etc/systemd/system/xray.service.d /var/log/xray "$INSTALL_DIR/certs" "$INSTALL_DIR/data" /var/run/stunnel4 /etc/ssh/sshd_config.d
touch /var/log/xray/access.log /var/log/xray/error.log
chmod 755 /var/log/xray && chmod 644 /var/log/xray/*.log
printf "[Service]\nUser=root\nLimitNOFILE=1048576\n" > /etc/systemd/system/xray.service.d/root.conf

mkdir -p "$APP_DIR"
cp -a panel *.sh requirements.txt README.md "$APP_DIR/"
export JNEXT_INITIAL_PASSWORD=$(openssl rand -hex 16)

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
if not (ok and ok2): raise SystemExit(1)
"

# 7. Create Systemd Service & Configure UFW Firewall
echo "[7/7] Configuring systemd service & UFW firewall..."
cat << EOF > /etc/systemd/system/jnext-panel.service
[Unit]
Description=JNext Panel v3 — FastAPI VPN Control Center
After=network.target xray.service

[Service]
Type=simple
WorkingDirectory=$APP_DIR
Environment="JNEXT_DB_PATH=$INSTALL_DIR/data/jnext.db"
ExecStart=$VENV_DIR/bin/uvicorn panel.main:app --host 127.0.0.1 --port 8888 --workers 1 --no-access-log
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



IP=$(curl -4 -s --max-time 5 https://api.ipify.org || hostname -I | awk '{print $1}')

echo ""
echo "=================================================="
echo "   JNext Panel v3 Installed Successfully!         "
echo "=================================================="
echo "  Panel URL : http://127.0.0.1:8888 (forward with ssh -L 8888:127.0.0.1:8888 root@$IP)"
echo "  Username  : admin"
echo "  Password  : $JNEXT_INITIAL_PASSWORD  (Change after login)"
echo "  Next Step : Go to 'SSL Manager' tab to issue Let's Encrypt"
echo "              for vpn.jnext.me or paste Cloudflare Origin Cert."
echo "=================================================="
