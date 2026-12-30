#!/usr/bin/env bash
# Run from a separate checkout on a stock V2 or V3 installation.
set -Eeuo pipefail
umask 077
base=/opt/jnext
app=$base/app
db=$base/data/jnext.db
py=$base/venv/bin/python
svc=jnext-panel
source_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
cd "$source_dir"
[[ $EUID == 0 && -x $py && -s $db && -f $app/panel/main.py ]] || { echo 'Requires root and the standard /opt/jnext layout'; exit 1; }
[[ "$source_dir" != "$app" && "$source_dir" != "$app/"* ]] || { echo 'Use a separate checkout outside /opt/jnext/app'; exit 1; }
[[ -f panel/meter.py && -f panel/warp_manager.py && -f tests/netcheck.py ]] || exit 1
exec 9>/run/jnext-upgrade.lock
flock -n 9 || exit 1
systemctl is-active --quiet "$svc" || { echo 'Start the existing panel first'; exit 1; }
if ! command -v nft >/dev/null || ! command -v ip >/dev/null; then
    apt-get update
    apt-get install -y nftables iproute2
fi
export PYTHONPATH="$source_dir" JNEXT_DB_PATH="$db"
"$py" -c 'import panel.main'
"$py" -m compileall -q panel
unshare --net "$py" tests/netcheck.py
nft list tables >/dev/null
backup=$(mktemp -d "$base/backup-XXXXXXXX")
echo "Backup location: $backup"
cp -a "$app" "$backup/app"
cp -a "$base/certs" "$backup/certs"
cp -a /usr/local/etc/xray/config.json "$backup/config.json"
cp -a /etc/security/limits.d/99-jnext.conf "$backup/" 2>/dev/null || true
mkdir "$backup/stage"
cp -a panel *.sh requirements.txt README.md "$backup/stage/"
backup_db() {
    "$py" - "$db" "$backup/jnext.db" <<'PY'
import sqlite3,sys
with sqlite3.connect(sys.argv[1]) as src,sqlite3.connect(sys.argv[2]) as dst:
    src.backup(dst)
    if dst.execute('PRAGMA integrity_check').fetchone()[0]!='ok':
        raise SystemExit('Database integrity check failed')
PY
}
backup_db
# Rehearse the migration on a separate DB first.
cp "$backup/jnext.db" "$backup/check.db"
JNEXT_DB_PATH="$backup/check.db" "$py" - "$backup/new.json" <<'PY'
from panel.database import init_db, db_session, set_setting
from panel.accounts import identity
from panel.xray_manager import build_xray_config
from panel.warp_manager import is_socks_listening
from panel.plans import cutoff
import json, sys

with db_session() as c:
    had_warp_setting = c.execute("SELECT 1 FROM settings WHERE key='warp_enabled'").fetchone() is not None
init_db()
if not had_warp_setting and is_socks_listening(40000):
    set_setting('warp_enabled', '1')
with db_session() as c:
    for row in c.execute('SELECT * FROM ssh_users'):
        identity(row)
        cutoff(row['expiry_date'])
with open(sys.argv[1], 'w') as f:
    json.dump(build_xray_config(), f)
PY
/usr/local/bin/xray run -test -c "$backup/new.json"
if [[ ${1:-} == --check ]]; then echo 'Preflight passed. No panel switch.'; exit 0; fi
switched=0
recover() {
    trap - ERR
    set +e
    echo "Upgrade interrupted. Restoring previous app. Backup: $backup"
    if [[ $switched == 1 ]]; then
        systemctl stop "$svc"
        if [[ -d $app ]]; then mv "$app" "$backup/failed"; fi
        mv "$backup/original" "$app"
        for suffix in '' -wal -shm; do
            if [[ -f $db$suffix ]]; then mv "$db$suffix" "$backup/failed.db$suffix"; fi
        done
        cp "$backup/jnext.db" "$db"
    fi
    systemctl start "$svc"
    echo 'Verify Xray and Linux account status after any rollback.'
    exit 1
}
trap recover ERR
systemctl stop "$svc"
backup_db
mv "$app" "$backup/original"
switched=1
mv "$backup/stage" "$app"
cd "$app"
export PYTHONPATH="$app"
"$py" - <<'PY'
from panel.database import init_db, db_session, set_setting
from panel.warp_manager import is_socks_listening
from panel.xray_manager import apply_xray_config

with db_session() as c:
    had_warp_setting = c.execute("SELECT 1 FROM settings WHERE key='warp_enabled'").fetchone() is not None
init_db()
if not had_warp_setting and is_socks_listening(40000):
    set_setting('warp_enabled', '1')
ok, msg = apply_xray_config()
print('Xray sync:', ok, msg)
if not ok:
    raise SystemExit(msg)
PY
systemctl start "$svc"
ready=0
for try in {1..25}; do
    if curl -fsS --max-time 2 http://127.0.0.1:8888/login | grep -q 'Panel v4'; then ready=1; break; fi
    sleep 1
done
[[ $ready == 1 ]]
systemctl is-active --quiet "$svc"
trap - ERR
echo "Panel v4 running. Check WARP & Speed tab, SSH meter and status. Backup: $backup"
