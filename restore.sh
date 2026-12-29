#!/usr/bin/env bash
# Same-VPS offline restore. Existing Linux passwords are not part of SQLite.
set -Eeuo pipefail
umask 077
cd /opt/jnext/app
db=/opt/jnext/data/jnext.db
py=/opt/jnext/venv/bin/python
[[ $EUID == 0 && -f ${1:-} && -s $db ]] || { echo 'Use sudo bash restore.sh /absolute/path/to/trusted.db'; exit 1; }
exec 9>/run/jnext-upgrade.lock
flock -n 9 || exit 1
tmp=$(mktemp -d /opt/jnext/restore-XXXXXXXX)
echo "Recovery directory $tmp"
export PYTHONPATH=/opt/jnext/app
JNEXT_DB_PATH="$tmp/new.db" "$py" - "$1" "$db" "$tmp" <<'PY'
import sqlite3,sys,json
from pathlib import Path
from panel.database import init_db,DB_PATH,db_session
from panel.accounts import identity
from panel.xray_manager import build_xray_config
from panel.plans import cutoff
src=sqlite3.connect(Path(sys.argv[1]).resolve().as_uri()+'?mode=ro',uri=True)
if src.execute("PRAGMA integrity_check").fetchone()[0]!='ok': raise SystemExit('Corrupt backup')
tables={r[0] for r in src.execute("select name from sqlite_master where type='table'")}
if not {'clients','ssh_users','settings','inbounds','ssh_ports'}.issubset(tables): raise SystemExit('Unexpected schema')
dst=sqlite3.connect(DB_PATH)
src.backup(dst)
dst.close()
src.close()
init_db()
live=sqlite3.connect(sys.argv[2])
with db_session() as c:
    for sql in ('SELECT username FROM ssh_users','SELECT port,mode,enable FROM ssh_ports'):
        if sorted(map(tuple,c.execute(sql)))!=sorted(live.execute(sql)):
            raise SystemExit('Match OS users and SSH ports before restoring.')
    for r in c.execute('SELECT * FROM ssh_users'):
        identity(r)
        cutoff(r['expiry_date'])
    c.execute("UPDATE ssh_users SET applied=''")
Path(sys.argv[3]+'/xray.json').write_text(json.dumps(build_xray_config()))
PY
/usr/local/bin/xray run -test -c "$tmp/xray.json"
cp /usr/local/etc/xray/config.json "$tmp/previous.json"
systemctl stop jnext-panel
trap 'systemctl start jnext-panel' EXIT
"$py" - "$db" "$tmp/previous.db" "$tmp/new.db" <<'PY'
import sqlite3,sys
live,old,new=map(sqlite3.connect,sys.argv[1:])
live.backup(old)
new.backup(live)
PY
if ! JNEXT_DB_PATH="$db" "$py" -c 'from panel.xray_manager import apply_xray_config; ok,msg=apply_xray_config();print(msg);raise SystemExit(int(not ok))'; then
    "$py" -c 'import sqlite3,sys;sqlite3.connect(sys.argv[1]).backup(sqlite3.connect(sys.argv[2]))' "$tmp/previous.db" "$db"
    exit 1
fi
echo 'Database restored. Check credentials and counters.'
