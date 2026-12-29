"""Single-worker SSH billing and account lifecycle."""
import logging
import pwd
import re
import secrets
import subprocess
import threading
import time
from fastapi import HTTPException
from . import meter
from .database import db_session
from .plans import status
from .ssh_manager import sync_ssh_limits

lock = threading.RLock()
health = {'ok': False, 'message': 'Waiting for first sample', 'updated': 0}
errors = {}


def run(*cmd, stdin=None, codes=(0,)):
    result = subprocess.run(list(cmd), input=stdin, text=True, capture_output=True, timeout=8)
    if result.returncode not in codes:
        raise RuntimeError(f'{cmd[0]} failed: {result.stderr.strip()[:250]}')


def identity(row):
    name = row['username']
    if not re.fullmatch(r'[a-zA-Z0-9_][a-zA-Z0-9_-]{2,23}', name):
        raise ValueError('Invalid SSH username')
    try:
        account = pwd.getpwnam(name)
    except KeyError:
        raise ValueError('Linux user missing')
    if (account.pw_uid < 1000 or account.pw_uid == 65534 or
            account.pw_shell not in ('/usr/sbin/nologin','/sbin/nologin') or
            row['os_uid'] not in (None,account.pw_uid) or
            pwd.getpwuid(account.pw_uid).pw_name != name):
        raise ValueError('Unmanaged Linux account or changed UID')
    return account.pw_uid


def kick(row):
    run('pkill','-KILL','-u',str(identity(row)),codes=(0,1))


def access(row):
    state = status(row)
    if state == 'Active' and row['limit_gb'] and not health['ok']:
        return 'Meter paused'
    return state


def enforce(row, force=False):
    active = access(row) == 'Active'
    expiry = (row['expiry_date'] or '-1') if active else '1'
    target = ('open:' if active else 'blocked:') + expiry
    if not force and row['applied'] == target:
        return
    identity(row)
    run('usermod', '-U' if active else '-L', '-e', expiry, row['username'])
    if not active:
        kick(row)
    with db_session() as c:
        c.execute('UPDATE ssh_users SET applied=? WHERE id=?', (target,row['id']))


def collect(force=False):
    with lock:
        with db_session() as c:
            users = [dict(r) for r in c.execute('SELECT * FROM ssh_users')]
        ids = {}
        errors.clear()
        for row in users:
            i = row['id']
            try:
                ids[i] = identity(row)
            except ValueError as exc:
                errors[i] = str(exc)
        try:
            samples = meter.sample(ids)
            health.update(ok=True, message='Meter online', updated=int(time.time()))
        except Exception as exc:
            samples = {}
            if health['message'] != str(exc):
                logging.warning('SSH accounting unavailable: %s', exc)
            health.update(ok=False, message=str(exc))
        with db_session() as c:
            for row in users:
                i = row['id']
                if i not in ids:
                    continue
                if row['os_uid'] is None:
                    c.execute('UPDATE ssh_users SET os_uid=? WHERE id=?',(ids[i],i))
                    row['os_uid'] = ids[i]
                if i in samples:
                    up, down = meter.delta(row, samples[i])
                    if up or down or row['meter_key'] != samples[i][0]:
                        c.execute('''UPDATE ssh_users SET up=up+?,down=down+?,
                                   meter_key=?,last_up=?,last_down=? WHERE id=?''',
                                  (up,down,*samples[i],i))
                        row['up'] += up
                        row['down'] += down
        for row in users:
            if row['id'] in ids:
                try:
                    enforce(row,force)
                except Exception as exc:
                    errors[row['id']] = str(exc)
                    logging.error('SSH policy for %s: %s',row['username'],exc)


def password(name, value):
    run('chpasswd', stdin=f'{name}:{value}\n')


def get(uid):
    with db_session() as c:
        row = c.execute('SELECT * FROM ssh_users WHERE id=?',(uid,)).fetchone()
    if not row:
        raise HTTPException(404,'SSH user not found')
    return dict(row)


def require_meter():
    if not health['ok']:
        raise HTTPException(503, 'SSH meter unavailable. Check nftables before assigning a quota.')


def create(body):
    name = body.username
    with lock:
        with db_session() as c:
            if c.execute('SELECT 1 FROM ssh_users WHERE username=?',(name,)).fetchone():
                raise HTTPException(409,'SSH user already exists')
        try:
            pwd.getpwnam(name)
        except KeyError:
            pass
        else:
            raise HTTPException(409,'Linux username already in use')
        if body.limit_gb:
            collect()
            require_meter()
        run('useradd','-M','-s','/usr/sbin/nologin','-e','1',name)
        try:
            os_uid = identity({'username':name,'os_uid':None})
            password(name,body.password)
            with db_session() as c:
                uid = c.execute("""INSERT INTO ssh_users
                    (username,password,max_logins,expiry_date,enable,note,limit_gb,os_uid,usage_token)
                    VALUES (?,'',?,?,?,?,?,?,?)""",
                    (name,body.max_logins or 2,body.expiry_date or '',body.enable is not False,
                     body.note or '',body.limit_gb or 0,os_uid,secrets.token_urlsafe(24))).lastrowid
        except Exception:
            run('userdel',name)
            raise
        sync_ssh_limits()
        collect()
        if uid in errors:
            raise HTTPException(503,'Account saved, policy pending: '+errors[uid])
        return {'ok':True,'id':uid,'message':'SSH account created'}


def change(uid, action, body=None):
    with lock:
        row = get(uid)
        identity(row)
        if action == 'kick':
            kick(row)
            return {'ok':True,'message':'SSH sessions disconnected'}
        collect()
        row = get(uid)
        if action == 'delete':
            run('usermod','-L','-e','1',row['username'])
            with db_session() as c:
                c.execute("UPDATE ssh_users SET applied='' WHERE id=?",(uid,))
            kick(row)
            run('userdel',row['username'])
            with db_session() as c:
                c.execute('DELETE FROM ssh_users WHERE id=?',(uid,))
            sync_ssh_limits()
            collect()
            return {'ok':True,'message':'SSH account deleted'}
        patch = body.model_dump(exclude_none=True) if body else {}
        new_password = patch.pop('password',None)
        if patch.get('limit_gb') and patch.get('limit_gb') != row['limit_gb']:
            require_meter()
        if action == 'toggle':
            patch['enable'] = not row['enable']
        if action == 'reset':
            require_meter()
            patch.update(up=0,down=0)
        if action == 'rotate':
            patch['usage_token'] = secrets.token_urlsafe(24)
        if patch:
            with db_session() as c:
                c.execute('UPDATE ssh_users SET '+','.join(k+'=?' for k in patch)+' WHERE id=?',
                          (*patch.values(),uid))
        updated = get(uid)
        try:
            if patch.keys() & {'max_logins','enable'}:
                sync_ssh_limits()
            if new_password:
                password(row['username'],new_password)
            enforce(updated,force=bool(new_password))
            errors.pop(uid,None)
        except Exception as exc:
            errors[uid] = str(exc)
            with db_session() as c:
                c.execute("UPDATE ssh_users SET applied='' WHERE id=?",(uid,))
            raise HTTPException(503,'Policy saved. Verify password and Linux status: '+str(exc))
        return {'ok':True,'message':'SSH account updated','enable':bool(updated['enable'])}
