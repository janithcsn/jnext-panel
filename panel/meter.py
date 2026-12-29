"""Account the internet leg of direct-tcpip tunnels once, on both IP families."""
import json
import subprocess
import secrets
from pathlib import Path

TABLE = 'inet jnext_ssh'
BOOT = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
PREFIX = 0x4a000000


def nft(*args, script=None):
    p = subprocess.run(['nft', *args], input=script, capture_output=True,
                       text=True, timeout=8)
    if p.returncode:
        raise RuntimeError(p.stderr.strip()[:500] or 'nft failed')
    return p.stdout


def rules(accounts, existing):
    # Keep named counters on edits. Only our two chains are rebuilt.
    lines = [f'add table {TABLE}']
    for hook in ('input', 'output'):
        lines += [f'add chain {TABLE} jn_{hook} {{ type filter hook {hook} priority -5; policy accept; }}',
                  f'flush chain {TABLE} jn_{hook}']
    # Skip unrelated incoming packets and server replies before per-user rules.
    lines += [f'add rule {TABLE} jn_input ct mark 0 return',
              f'add rule {TABLE} jn_output ct direction reply return']
    live = set()
    for ident, uid in sorted(accounts.items()):
        if not 0 < ident <= 0xffffff or uid < 1000:
            raise ValueError('Unsafe billing identity')
        mark = hex(PREFIX + ident)
        for direction in ('up', 'down'):
            name = f'{direction}_{ident}'
            live.add(name)
            if name not in existing:
                lines.append(f'add counter {TABLE} {name}')
        lines += [
            f'add rule {TABLE} jn_output oifname != "lo" meta l4proto tcp ct direction original meta skuid {uid} ct mark 0 ct mark set {mark}',
            f'add rule {TABLE} jn_output ct direction original ct mark {mark} counter name "up_{ident}" return',
            f'add rule {TABLE} jn_input ct direction reply ct mark {mark} counter name "down_{ident}" return',
        ]
    for name in existing.keys() - live:
        if name.startswith(('up_', 'down_', 'gen_')):
            lines.append(f'delete counter {TABLE} {name}')
    if not any(name.startswith('epoch_') for name in existing):
        lines.append(f'add counter {TABLE} epoch_{secrets.token_hex(8)}')
    lines.append(f'add counter {TABLE} gen_{secrets.token_hex(8)}')
    return '\n'.join(lines)+'\n'


def read():
    tables = json.loads(nft('-j','list','tables').strip() or '{}').get('nftables', [])
    if not any(x.get('table',{}).get('name') == 'jnext_ssh' and
               x['table']['family'] == 'inet' for x in tables):
        return {}
    objects = json.loads(nft('-j','list','table','inet','jnext_ssh'))['nftables']
    return {obj['counter']['name']: obj['counter']['bytes']
            for obj in objects if 'counter' in obj}


_cached = None


def sample(accounts):
    global _cached
    counters = read()
    desired = {(d+'_'+str(i)) for i in accounts for d in ('up','down')}
    gen = next((k for k in counters if k.startswith('gen_')), None)
    if _cached != (accounts, gen) or not desired.issubset(counters):
        nft('-f','-',script=rules(accounts, counters))
        counters = read()
        gen = next(k for k in counters if k.startswith('gen_'))
        _cached = (accounts.copy(), gen)
    # Changes to membership retain other users' named counters.
    epoch = next(k for k in counters if k.startswith('epoch_'))
    return {i: (BOOT+epoch, counters[f'up_{i}'], counters[f'down_{i}']) for i in accounts}


def delta(row, sample):
    key, up, down = sample
    def step(value, last):
        return value-last if key == row['meter_key'] and value >= last else value
    return step(up, row['last_up']), step(down, row['last_down'])
