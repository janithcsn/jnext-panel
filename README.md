# JNext Panel V3.0

Upgrade for the supplied JNext V2 FastAPI panel on Ubuntu 22.04 or 24.04 with one Uvicorn worker. This is a separate application from upstream 3X-UI. Keep the repository root layout, including the hidden .github directory.

## GitHub සහ VPS upgrade එක

1. VPS snapshot එකක් සහ panel එකේ **Backup DB** copy එකක් ගන්න. V2 database එකේ passwords තියෙන නිසා ඒවා GitHub දාන්න එපා. Screenshot එකේ පෙන්වපු SSH password එක මාරු කරන්න. V2 default admin password එක තවමත් පාවිච්චි කරනවා නම් ඒකත් මාරු කරන්න.
2. ZIP එක extract කරලා ඇතුළේ තියෙන files සහ folders GitHub repo එකේ root එකට upload කරන්න. ZIP එක විතරක් upload කළාට install වෙන්නේ නැහැ. GitHub Actions වල JNext V3 checks බලන්න. පළමුව test VPS එකක upgrade කරන්න.
3. පහත URL එක V2 installer එකේ තිබුණු URL එකයි. Repo එක හෝ branch එක වෙනස් නම් ඒක හරිගස්සන්න. අලුත් terminal එකක run කරන්න. දැනට තියෙන admin SSH connection එකත් open තියාගන්න.

```bash
work=$(mktemp -d)
git clone --depth 1 --branch main https://github.com/janithcsn/jnext-panel.git "$work/repo" &&
cd "$work/repo" &&
sudo bash upgrade.sh --check
```

4. **Preflight passed** කියලා ආවොත් විතරක් ඒ terminal එකේම මේ පියවර කරන්න.

```bash
sudo bash upgrade.sh
sudo systemctl status jnext-panel --no-pager
sudo journalctl -u jnext-panel -n 40 --no-pager
```

5. Panel එක hard refresh කරන්න. SSH & Stunnel තුළ Meter online ද බලන්න. මුලින්ම test account එකකට 0.01 GB දීලා browser download එකක් SSH proxy හරහා යවන්න. Upload, download, quota lock, reset, date edit සහ reconnect බලන්න. Direct SSH සහ Stunnel වෙන වෙනම බලන්න. ගණන් හරි බව තහවුරු කරලා customer plans දාන්න.

## Upgrade details

- The script expects the V2 paths /opt/jnext/app, /opt/jnext/venv, /opt/jnext/data/jnext.db, /opt/jnext/certs, /usr/local/etc/xray/config.json, /usr/local/bin/xray, port 8888 and jnext-panel.service. Run from a separate checkout. It preserves the existing venv, unit, panel address, firewall policy, certificates, SSH ports and Xray installation. It replaces the app directory. Keep custom code or extra files in a separate copy. The active directory is a deployed copy, so use a new clone for future upgrades.
- --check installs missing nftables/iproute2 packages, tests an isolated network namespace, copies private files to a root-only /opt/jnext/backup-* directory, migrates a duplicate database, verifies SSH identities and runs Xray config validation. It leaves the running panel in place. A kernel, container or policy that blocks nftables or network namespaces stops the upgrade. Resolve the error before switching.
- Actual upgrade repeats preflight, stops the panel briefly, snapshots SQLite with the backup API, migrates and checks the v3 login page. A failed switch attempts to restore the old app and database. Verify SSH, Xray and account access separately. Linux account changes, traffic since the snapshot and third-party services are outside this rollback. Keep your VPS snapshot until you have verified everything.
- Each run leaves a private backup. V2 copies can contain plaintext passwords, keys, subscription tokens and Git history. Protect and retire old copies. The new database clears the legacy SSH password column. Linux still authenticates existing users. Plan edits never return a password. Change it from Edit with at least eight characters. Rotate any previously shared credentials.
- Use a trusted HTTPS URL for customers and restrict panel admin access. Upgrades inherit V2 network exposure including any open port 8888. Protect access logs because usage and subscription URLs contain private tokens. The dashboard still uses its V2 CDN assets. The SSH usage page is self-contained.

## Plan controls

Clients → Edit and SSH & Stunnel → Edit offer a date, −7, +7, +30, Never, decimal quotas and a private note. Adjustments apply to the selected date, or today when blank. An exact date is the first blocked day at 00:00 UTC (05:30 Sri Lanka). To include January 31, select February 1. Existing Xray timestamps keep their time unless the date is changed. A date on the create form overrides validity days.

0 GB means unlimited. One displayed GB uses 1,073,741,824 bytes, as in V2. Reset clears usage while keeping manual locks and expiry. Enabling a plan still requires valid dates and remaining data. V2 did not distinguish manual and automatic disables. Review older disabled clients and tick Enabled when renewing them. Changing a note or active plan does not require an Xray restart. Membership changes may restart Xray and interrupt connections.

SSH usage starts on V3. V2 has no historical per-user counters. On each SSH row, Usage link copies a private URL for a read-only usage page refreshing every 30 seconds. Edit → Replace link invalidates the old link. Configure the public HTTPS subscription base URL to route /usage/ and /sub/ to the panel. Anyone with a link can view that user's username, plan and usage. Notes and passwords are excluded.

## Scope of SSH accounting

- Requires normal Linux OpenSSH post-login TCP forwarding with client-owned outgoing sockets on a dedicated host. The meter counts IPv4/IPv6 packets on the forwarded external TCP leg, including IP/TCP overhead and retransmissions. Direct and Stunnel share the same Linux account. Incoming SSH encryption overhead, shell/SFTP, loopback, UDP helpers, reverse forwards and processes owned by another UID are outside the meter. The session display is an estimate. The PAM login limit is system-dependent and may not cap forwarding-only connections.
- The panel owns nftables table inet jnext_ssh. It uses previously unmarked connections and reserves conntrack marks 0x4a000001 through 0x4affffff. Check for conflicting firewall, routing or conntrack policies. If the host uses other marks, bypasses conntrack or runs SSH inside a separate namespace, usage may be incomplete. Never flush the host ruleset. The isolated preflight checks kernel counters with test sockets. Confirm actual SSH traffic on the target server.
- Sampling runs approximately every five seconds. Data can exceed a limit between samples. A panel outage, counter flush or restart can lose unsampled bytes. When the running panel detects a meter error, finite SSH plans pause until recovery. Unlimited accounts retain date and manual-lock enforcement. Review warnings and check that the meter advances before billing. Meter online confirms successful reads, not attribution of every connection.
- Only dedicated nologin accounts with UID at least 1000 are managed. Mismatched users stop preflight. Check getent passwd for a conflicting account before proceeding. Account lock or expiry terminates the dedicated user's processes. Keep admin users separate.

## Performance

V2 already requested BBR. V3 avoids unnecessary Xray restarts, caches brief online scans, limits per-user Xray CLI polling to small installations and uses the recent access log for larger lists. This can make the online display approximate. BBR changes are optional on upgrades. Check the active algorithm and actual route before changing anything.

```bash
sysctl net.ipv4.tcp_congestion_control net.core.default_qdisc
tc qdisc show
```

If supported and needed, run sudo bash performance.sh. This changes host-wide TCP defaults for new connections, does not replace a live network queue, and stores previous values in /etc/sysctl.d/99-jnext-v3.conf.previous. To undo that script, remove only /etc/sysctl.d/99-jnext-v3.conf and run sudo sysctl -p /etc/sysctl.d/99-jnext-v3.conf.previous. Compare the same customer, destination and time period. Throughput depends on route, carrier, CPU and VPS bandwidth.

## Recovery and fresh installs

For trusted same-server database backups use sudo bash /opt/jnext/app/restore.sh /absolute/path/to/backup.db. This replaces the V2 live-upload restore with an offline restore and requires matching Linux account names and SSH port records. It checks integrity, stages a migration, takes an additional database backup and restarts the panel. Passwords and certificates require separate backups. A full VPS snapshot is the most complete recovery option.

Only on an empty dedicated Ubuntu VPS, sudo bash install.sh installs dependencies and Xray, configures SSH/Stunnel, opens service ports in UFW and binds the panel to localhost. Use the printed SSH port-forward command for initial login and configure HTTPS before sharing links. On an existing stock V2 installation the installer delegates to upgrade.sh.

## Testing

Run from the repository root with Python 3.10+ and Node 18+.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt httpx==0.28.1 playwright
python -m unittest discover -s tests -v
node tests/ui.cjs
python -m playwright install chromium
PYTHONPATH=. python tests/browser.py
sudo env PYTHONPATH="$PWD" unshare --net python3 tests/netcheck.py
```

The API tests use temporary SQLite and simulated Linux management and Xray calls. Some simulate failures and log expected warnings. The browser test stubs external assets and drives the panel against the test API. Run the last test only in a new network namespace. GitHub Actions includes these checks. Neither the unit tests nor the isolated kernel check substitutes for an end-to-end SSH and Xray trial.
