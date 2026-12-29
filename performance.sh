#!/usr/bin/env bash
# Applies only BBR and a fair-queue default when supported. No link or firewall resets.
set -euo pipefail
[[ $EUID == 0 ]] || { echo 'Run as root'; exit 1; }
modprobe tcp_bbr 2>/dev/null || true
if ! grep -qw bbr /proc/sys/net/ipv4/tcp_available_congestion_control; then
    echo 'BBR unavailable. Leaving TCP settings unchanged.'
    exit 0
fi
file=/etc/sysctl.d/99-jnext-v3.conf
if [[ ! -e "$file.previous" ]]; then
    for key in net.ipv4.tcp_congestion_control net.core.default_qdisc; do
        if val=$(sysctl -n "$key" 2>/dev/null); then echo "$key=$val"; fi
    done > "$file.previous"
fi
sysctl -w net.ipv4.tcp_congestion_control=bbr
echo 'net.ipv4.tcp_congestion_control=bbr' > "$file"
if sysctl -w net.core.default_qdisc=fq; then echo 'net.core.default_qdisc=fq' >> "$file"; fi
echo "Check new TCP connections. Previous settings in $file.previous"
