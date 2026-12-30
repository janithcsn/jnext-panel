#!/usr/bin/env bash
# JNext Panel v4 — Safe high-throughput VPN network tuning (BBR + FQ + TFO + Buffers).
# Does not flush firewall rules or drop active SSH/VPN links.
set -euo pipefail
[[ $EUID == 0 ]] || { echo 'Run as root'; exit 1; }

modprobe tcp_bbr 2>/dev/null || true

file=/etc/sysctl.d/99-jnext-v4.conf
keys=(
    net.ipv4.tcp_congestion_control
    net.core.default_qdisc
    net.ipv4.tcp_fastopen
    net.ipv4.tcp_mtu_probing
    net.ipv4.tcp_slow_start_after_idle
    net.ipv4.tcp_tw_reuse
    net.core.somaxconn
    net.core.rmem_max
    net.core.wmem_max
    net.ipv4.tcp_rmem
    net.ipv4.tcp_wmem
)

if [[ ! -e "$file.previous" ]]; then
    for key in "${keys[@]}"; do
        if val=$(sysctl -n "$key" 2>/dev/null); then
            echo "$key=$val"
        fi
    done > "$file.previous"
fi

: > "$file"
apply_key() {
    local k="$1" v="$2"
    if sysctl -w "$k=$v" >/dev/null 2>&1; then
        echo "$k = $v" >> "$file"
    fi
}

if grep -qw bbr /proc/sys/net/ipv4/tcp_available_congestion_control 2>/dev/null; then
    apply_key net.core.default_qdisc fq
    apply_key net.ipv4.tcp_congestion_control bbr
else
    echo 'BBR unavailable on this kernel; applying buffer & latency tuning only.'
fi

apply_key net.ipv4.tcp_fastopen 3
apply_key net.ipv4.tcp_mtu_probing 1
apply_key net.ipv4.tcp_slow_start_after_idle 0
apply_key net.ipv4.tcp_tw_reuse 1
apply_key net.core.somaxconn 8192
apply_key net.core.rmem_max 16777216
apply_key net.core.wmem_max 16777216
apply_key net.ipv4.tcp_rmem "4096 87380 16777216"
apply_key net.ipv4.tcp_wmem "4096 65536 16777216"

echo "V4 speed tuning applied (BBR + FQ + TFO + 16MB buffers). Backup: $file.previous"
