"""Cloudflare WARP proxy-mode manager and kernel speed tuning helpers."""
import json
import re
import shutil
import socket
import subprocess
from pathlib import Path
from .database import DEFAULT_WARP_DOMAINS, TIKTOK_WARP_DOMAINS, get_setting, set_setting

DOMAIN_RULE_RE = re.compile(
    r"^(?:(?:domain|full|regexp|geosite):)?[a-zA-Z0-9._:/-]+$"
)


def parse_warp_domains(raw) -> list[str]:
    """Parses WARP routing domains from JSON string, newline/comma text, or list."""
    if isinstance(raw, list):
        items = raw
    else:
        text = str(raw or "").strip()
        if not text:
            return []
        try:
            loaded = json.loads(text)
            items = loaded if isinstance(loaded, list) else [str(loaded)]
        except Exception:
            items = re.split(r"[\r\n,]+", text)

    cleaned = []
    seen = set()
    for item in items:
        s = str(item or "").strip()
        if not s or s.startswith("#"):
            continue
        if ":" not in s:
            s = f"domain:{s}"
        if not DOMAIN_RULE_RE.match(s):
            raise ValueError(f"Invalid domain rule: {s}")
        if s not in seen:
            seen.add(s)
            cleaned.append(s)
    return cleaned


def get_warp_config() -> dict:
    try:
        port = int(get_setting("warp_port", "40000") or "40000")
    except ValueError:
        port = 40000
    if not (1024 <= port <= 65535):
        port = 40000
    try:
        domains = parse_warp_domains(get_setting("warp_domains", json.dumps(DEFAULT_WARP_DOMAINS)))
    except ValueError:
        domains = list(DEFAULT_WARP_DOMAINS)
    return {
        "enabled": get_setting("warp_enabled", "0") == "1",
        "port": port,
        "domains": domains,
        "direct_ipv4_only": get_setting("direct_ipv4_only", "1") == "1",
        "block_quic": get_setting("block_quic", "1") == "1",
    }


def is_socks_listening(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", int(port)), timeout=1.0):
            return True
    except OSError:
        return False


def _trace_warp(port: int) -> dict:
    result = {"warp": "off", "ip": "", "loc": "", "colo": ""}
    if not is_socks_listening(port):
        return result
    try:
        r = subprocess.run(
            [
                "curl", "-s", "--max-time", "4",
                "-x", f"socks5h://127.0.0.1:{int(port)}",
                "https://www.cloudflare.com/cdn-cgi/trace",
            ],
            capture_output=True, text=True, timeout=6
        )
        if r.returncode == 0 and r.stdout:
            for line in r.stdout.splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    if k in result:
                        result[k] = v.strip()
    except Exception:
        pass
    return result


def get_warp_status(check_trace: bool = True) -> dict:
    cfg = get_warp_config()
    cli_path = shutil.which("warp-cli") or ""
    installed = bool(cli_path)
    service_active = False
    if installed:
        try:
            r = subprocess.run(["systemctl", "is-active", "warp-svc"], capture_output=True, text=True, timeout=3)
            service_active = r.stdout.strip() == "active"
        except Exception:
            pass

    listening = is_socks_listening(cfg["port"])
    trace = _trace_warp(cfg["port"]) if (check_trace and listening) else {"warp": "off", "ip": "", "loc": "", "colo": ""}
    healthy = listening and trace["warp"] in ("on", "plus")

    return {
        **cfg,
        "installed": installed,
        "service_active": service_active,
        "listening": listening,
        "healthy": healthy,
        "warp_state": trace["warp"],
        "exit_ip": trace["ip"],
        "location": trace["loc"],
        "colo": trace["colo"],
        "default_domains": list(DEFAULT_WARP_DOMAINS),
        "tiktok_domains": list(TIKTOK_WARP_DOMAINS),
    }


def _run_warp_cli(*args, timeout: int = 20) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["warp-cli", "--accept-tos", *args],
        capture_output=True, text=True, timeout=timeout
    )


def install_or_repair_warp(port: int = 40000) -> tuple[bool, str]:
    """Installs Cloudflare WARP if missing, configures safe Proxy Mode (never full VPN), and connects."""
    port = int(port)
    if not (1024 <= port <= 65535):
        return False, "WARP port must be between 1024 and 65535"

    if not shutil.which("warp-cli"):
        script = (
            "set -euo pipefail\n"
            "export DEBIAN_FRONTEND=noninteractive\n"
            "apt-get update -y\n"
            "apt-get install -y curl gpg lsb-release ca-certificates\n"
            'codename=$(lsb_release -cs 2>/dev/null || (. /etc/os-release && echo "${VERSION_CODENAME:-jammy}"))\n'
            "curl -fsSL https://pkg.cloudflareclient.com/pubkey.gpg | gpg --yes --dearmor --output /usr/share/keyrings/cloudflare-warp-archive-keyring.gpg\n"
            'echo "deb [signed-by=/usr/share/keyrings/cloudflare-warp-archive-keyring.gpg] https://pkg.cloudflareclient.com/ ${codename} main" > /etc/apt/sources.list.d/cloudflare-warp.list\n'
            "apt-get update -y\n"
            "apt-get install -y cloudflare-warp\n"
            "systemctl enable --now warp-svc\n"
        )
        r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=180)
        if r.returncode != 0:
            err = (r.stderr or r.stdout).strip()[-400:]
            return False, f"WARP package install failed: {err}"

    subprocess.run(["systemctl", "enable", "--now", "warp-svc"], capture_output=True, timeout=15)

    reg_chk = _run_warp_cli("registration", "show", timeout=10)
    if reg_chk.returncode != 0:
        reg = _run_warp_cli("registration", "new", timeout=25)
        if reg.returncode != 0:
            _run_warp_cli("register", timeout=25)

    # ALWAYS set proxy mode BEFORE connect so SSH/PuTTY is never disconnected!
    mode_r = _run_warp_cli("mode", "proxy", timeout=15)
    if mode_r.returncode != 0:
        mode_r = _run_warp_cli("set-mode", "proxy", timeout=15)
    if mode_r.returncode != 0:
        return False, f"Refused to connect: failed to enforce proxy mode ({mode_r.stderr.strip()[:200]})"

    port_r = _run_warp_cli("proxy", "port", str(port), timeout=15)
    if port_r.returncode != 0:
        _run_warp_cli("set-proxy-port", str(port), timeout=15)

    conn_r = _run_warp_cli("connect", timeout=20)
    if conn_r.returncode != 0:
        return False, f"WARP connect failed: {(conn_r.stderr or conn_r.stdout).strip()[:250]}"

    set_setting("warp_port", str(port))
    trace = _trace_warp(port)
    if trace["warp"] in ("on", "plus"):
        return True, f"WARP Proxy online on 127.0.0.1:{port} (warp={trace['warp']}, loc={trace['loc'] or 'CF'})"
    return True, f"WARP configured in proxy mode on 127.0.0.1:{port}. Wait 3 seconds and refresh status."


def reconnect_warp() -> tuple[bool, str]:
    if not shutil.which("warp-cli"):
        return False, "Cloudflare WARP is not installed on this server yet."
    cfg = get_warp_config()
    _run_warp_cli("disconnect", timeout=15)
    mode_r = _run_warp_cli("mode", "proxy", timeout=15)
    if mode_r.returncode != 0:
        mode_r = _run_warp_cli("set-mode", "proxy", timeout=15)
    if mode_r.returncode != 0:
        return False, "Could not verify proxy mode; reconnect aborted to protect SSH."
    r = _run_warp_cli("connect", timeout=20)
    if r.returncode != 0:
        return False, f"WARP reconnect failed: {(r.stderr or r.stdout).strip()[:200]}"
    trace = _trace_warp(cfg["port"])
    return True, f"WARP reconnected (warp={trace['warp']}, IP={trace['ip'] or 'pending'}, loc={trace['loc'] or '-'})"


def get_network_tuning_info() -> dict:
    def read_sysctl(path: str, default: str = "") -> str:
        try:
            return Path(path).read_text().strip()
        except Exception:
            return default

    cc = read_sysctl("/proc/sys/net/ipv4/tcp_congestion_control", "unknown")
    qdisc = read_sysctl("/proc/sys/net/core/default_qdisc", "unknown")
    tfo = read_sysctl("/proc/sys/net/ipv4/tcp_fastopen", "0")
    mtu_probe = read_sysctl("/proc/sys/net/ipv4/tcp_mtu_probing", "0")
    slow_start = read_sysctl("/proc/sys/net/ipv4/tcp_slow_start_after_idle", "1")
    rmem_max = read_sysctl("/proc/sys/net/core/rmem_max", "0")
    return {
        "congestion_control": cc,
        "bbr_enabled": cc.lower() == "bbr",
        "default_qdisc": qdisc,
        "tcp_fastopen": tfo,
        "tcp_mtu_probing": mtu_probe,
        "slow_start_after_idle": slow_start,
        "rmem_max": int(rmem_max) if rmem_max.isdigit() else 0,
    }


def apply_performance_tuning() -> tuple[bool, str]:
    script_path = Path(__file__).resolve().parent.parent / "performance.sh"
    if not script_path.exists():
        return False, "performance.sh not found"
    r = subprocess.run(["bash", str(script_path)], capture_output=True, text=True, timeout=20)
    if r.returncode != 0:
        return False, (r.stderr or r.stdout).strip()[:300] or "Failed to apply speed tuning"
    return True, (r.stdout.strip().splitlines()[-1] if r.stdout.strip() else "Network speed tuning applied")
