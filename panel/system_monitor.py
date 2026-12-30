import os
import time
import socket
import subprocess
import psutil
from collections import deque
from .warp_manager import get_warp_config, is_socks_listening

_last_net = {"sent": 0, "recv": 0, "time": 0.0}
_history = deque(maxlen=60)


def _get_non_loopback_net():
    per_nic = psutil.net_io_counters(pernic=True)
    sent = 0
    recv = 0
    for nic, stats in per_nic.items():
        if nic == "lo" or nic.startswith("docker") or nic.startswith("veth"):
            continue
        sent += stats.bytes_sent
        recv += stats.bytes_recv
    return sent, recv


def get_system_stats() -> dict:
    now = time.time()
    cpu_pct = psutil.cpu_percent(interval=None)
    cpu_count = psutil.cpu_count(logical=True) or 1
    try:
        load_avg = os.getloadavg()
    except Exception:
        load_avg = (0.0, 0.0, 0.0)

    mem = psutil.virtual_memory()
    swap = psutil.swap_memory()
    disk = psutil.disk_usage("/")

    sent, recv = _get_non_loopback_net()
    up_speed = 0.0
    down_speed = 0.0
    if _last_net["time"] > 0:
        dt = max(now - _last_net["time"], 0.1)
        up_delta = max(0, sent - _last_net["sent"])
        down_delta = max(0, recv - _last_net["recv"])
        up_speed = round(up_delta / dt, 2)
        down_speed = round(down_delta / dt, 2)

    _last_net["sent"] = sent
    _last_net["recv"] = recv
    _last_net["time"] = now

    tcp_count = 0
    udp_count = 0
    try:
        for conn in psutil.net_connections(kind="inet"):
            if conn.type == socket.SOCK_STREAM:
                tcp_count += 1
            elif conn.type == socket.SOCK_DGRAM:
                udp_count += 1
    except Exception:
        pass

    uptime_sec = int(now - psutil.boot_time())

    services = {}
    for svc in ["xray", "stunnel4", "nginx", "ssh"]:
        services[svc] = is_service_active(svc)

    warp_cfg = get_warp_config()
    services["warp"] = warp_cfg["enabled"] and is_socks_listening(warp_cfg["port"])

    bbr_enabled = False
    try:
        with open("/proc/sys/net/ipv4/tcp_congestion_control", "r") as f:
            bbr_enabled = "bbr" in f.read().lower()
    except Exception:
        pass

    sample = {
        "ts": int(now),
        "cpu": round(cpu_pct, 1),
        "ram": round(mem.percent, 1),
        "up_speed": up_speed,
        "down_speed": down_speed,
    }
    _history.append(sample)

    return {
        "cpu": {
            "percent": round(cpu_pct, 1),
            "cores": cpu_count,
            "load": [round(x, 2) for x in load_avg],
        },
        "ram": {
            "percent": round(mem.percent, 1),
            "used": mem.used,
            "total": mem.total,
        },
        "swap": {
            "percent": round(swap.percent, 1),
            "used": swap.used,
            "total": swap.total,
        },
        "disk": {
            "percent": round(disk.percent, 1),
            "used": disk.used,
            "total": disk.total,
            "free": disk.free,
        },
        "network": {
            "up_speed": up_speed,
            "down_speed": down_speed,
            "total_sent": sent,
            "total_recv": recv,
        },
        "sockets": {
            "total": tcp_count + udp_count,
            "tcp": tcp_count,
            "udp": udp_count,
        },
        "uptime": uptime_sec,
        "services": services,
        "bbr_enabled": bbr_enabled,
        "warp_enabled": warp_cfg["enabled"],
        "history": list(_history),
    }


def is_service_active(service_name: str) -> bool:
    candidates = [service_name]
    if service_name == "ssh":
        candidates = ["ssh", "sshd"]
    for name in candidates:
        try:
            r = subprocess.run(
                ["systemctl", "is-active", name],
                capture_output=True, text=True, timeout=3
            )
            if r.stdout.strip() == "active":
                return True
        except Exception:
            pass
    return False


def get_listening_ports() -> list:
    ports = {}
    try:
        for conn in psutil.net_connections(kind="inet"):
            if conn.status == "LISTEN" or conn.type == socket.SOCK_DGRAM:
                if not conn.laddr:
                    continue
                port = conn.laddr.port
                proto = "TCP" if conn.type == socket.SOCK_STREAM else "UDP"
                proc_name = "unknown"
                pid = conn.pid
                if pid:
                    try:
                        proc_name = psutil.Process(pid).name()
                    except Exception:
                        pass
                key = (port, proto)
                if key not in ports:
                    ports[key] = {
                        "port": port,
                        "proto": proto,
                        "address": conn.laddr.ip,
                        "pid": pid or 0,
                        "process": proc_name,
                    }
    except Exception:
        pass
    return sorted(ports.values(), key=lambda x: (x["port"], x["proto"]))


def check_port_availability(port: int, ignore_processes: list = None) -> dict:
    if port < 1 or port > 65535:
        return {"available": False, "reason": "Port must be between 1 and 65535", "process": ""}
    ignore_processes = set(p.lower() for p in (ignore_processes or []))
    listeners = get_listening_ports()
    for item in listeners:
        if item["port"] == port and item["proto"] == "TCP":
            if item["process"].lower() not in ignore_processes:
                return {
                    "available": False,
                    "reason": f"Port {port} is already in use by {item['process']} (PID {item['pid']})",
                    "process": item["process"],
                    "pid": item["pid"],
                }
    return {"available": True, "reason": f"Port {port} is available", "process": ""}


def get_server_ip() -> str:
    try:
        r = subprocess.run(
            ["curl", "-4", "-s", "--max-time", "3", "https://api.ipify.org"],
            capture_output=True, text=True, timeout=4
        )
        ip = r.stdout.strip()
        if ip and "." in ip:
            return ip
    except Exception:
        pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"
