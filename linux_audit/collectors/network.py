from __future__ import annotations

import ipaddress
import socket

from linux_audit.utils.common import read_file, run_command


def get_primary_ip() -> str | None:
    """
    Obtiene IP local probable sin enviar tráfico real.
    connect() sobre UDP no envía paquete hasta send().
    """
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return None


def collect_visible_hosts_controlled() -> dict:
    """
    Descubrimiento pasivo/básico.
    No hace barridos agresivos; usa tabla de vecinos local.
    """
    return {
        "ip_neigh": run_command(["ip", "neigh"]),
        "arp": run_command(["arp", "-a"]),
    }


def collect_network(is_root: bool = False) -> dict:
    return {
        "primary_ip": get_primary_ip(),
        "interfaces": run_command(["ip", "-details", "addr"]),
        "link": run_command(["ip", "-details", "link"]),
        "routes": run_command(["ip", "route", "show", "table", "all"]),
        "dns_resolvectl": run_command(["resolvectl", "status"]),
        "dns_resolv_conf": read_file("/etc/resolv.conf"),
        "neighbors": collect_visible_hosts_controlled(),
        "listening_ports": run_command(["ss", "-tulpen"], require_root=True, is_root=is_root),
        "listening_ports_no_root": run_command(["ss", "-tulpen"]),
        "active_connections": run_command(["ss", "-tunap"], require_root=True, is_root=is_root),
        "active_connections_no_root": run_command(["ss", "-tuna"]),
    }
