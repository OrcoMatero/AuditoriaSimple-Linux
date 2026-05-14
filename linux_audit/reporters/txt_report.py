from __future__ import annotations

import re
from pathlib import Path
from typing import Any


def line(title: str = "") -> str:
    return "\n" + "=" * 88 + f"\n{title}\n" + "=" * 88 + "\n"


def sub(title: str) -> str:
    return "\n" + "-" * 88 + f"\n{title}\n" + "-" * 88 + "\n"


def cmd_stdout(block: dict) -> str:
    if isinstance(block, dict):
        return block.get("stdout", "") or block.get("content", "") or ""
    return ""


def limited(text: str, limit: int = 8000) -> str:
    if not text:
        return "Sin datos.\n"
    return text if len(text) <= limit else text[:limit] + "\n[TRUNCADO]\n"


def mem_kb_to_gib(value: str) -> str:
    try:
        kb = int(str(value).split()[0])
        return f"{kb / 1024 / 1024:.2f} GiB"
    except Exception:
        return str(value or "No detectado")


def os_name(audit: dict) -> str:
    os_release = audit.get("software", {}).get("os_release", {})
    return os_release.get("PRETTY_NAME") or f"{os_release.get('NAME', '')} {os_release.get('VERSION', '')}".strip() or "No detectado"


def parse_lscpu(stdout: str) -> dict:
    fields = {}
    for raw in stdout.splitlines():
        if ":" in raw:
            k, v = raw.split(":", 1)
            fields[k.strip()] = v.strip()
    return fields


def cpu_summary(audit: dict) -> str:
    fields = parse_lscpu(cmd_stdout(audit.get("hardware", {}).get("lscpu", {})))
    model = fields.get("Model name") or fields.get("Nombre del modelo") or "No detectado"
    cpus = fields.get("CPU(s)", "N/D")
    arch = fields.get("Architecture") or fields.get("Arquitectura") or audit.get("hardware", {}).get("architecture", "N/D")
    return f"{model} | CPU(s): {cpus} | Arquitectura: {arch}"


def disk_memory_summary(audit: dict) -> str:
    stdout = cmd_stdout(audit.get("hardware", {}).get("disk_usage", {}))
    if not stdout:
        return "No detectado"

    ignored_types = {"tmpfs", "devtmpfs", "squashfs", "proc", "sysfs", "cgroup", "cgroup2", "efivarfs"}
    candidates = []

    for line in stdout.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 7:
            continue

        filesystem, fstype, size, used, available, use_percent = parts[:6]
        mountpoint = parts[6]

        if fstype in ignored_types:
            continue

        item = {
            "filesystem": filesystem,
            "fstype": fstype,
            "size": size,
            "used": used,
            "available": available,
            "use_percent": use_percent,
            "mountpoint": mountpoint,
        }

        if mountpoint == "/":
            return f"Total {size} | Usado {used} ({use_percent}) | Libre {available} | Montaje /"

        candidates.append(item)

    if candidates:
        item = candidates[0]
        return (
            f"Total {item['size']} | Usado {item['used']} ({item['use_percent']}) | "
            f"Libre {item['available']} | Montaje {item['mountpoint']}"
        )

    return "No detectado"


def parse_ip_addr(stdout: str) -> list[str]:
    rows = []
    current = None
    for raw in stdout.splitlines():
        if re.match(r"^\d+:\s+", raw):
            if current:
                rows.append(current)
            name = raw.split(":", 2)[1].strip().split("@")[0]
            state = "UNKNOWN"
            m = re.search(r"\bstate\s+(\S+)", raw)
            if m:
                state = m.group(1)
            current = {"name": name, "state": state, "ipv4": [], "ipv6": [], "mac": ""}
        elif current:
            clean = raw.strip()
            if clean.startswith("link/"):
                parts = clean.split()
                if len(parts) >= 2:
                    current["mac"] = parts[1]
            elif clean.startswith("inet "):
                current["ipv4"].append(clean.split()[1])
            elif clean.startswith("inet6 "):
                current["ipv6"].append(clean.split()[1])
    if current:
        rows.append(current)

    formatted = []
    for item in rows:
        formatted.append(
            f"- {item['name']} | Estado: {item['state']} | IPv4: {', '.join(item['ipv4']) or '-'} | "
            f"IPv6: {', '.join(item['ipv6']) or '-'} | MAC: {item['mac'] or '-'}"
        )
    return formatted


def parse_ports(stdout: str) -> list[str]:
    rows = []
    for raw in stdout.splitlines():
        if not raw.strip() or raw.startswith("Netid"):
            continue
        parts = raw.split()
        if len(parts) < 5:
            continue
        proto = parts[0]
        state = parts[1]
        local = parts[4]
        process = " ".join(parts[6:]) if len(parts) > 6 else ""
        rows.append(f"- {proto} | {state} | {local} | {process}")
    return rows


def append_command(lines: list[str], title: str, block: dict, limit: int = 8000) -> None:
    lines.append(sub(title))
    if isinstance(block, dict) and block.get("skipped"):
        lines.append(f"Omitido: {block.get('reason', 'sin motivo informado')}\n")
        return
    lines.append(limited(cmd_stdout(block), limit))


def write_txt_report(audit: dict, path: Path) -> None:
    meta = audit.get("metadata", {})
    hardware = audit.get("hardware", {})
    software = audit.get("software", {})
    system_config = audit.get("system_config", {})
    network = audit.get("network", {})
    security = audit.get("security", {})

    primary_ip = network.get("primary_ip") or "No detectada"
    identidad = meta.get("identificacion_equipo", {})
    datos_omitidos = audit.get("datos_omitidos", [])
    mem = hardware.get("memory", {})
    findings = security.get("findings", [])
    sec_summary = security.get("summary", {})

    lines = []

    lines.append(line("REPORTE DE AUDITORÍA LINUX"))
    lines.append(f"IP PRINCIPAL       : {primary_ip}")
    lines.append(f"HOSTNAME           : {meta.get('hostname', 'No detectado')}")
    lines.append(f"ID DE MÁQUINA      : {identidad.get('id_maquina') or 'No detectado'}")
    lines.append(f"MAC PRINCIPAL      : {identidad.get('mac_principal') or 'No detectada'}")
    lines.append(f"SISTEMA OPERATIVO  : {os_name(audit)}")
    lines.append(f"KERNEL             : {software.get('kernel', 'No detectado')}")
    lines.append(f"EJECUTADO COMO ROOT: {meta.get('is_root')}")
    lines.append(f"INICIO             : {meta.get('started_at')}")
    lines.append(f"FIN                : {meta.get('finished_at')}")
    lines.append(f"DURACIÓN           : {meta.get('duration_seconds')} s")
    lines.append(f"NOTA               : {meta.get('privilege_note', '')}")

    lines.append(line("RESUMEN DEL EQUIPO"))
    lines.append(f"CPU                : {cpu_summary(audit)}")
    lines.append(f"MEMORIA RAM        : Total {mem_kb_to_gib(mem.get('MemTotal', ''))} | Disponible {mem_kb_to_gib(mem.get('MemAvailable', ''))}")
    lines.append(f"DISCO              : {disk_memory_summary(audit)}")
    lines.append(f"ARQUITECTURA       : {hardware.get('architecture', 'No detectada')}")
    lines.append(f"GESTOR PAQUETES    : {software.get('package_manager', 'No detectado')}")

    lines.append(line("RESUMEN DE SEGURIDAD"))
    lines.append(f"TOTAL HALLAZGOS    : {sec_summary.get('total', 0)}")
    lines.append(f"HIGH               : {sec_summary.get('high', 0)}")
    lines.append(f"MEDIUM             : {sec_summary.get('medium', 0)}")
    lines.append(f"INFO               : {sec_summary.get('info', 0)}")

    lines.append(line("HALLAZGOS PRIORIZADOS"))
    if findings:
        for idx, finding in enumerate(findings, 1):
            lines.append(f"{idx}. [{finding.get('severity', '').upper()}] {finding.get('title', '')}")
            lines.append(f"   Evidencia      : {finding.get('detail', '')}")
            lines.append(f"   Recomendación  : {finding.get('recommendation', '')}\n")
    else:
        lines.append("No se generaron hallazgos.\n")

    lines.append(line("RED"))
    lines.append(f"IP principal: {primary_ip}\n")
    lines.append("Interfaces:\n")
    interfaces = parse_ip_addr(cmd_stdout(network.get("interfaces", {})))
    lines.extend(interfaces or ["Sin interfaces detectadas."])
    lines.append("\nPuertos escuchando:\n")
    ports = parse_ports(cmd_stdout(network.get("listening_ports", {})) or cmd_stdout(network.get("listening_ports_no_root", {})))
    lines.extend(ports or ["Sin puertos detectados o sin permisos suficientes."])
    append_command(lines, "Rutas", network.get("routes", {}), limit=5000)
    append_command(lines, "DNS resolvectl", network.get("dns_resolvectl", {}), limit=5000)
    append_command(lines, "DNS /etc/resolv.conf", network.get("dns_resolv_conf", {}), limit=5000)
    append_command(lines, "Vecinos ARP/IP", network.get("neighbors", {}).get("ip_neigh", {}), limit=5000)

    lines.append(line("INVENTARIO DE HARDWARE"))
    append_command(lines, "Discos y particiones", hardware.get("lsblk", {}), limit=6000)
    append_command(lines, "Uso de disco", hardware.get("disk_usage", {}), limit=6000)
    append_command(lines, "GPU", hardware.get("gpu_hint", {}), limit=3000)
    append_command(lines, "PCI", hardware.get("pci_devices", {}), limit=8000)
    append_command(lines, "USB", hardware.get("usb_devices", {}), limit=8000)
    append_command(lines, "Temperaturas / sensores", hardware.get("sensors", {}), limit=6000)
    append_command(lines, "DMI / motherboard / serial", hardware.get("dmidecode", {}), limit=8000)

    lines.append(line("SOFTWARE Y SERVICIOS"))
    lines.append(f"OS: {os_name(audit)}")
    lines.append(f"Kernel: {software.get('kernel', 'No detectado')}")
    lines.append(f"Gestor de paquetes: {software.get('package_manager', 'No detectado')}")
    lines.append("\nRuntimes:\n")
    for name, result in software.get("runtimes", {}).items():
        stdout = cmd_stdout(result) or result.get("stderr", "") if isinstance(result, dict) else ""
        first = stdout.splitlines()[0] if stdout else "No detectado"
        lines.append(f"- {name}: {first}")
    append_command(lines, "Servicios activos", software.get("active_services", {}), limit=10000)
    append_command(lines, "Servicios habilitados al inicio", software.get("enabled_services", {}), limit=10000)
    append_command(lines, "Paquetes desactualizados", software.get("outdated_packages", {}), limit=10000)

    lines.append(line("CONFIGURACIÓN DEL SISTEMA"))
    sudo_users = system_config.get("sudo_users", {})
    lines.append(f"Usuarios UID 0: {', '.join(sudo_users.get('uid0_users', []))}")
    lines.append(f"Grupos sudo/wheel: {sudo_users.get('sudo_or_wheel_groups', {})}")
    lines.append(f"Shell: {system_config.get('environment', {}).get('SHELL')}")
    lines.append(f"Usuario: {system_config.get('environment', {}).get('USER')}")
    append_command(lines, "SSH sshd_config", system_config.get("ssh_config", {}), limit=8000)
    append_command(lines, "Firewall UFW", system_config.get("ufw", {}), limit=8000)
    append_command(lines, "Firewall firewalld", system_config.get("firewalld", {}), limit=8000)
    append_command(lines, "nftables", system_config.get("nftables", {}), limit=8000)
    append_command(lines, "iptables", system_config.get("iptables", {}), limit=8000)
    append_command(lines, "Montajes activos", system_config.get("mounts", {}), limit=8000)
    append_command(lines, "fstab", system_config.get("fstab", {}), limit=5000)
    append_command(lines, "hosts", system_config.get("hosts", {}), limit=5000)

    lines.append(line("DATOS OMITIDOS O INCOMPLETOS"))
    if datos_omitidos:
        for item in datos_omitidos:
            origen = item.get("comando") or item.get("archivo") or ""
            lines.append(f"- {item.get('ruta', '')}: {item.get('motivo', '')} {origen}")
    else:
        lines.append("No se detectaron datos omitidos.")

    if audit.get("errors"):
        lines.append(line("ERRORES DE RECOLECCIÓN"))
        for err in audit["errors"]:
            lines.append(str(err))

    path.write_text("\n".join(lines), encoding="utf-8")
