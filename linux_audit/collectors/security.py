from __future__ import annotations

import re
from pathlib import Path

from linux_audit.utils.common import read_file, run_command


SENSITIVE_PORTS = {
    "21": "FTP",
    "22": "SSH",
    "23": "Telnet",
    "80": "HTTP",
    "445": "SMB",
    "3306": "MySQL",
    "5432": "PostgreSQL",
    "6379": "Redis",
    "27017": "MongoDB",
}

RISKY_SERVICES = [
    "telnet",
    "vsftpd",
    "ftp",
    "smb",
    "samba",
    "redis",
    "mysql",
    "postgres",
    "mongodb",
    "docker",
]


def add_finding(findings: list[dict], severity: str, title: str, detail: str, recommendation: str) -> None:
    findings.append({
        "severity": severity,
        "title": title,
        "detail": detail,
        "recommendation": recommendation,
    })


def parse_ss_ports(ss_output: str) -> set[str]:
    ports = set()
    for line in ss_output.splitlines():
        # Busca :PUERTO antes de espacio o fin de campo.
        for match in re.finditer(r":(\d{1,5})\b", line):
            ports.add(match.group(1))
    return ports


def ssh_config_value(config: str, key: str) -> str | None:
    key_lower = key.lower()
    for line in config.splitlines():
        clean = line.strip()
        if not clean or clean.startswith("#"):
            continue
        parts = clean.split()
        if len(parts) >= 2 and parts[0].lower() == key_lower:
            return parts[1]
    return None


def check_world_writable() -> dict:
    # Limitar a rutas comunes para evitar escaneo lento de todo el disco.
    cmd = [
        "find",
        "/tmp",
        "/var/tmp",
        "/dev/shm",
        "-xdev",
        "-type",
        "d",
        "-perm",
        "-0002",
        "-not",
        "-perm",
        "-1000",
        "-print",
    ]
    return run_command(cmd, timeout=20)


def check_ssh_private_key_permissions() -> dict:
    cmd = [
        "sh",
        "-c",
        "find /home /root -path '*/.ssh/*' -type f "
        "\\( -name 'id_*' -o -name '*.pem' \\) "
        "-not -name '*.pub' -printf '%m %u %g %p\\n' 2>/dev/null",
    ]
    return run_command(cmd, timeout=20)


def collect_security_findings(audit: dict, is_root: bool = False) -> dict:
    findings: list[dict] = []

    system_config = audit.get("system_config", {})
    network = audit.get("network", {})
    software = audit.get("software", {})

    ssh_config = system_config.get("ssh_config", {}).get("content", "")
    if ssh_config:
        permit_root = ssh_config_value(ssh_config, "PermitRootLogin")
        password_auth = ssh_config_value(ssh_config, "PasswordAuthentication")

        if permit_root and permit_root.lower() not in ("no", "prohibit-password"):
            add_finding(
                findings,
                "high",
                "SSH permite login de root",
                f"PermitRootLogin={permit_root}",
                "Configurar PermitRootLogin no salvo necesidad operacional justificada.",
            )

        if password_auth and password_auth.lower() == "yes":
            add_finding(
                findings,
                "medium",
                "SSH permite autenticación por contraseña",
                "PasswordAuthentication=yes",
                "Priorizar claves SSH y deshabilitar contraseñas si el contexto lo permite.",
            )

    uid0_users = system_config.get("sudo_users", {}).get("uid0_users", [])
    if len(uid0_users) > 1:
        add_finding(
            findings,
            "high",
            "Múltiples usuarios con UID 0",
            f"Usuarios detectados: {', '.join(uid0_users)}",
            "Mantener solo root con UID 0 salvo excepción formal documentada.",
        )

    sudo_groups = system_config.get("sudo_users", {}).get("sudo_or_wheel_groups", {})
    if sudo_groups:
        add_finding(
            findings,
            "info",
            "Usuarios con privilegios sudo/wheel",
            str(sudo_groups),
            "Revisar que todos los usuarios privilegiados sean necesarios.",
        )

    ss_root = network.get("listening_ports", {})
    ss_user = network.get("listening_ports_no_root", {})
    ss_output = ss_root.get("stdout") or ss_user.get("stdout", "")
    ports = parse_ss_ports(ss_output)

    for port, service in SENSITIVE_PORTS.items():
        if port in ports:
            severity = "high" if service in ("Telnet", "Redis", "MongoDB") else "medium"
            add_finding(
                findings,
                severity,
                f"Puerto sensible abierto: {port}/{service}",
                "Detectado en sockets locales escuchando.",
                "Validar exposición, binding local/remoto, autenticación y necesidad del servicio.",
            )

    services = software.get("active_services", {}).get("stdout", "").lower()
    for svc in RISKY_SERVICES:
        if svc in services:
            add_finding(
                findings,
                "info",
                f"Servicio potencialmente sensible activo: {svc}",
                "Detectado dentro de servicios activos.",
                "Confirmar necesidad, hardening y segmentación de red.",
            )

    ufw = system_config.get("ufw", {}).get("stdout", "").lower()
    firewalld = system_config.get("firewalld", {}).get("stdout", "").lower()
    nft = system_config.get("nftables", {}).get("stdout", "")
    iptables = system_config.get("iptables", {}).get("stdout", "")

    if "inactive" in ufw or ("not running" in firewalld and not nft and not iptables):
        add_finding(
            findings,
            "medium",
            "Firewall local posiblemente desactivado",
            "No se detectó firewall activo de forma clara.",
            "Habilitar y definir política mínima necesaria según rol del equipo.",
        )

    outdated = software.get("outdated_packages", {}).get("stdout", "")
    if outdated and len(outdated.splitlines()) > 2:
        add_finding(
            findings,
            "medium",
            "Paquetes desactualizados detectados",
            f"Líneas detectadas: {len(outdated.splitlines())}",
            "Planificar actualización controlada según criticidad y ventana de mantenimiento.",
        )

    docker_socket = Path("/var/run/docker.sock")
    if docker_socket.exists():
        stat = run_command(["stat", "-c", "%a %U %G %n", str(docker_socket)])
        add_finding(
            findings,
            "medium",
            "Docker socket presente",
            stat.get("stdout", "Socket detectado."),
            "Restringir acceso al grupo docker; equivale a privilegios elevados en muchos escenarios.",
        )

    ww = check_world_writable()
    if ww.get("stdout"):
        add_finding(
            findings,
            "medium",
            "Directorios world-writable sin sticky bit",
            ww["stdout"],
            "Corregir permisos o aplicar sticky bit donde corresponda.",
        )

    ssh_keys = check_ssh_private_key_permissions()
    insecure_keys = []
    for line in ssh_keys.get("stdout", "").splitlines():
        parts = line.split(maxsplit=3)
        if parts:
            try:
                mode = int(parts[0], 8)
                if mode & 0o077:
                    insecure_keys.append(line)
            except Exception:
                pass

    if insecure_keys:
        add_finding(
            findings,
            "high",
            "Claves SSH privadas con permisos inseguros",
            "\n".join(insecure_keys),
            "Usar chmod 600 sobre claves privadas y revisar propiedad.",
        )

    return {
        "findings": findings,
        "summary": {
            "total": len(findings),
            "high": sum(1 for f in findings if f["severity"] == "high"),
            "medium": sum(1 for f in findings if f["severity"] == "medium"),
            "info": sum(1 for f in findings if f["severity"] == "info"),
        },
        "notes": [
            "Checks pasivos y administrativos.",
            "No se explota ninguna vulnerabilidad.",
            "Algunos resultados dependen de permisos root y herramientas instaladas.",
        ],
    }
