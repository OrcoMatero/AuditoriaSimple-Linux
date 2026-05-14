from __future__ import annotations

import platform
from linux_audit.utils.common import parse_key_value_lines, read_file, run_command, command_exists


def detect_package_manager() -> str:
    for manager in ("apt", "dnf", "yum", "pacman", "zypper", "rpm", "dpkg"):
        if command_exists(manager):
            return manager
    return "unknown"


def installed_packages(manager: str) -> dict:
    if manager in ("apt", "dpkg"):
        return run_command(["dpkg-query", "-W", "-f=${binary:Package}\t${Version}\n"], timeout=60)
    if manager in ("dnf", "yum", "rpm"):
        return run_command(["rpm", "-qa"], timeout=60)
    if manager == "pacman":
        return run_command(["pacman", "-Q"], timeout=60)
    return {"skipped": True, "reason": "Gestor no soportado", "stdout": ""}


def outdated_packages(manager: str) -> dict:
    """
    No instala ni actualiza nada. Solo consulta estado.
    Evita ejecutar apt update para no modificar caches.
    """
    if manager == "apt":
        return run_command(["apt", "list", "--upgradable"], timeout=60)
    if manager == "dnf":
        return run_command(["dnf", "check-update"], timeout=60)
    if manager == "yum":
        return run_command(["yum", "check-update"], timeout=60)
    if manager == "pacman":
        return run_command(["pacman", "-Qu"], timeout=60)
    return {"skipped": True, "reason": "Gestor no soportado", "stdout": ""}


def runtime_versions() -> dict:
    commands = {
        "python3": ["python3", "--version"],
        "node": ["node", "--version"],
        "java": ["java", "-version"],
        "php": ["php", "--version"],
        "docker": ["docker", "--version"],
        "git": ["git", "--version"],
    }
    return {name: run_command(cmd) for name, cmd in commands.items()}


def collect_software(is_root: bool = False) -> dict:
    os_release = read_file("/etc/os-release")
    manager = detect_package_manager()
    return {
        "os_release": parse_key_value_lines(os_release.get("content", "")),
        "kernel": platform.release(),
        "uname": run_command(["uname", "-a"]),
        "package_manager": manager,
        "installed_packages": installed_packages(manager),
        "outdated_packages": outdated_packages(manager),
        "active_services": run_command(["systemctl", "list-units", "--type=service", "--state=running", "--no-pager"]),
        "enabled_services": run_command(["systemctl", "list-unit-files", "--type=service", "--state=enabled", "--no-pager"]),
        "processes": run_command(["ps", "aux"], timeout=30),
        "default_shells": read_file("/etc/shells"),
        "graphical_sessions": run_command(["sh", "-c", "ls /usr/share/xsessions /usr/share/wayland-sessions 2>/dev/null"]),
        "runtimes": runtime_versions(),
    }
