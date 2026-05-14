from __future__ import annotations

import datetime as dt
import os
import platform
import shutil
import socket
import subprocess
from pathlib import Path
from typing import Any


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).astimezone().isoformat(timespec="seconds")


def get_hostname() -> str:
    try:
        return socket.gethostname()
    except Exception:
        return platform.node() or "unknown-host"


def print_step(message: str) -> None:
    print(f"[+] {message}")


def command_exists(command: str) -> bool:
    return shutil.which(command) is not None


def run_command(
    command: list[str],
    timeout: int = 15,
    require_root: bool = False,
    is_root: bool = False,
) -> dict[str, Any]:
    """
    Ejecuta un comando de solo lectura y devuelve stdout/stderr/código.
    No lanza excepción si el comando falla.
    """
    if require_root and not is_root:
        return {
            "command": command,
            "skipped": True,
            "reason": "Requiere privilegios root",
            "stdout": "",
            "stderr": "",
            "returncode": None,
        }

    if not command_exists(command[0]):
        return {
            "command": command,
            "skipped": True,
            "reason": f"Comando no disponible: {command[0]}",
            "stdout": "",
            "stderr": "",
            "returncode": None,
        }

    try:
        proc = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return {
            "command": command,
            "skipped": False,
            "stdout": proc.stdout.strip(),
            "stderr": proc.stderr.strip(),
            "returncode": proc.returncode,
        }
    except subprocess.TimeoutExpired:
        return {
            "command": command,
            "skipped": True,
            "reason": "Timeout",
            "stdout": "",
            "stderr": "",
            "returncode": None,
        }
    except Exception as exc:
        return {
            "command": command,
            "skipped": True,
            "reason": str(exc),
            "stdout": "",
            "stderr": "",
            "returncode": None,
        }


def read_file(path: str | Path, max_bytes: int = 200_000, require_root: bool = False, is_root: bool = False) -> dict[str, Any]:
    path = Path(path)
    if require_root and not is_root:
        return {"path": str(path), "skipped": True, "reason": "Requiere privilegios root", "content": ""}

    try:
        with path.open("rb") as fh:
            raw = fh.read(max_bytes)
        return {
            "path": str(path),
            "skipped": False,
            "truncated": path.stat().st_size > max_bytes,
            "content": raw.decode(errors="replace"),
        }
    except Exception as exc:
        return {"path": str(path), "skipped": True, "reason": str(exc), "content": ""}


def parse_key_value_lines(text: str, separator: str = "=") -> dict[str, str]:
    result = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or separator not in line:
            continue
        key, value = line.split(separator, 1)
        result[key.strip()] = value.strip().strip('"')
    return result


def safe_glob(pattern: str) -> list[str]:
    try:
        return [str(p) for p in Path("/").glob(pattern.lstrip("/"))]
    except Exception:
        return []


def get_primary_mac() -> str | None:
    """Devuelve una MAC no-loopback probable desde /sys/class/net."""
    try:
        for iface in Path("/sys/class/net").iterdir():
            if iface.name == "lo":
                continue
            addr_file = iface / "address"
            if addr_file.exists():
                mac = addr_file.read_text(errors="replace").strip()
                if mac and mac != "00:00:00:00:00:00":
                    return mac
    except Exception:
        pass
    return None


def get_machine_id() -> dict[str, str | None]:
    """
    Identificadores locales útiles para consolidar reportes.
    Los nombres están en español para que el JSON sea claro en auditoría.
    """
    candidates = [
        "/etc/machine-id",
        "/var/lib/dbus/machine-id",
    ]

    machine_id = None
    for path in candidates:
        data = read_file(path, max_bytes=4096)
        content = data.get("content", "").strip()
        if content:
            machine_id = content
            break

    return {
        "id_maquina": machine_id,
        "mac_principal": get_primary_mac(),
    }


def collect_omissions(obj: Any, prefix: str = "") -> list[dict[str, str]]:
    """
    Recorre el resultado de auditoría y lista comandos/archivos omitidos.
    Sirve para mostrar datos incompletos por falta de root o herramienta ausente.
    """
    omitted = []

    if isinstance(obj, dict):
        if obj.get("skipped") is True:
            item = {
                "ruta": prefix or obj.get("path") or "dato",
                "motivo": str(obj.get("reason", "omitido")),
            }
            if "command" in obj:
                item["comando"] = " ".join(str(x) for x in obj.get("command", []))
            if "path" in obj:
                item["archivo"] = str(obj.get("path"))
            omitted.append(item)

        for key, value in obj.items():
            if key in {"stdout", "stderr", "content"}:
                continue
            child_prefix = f"{prefix}.{key}" if prefix else str(key)
            omitted.extend(collect_omissions(value, child_prefix))

    elif isinstance(obj, list):
        for idx, value in enumerate(obj):
            omitted.extend(collect_omissions(value, f"{prefix}[{idx}]"))

    return omitted
