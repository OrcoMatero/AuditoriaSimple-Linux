from __future__ import annotations

import platform
from pathlib import Path

from linux_audit.utils.common import read_file, run_command


def parse_meminfo(text: str) -> dict:
    data = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        data[key.strip()] = value.strip()
    return data


def collect_hardware(is_root: bool = False) -> dict:
    cpuinfo = read_file("/proc/cpuinfo")
    meminfo = read_file("/proc/meminfo")

    return {
        "architecture": platform.machine(),
        "platform": platform.platform(),
        "cpuinfo": cpuinfo,
        "lscpu": run_command(["lscpu"]),
        "memory": parse_meminfo(meminfo.get("content", "")),
        "lsblk": run_command(["lsblk", "-a", "-o", "NAME,TYPE,SIZE,FSTYPE,MOUNTPOINT,MODEL,SERIAL"]),
        "disk_usage": run_command(["df", "-hT"]),
        "pci_devices": run_command(["lspci"]),
        "usb_devices": run_command(["lsusb"]),
        "gpu_hint": run_command(["sh", "-c", "lspci 2>/dev/null | grep -Ei 'vga|3d|display'"]),
        "dmidecode": run_command(["dmidecode"], require_root=True, is_root=is_root),
        "sensors": run_command(["sensors"]),
        "battery": collect_battery_info(),
    }


def collect_battery_info() -> dict:
    base = Path("/sys/class/power_supply")
    result = {}
    try:
        for item in base.iterdir():
            if item.is_dir() and item.name.upper().startswith(("BAT", "CMB")):
                result[item.name] = {}
                for field in ("manufacturer", "model_name", "status", "capacity", "energy_full", "energy_now"):
                    f = item / field
                    if f.exists():
                        result[item.name][field] = f.read_text(errors="replace").strip()
    except Exception as exc:
        result["error"] = str(exc)
    return result
