from __future__ import annotations

import json
from pathlib import Path


def _stdout(block: dict) -> str:
    if isinstance(block, dict):
        return block.get("stdout", "") or block.get("content", "") or ""
    return ""


def _os_name(audit: dict) -> str:
    os_release = audit.get("software", {}).get("os_release", {})
    return (
        os_release.get("PRETTY_NAME")
        or f"{os_release.get('NAME', '')} {os_release.get('VERSION', '')}".strip()
        or "No detectado"
    )


def _find_sensitive_ports(audit: dict) -> list[str]:
    sensitive = {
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

    findings = audit.get("security", {}).get("findings", [])
    found = []
    for finding in findings:
        title = finding.get("title", "")
        for port, service in sensitive.items():
            if port in title or service in title:
                found.append(f"{port}/{service}")
    return sorted(set(found))


def _firewall_status(audit: dict) -> str:
    system_config = audit.get("system_config", {})
    ufw = _stdout(system_config.get("ufw", {})).lower()
    firewalld = _stdout(system_config.get("firewalld", {})).lower()
    nft = _stdout(system_config.get("nftables", {}))
    iptables = _stdout(system_config.get("iptables", {}))

    if "status: active" in ufw:
        return "activo_ufw"
    if "running" in firewalld:
        return "activo_firewalld"
    if nft.strip():
        return "posiblemente_activo_nftables"
    if iptables.strip():
        return "posiblemente_activo_iptables"
    if "inactive" in ufw or "not running" in firewalld:
        return "inactivo_o_no_detectado"
    return "desconocido"


def build_summary(audit: dict) -> dict:
    meta = audit.get("metadata", {})
    security_summary = audit.get("security", {}).get("summary", {})
    identidad = meta.get("identificacion_equipo", {})

    return {
        "equipo": {
            "hostname": meta.get("hostname"),
            "ip_principal": audit.get("network", {}).get("primary_ip"),
            "id_maquina": identidad.get("id_maquina"),
            "mac_principal": identidad.get("mac_principal"),
            "sistema_operativo": _os_name(audit),
            "kernel": audit.get("software", {}).get("kernel"),
            "ejecutado_como_root": meta.get("is_root"),
        },
        "seguridad": {
            "hallazgos_total": security_summary.get("total", 0),
            "hallazgos_high": security_summary.get("high", 0),
            "hallazgos_medium": security_summary.get("medium", 0),
            "hallazgos_info": security_summary.get("info", 0),
            "puertos_sensibles_detectados": _find_sensitive_ports(audit),
            "estado_firewall": _firewall_status(audit),
        },
        "cobertura": {
            "datos_omitidos_total": len(audit.get("datos_omitidos", [])),
            "datos_omitidos": audit.get("datos_omitidos", []),
        },
        "metadata": {
            "inicio": meta.get("started_at"),
            "fin": meta.get("finished_at"),
            "duracion_segundos": meta.get("duration_seconds"),
        },
    }


def write_summary_report(audit: dict, path: Path) -> None:
    path.write_text(
        json.dumps(build_summary(audit), indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
