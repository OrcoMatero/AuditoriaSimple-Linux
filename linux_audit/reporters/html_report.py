from __future__ import annotations

import base64
import html
import json
import re
from pathlib import Path
from typing import Any


def esc(value: Any) -> str:
    if value is None:
        return ""
    return html.escape(str(value))


def pre(value: Any) -> str:
    if value is None:
        return ""
    return html.escape(str(value))


def get_cmd_stdout(block: dict, key: str = "stdout") -> str:
    if isinstance(block, dict):
        return block.get(key, "") or ""
    return ""


def get_embedded_logo_data_uri() -> str:
    """
    Embebe assets/app_logo.png en el HTML.
    Si el archivo no existe, el reporte se genera igual sin logo.
    """
    try:
        candidates = [
            Path(__file__).resolve().parents[2] / "assets" / "app_logo.png",
            Path.cwd() / "assets" / "app_logo.png",
        ]
        for img_path in candidates:
            if img_path.exists():
                raw = img_path.read_bytes()
                encoded = base64.b64encode(raw).decode("ascii")
                return f"data:image/png;base64,{encoded}"
    except Exception:
        pass
    return ""


def get_primary_ip(audit: dict) -> str:
    return audit.get("network", {}).get("primary_ip") or "No detectada"


def get_os_name(audit: dict) -> str:
    os_release = audit.get("software", {}).get("os_release", {})
    pretty = os_release.get("PRETTY_NAME")
    if pretty:
        return pretty
    name = os_release.get("NAME", "")
    version = os_release.get("VERSION", "")
    return f"{name} {version}".strip() or "No detectado"


def get_kernel(audit: dict) -> str:
    return audit.get("software", {}).get("kernel") or "No detectado"


def get_cpu_summary(audit: dict) -> str:
    lscpu = get_cmd_stdout(audit.get("hardware", {}).get("lscpu", {}))
    fields = {}
    for line in lscpu.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            fields[k.strip()] = v.strip()
    model = fields.get("Model name") or fields.get("Nombre del modelo")
    cpus = fields.get("CPU(s)")
    arch = fields.get("Architecture") or fields.get("Arquitectura")
    parts = []
    if model:
        parts.append(model)
    if cpus:
        parts.append(f"{cpus} CPU(s)")
    if arch:
        parts.append(arch)
    return " | ".join(parts) or audit.get("hardware", {}).get("architecture", "No detectado")


def mem_kb_to_gib(value: str) -> str:
    try:
        kb = int(str(value).split()[0])
        return f"{kb / 1024 / 1024:.2f} GiB"
    except Exception:
        return str(value or "No detectado")


def get_memory_summary(audit: dict) -> str:
    mem = audit.get("hardware", {}).get("memory", {})
    total = mem_kb_to_gib(mem.get("MemTotal", ""))
    available = mem_kb_to_gib(mem.get("MemAvailable", ""))
    return f"Total: {total} | Disponible: {available}"


def get_disk_memory_summary(audit: dict) -> str:
    """
    Devuelve capacidad y uso del disco principal.
    Prioriza el filesystem montado en / y evita tmpfs/devtmpfs/squashfs.
    """
    stdout = get_cmd_stdout(audit.get("hardware", {}).get("disk_usage", {}))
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
            return f"Total: {size} | Usado: {used} ({use_percent}) | Libre: {available} | Montaje: /"

        candidates.append(item)

    if candidates:
        item = candidates[0]
        return (
            f"Total: {item['size']} | Usado: {item['used']} ({item['use_percent']}) | "
            f"Libre: {item['available']} | Montaje: {item['mountpoint']}"
        )

    return "No detectado"


def parse_services(stdout: str, limit: int = 20) -> list[tuple[str, str, str]]:
    rows = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line or line.startswith("UNIT ") or line.startswith("LOAD ") or line.startswith("ACTIVE "):
            continue
        if ".service" not in line:
            continue
        parts = line.split(None, 4)
        if len(parts) >= 4:
            rows.append((parts[0], parts[2] if len(parts) > 2 else "", parts[3] if len(parts) > 3 else ""))
        if len(rows) >= limit:
            break
    return rows


def parse_lsblk(stdout: str, limit: int = 30) -> list[list[str]]:
    rows = []
    lines = stdout.splitlines()
    if not lines:
        return rows
    for line in lines[1:]:
        clean = line.strip()
        if not clean:
            continue
        rows.append([clean])
        if len(rows) >= limit:
            break
    return rows


def parse_ports(stdout: str, limit: int = 50) -> list[dict]:
    rows = []
    lines = stdout.splitlines()
    for line in lines:
        if not line.strip() or line.startswith("Netid"):
            continue
        parts = line.split()
        if len(parts) < 5:
            continue
        proto = parts[0]
        state = parts[1] if len(parts) > 1 else ""
        local = parts[4] if len(parts) > 4 else ""
        process = " ".join(parts[6:]) if len(parts) > 6 else ""
        port = ""
        m = re.search(r":(\d+)$", local)
        if m:
            port = m.group(1)
        rows.append({"proto": proto, "state": state, "local": local, "port": port, "process": process})
        if len(rows) >= limit:
            break
    return rows


def parse_ip_addr(stdout: str) -> list[dict]:
    interfaces = []
    current = None
    for line in stdout.splitlines():
        if re.match(r"^\d+:\s+", line):
            if current:
                interfaces.append(current)
            name = line.split(":", 2)[1].strip().split("@")[0]
            current = {"name": name, "state": "UNKNOWN", "ipv4": [], "ipv6": [], "mac": ""}
            m = re.search(r"\bstate\s+(\S+)", line)
            if m:
                current["state"] = m.group(1)
        elif current:
            clean = line.strip()
            if clean.startswith("link/"):
                parts = clean.split()
                if len(parts) >= 2:
                    current["mac"] = parts[1]
            elif clean.startswith("inet "):
                current["ipv4"].append(clean.split()[1])
            elif clean.startswith("inet6 "):
                current["ipv6"].append(clean.split()[1])
    if current:
        interfaces.append(current)
    return interfaces


def finding_class(severity: str) -> str:
    return {"high": "high", "medium": "medium", "info": "info"}.get(severity, "info")


def command_block(title: str, cmd_result: dict, empty_text: str = "Sin datos") -> str:
    stdout = get_cmd_stdout(cmd_result)
    skipped = cmd_result.get("skipped") if isinstance(cmd_result, dict) else False
    reason = cmd_result.get("reason", "") if isinstance(cmd_result, dict) else ""
    if skipped:
        body = f"<p class='muted'>Omitido: {esc(reason)}</p>"
    elif stdout:
        body = f"<pre>{pre(stdout[:12000])}{'\\n[TRUNCADO]' if len(stdout) > 12000 else ''}</pre>"
    else:
        body = f"<p class='muted'>{esc(empty_text)}</p>"
    return f"<details><summary>{esc(title)}</summary>{body}</details>"


def table(headers: list[str], rows: list[list[Any]]) -> str:
    if not rows:
        return "<p class='muted'>Sin datos detectados.</p>"
    head = "".join(f"<th>{esc(h)}</th>" for h in headers)
    body = ""
    for row in rows:
        body += "<tr>" + "".join(f"<td>{esc(cell)}</td>" for cell in row) + "</tr>"
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def write_html_report(audit: dict, path: Path) -> None:
    meta = audit.get("metadata", {})
    hardware = audit.get("hardware", {})
    software = audit.get("software", {})
    system_config = audit.get("system_config", {})
    network = audit.get("network", {})
    security = audit.get("security", {})

    primary_ip = get_primary_ip(audit)
    identidad = meta.get("identificacion_equipo", {})
    datos_omitidos = audit.get("datos_omitidos", [])
    findings = security.get("findings", [])
    summary = security.get("summary", {})

    interfaces = parse_ip_addr(get_cmd_stdout(network.get("interfaces", {})))
    interface_rows = [
        [
            i.get("name", ""),
            i.get("state", ""),
            ", ".join(i.get("ipv4", [])),
            ", ".join(i.get("ipv6", [])),
            i.get("mac", ""),
        ]
        for i in interfaces
    ]

    ports_rows = [
        [p["proto"], p["state"], p["local"], p["port"], p["process"]]
        for p in parse_ports(
            get_cmd_stdout(network.get("listening_ports", {}))
            or get_cmd_stdout(network.get("listening_ports_no_root", {}))
        )
    ]

    service_rows = [list(x) for x in parse_services(get_cmd_stdout(software.get("active_services", {})))]
    disk_rows = parse_lsblk(get_cmd_stdout(hardware.get("lsblk", {})))

    finding_rows = []
    for f in findings:
        sev = f.get("severity", "info")
        finding_rows.append(
            f"""
            <tr class="{finding_class(sev)}">
              <td><strong>{esc(sev.upper())}</strong></td>
              <td>{esc(f.get("title", ""))}</td>
              <td><pre>{pre(f.get("detail", ""))}</pre></td>
              <td>{esc(f.get("recommendation", ""))}</td>
            </tr>
            """
        )

    if not finding_rows:
        finding_rows.append("<tr><td colspan='4'>No se generaron hallazgos.</td></tr>")

    sudo_users = system_config.get("sudo_users", {})
    runtime_rows = []
    for name, result in software.get("runtimes", {}).items():
        stdout = get_cmd_stdout(result) or result.get("stderr", "") if isinstance(result, dict) else ""
        status = "Detectado" if stdout else "No detectado"
        runtime_rows.append([name, status, stdout.splitlines()[0] if stdout else ""])

    logo_data_uri = get_embedded_logo_data_uri()
    header_logo_html = (
        f'<div class="header-logo"><img src="{logo_data_uri}" alt="Insignia"></div>'
        if logo_data_uri else ""
    )
    raw_json = esc(json.dumps(audit, indent=2, ensure_ascii=False))

    doc = f"""<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8">
<title>Linux Audit Report - {esc(meta.get("hostname", ""))}</title>
<style>
:root {{
  --bg: #f3f4f6;
  --card: #ffffff;
  --text: #111827;
  --muted: #6b7280;
  --border: #d1d5db;
  --head: #111827;
  --high: #fee2e2;
  --medium: #fef3c7;
  --info: #dbeafe;
}}
body {{
  font-family: Arial, Helvetica, sans-serif;
  margin: 0;
  background: var(--bg);
  color: var(--text);
}}
header {{
  background: #111827;
  color: white;
  padding: 28px 36px;
}}

.header-wrap {{
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
}}
.header-copy {{
  flex: 1;
}}
.header-logo {{
  flex: 0 0 auto;
}}
.header-logo img {{
  width: 92px;
  height: 92px;
  object-fit: contain;
  border-radius: 12px;
  background: rgba(255,255,255,.06);
  padding: 6px;
}}
header h1 {{
  margin: 0 0 8px 0;
  font-size: 28px;
}}
header .subtitle {{
  color: #d1d5db;
}}
main {{
  padding: 28px 36px;
}}
.card {{
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 18px;
  margin-bottom: 20px;
  box-shadow: 0 1px 4px rgba(0,0,0,.05);
}}
.grid {{
  display: grid;
  grid-template-columns: repeat(4, minmax(160px, 1fr));
  gap: 12px;
}}
.metric {{
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 12px;
  background: #fafafa;
}}
.metric span {{
  display: block;
  color: var(--muted);
  font-size: 12px;
  text-transform: uppercase;
}}
.metric strong {{
  display: block;
  font-size: 20px;
  margin-top: 4px;
  word-break: break-word;
}}
table {{
  border-collapse: collapse;
  width: 100%;
  margin-top: 8px;
  background: white;
}}
th, td {{
  border: 1px solid var(--border);
  padding: 8px;
  vertical-align: top;
  font-size: 14px;
}}
th {{
  background: var(--head);
  color: white;
  text-align: left;
}}
.high {{ background: var(--high); }}
.medium {{ background: var(--medium); }}
.info {{ background: var(--info); }}
pre {{
  white-space: pre-wrap;
  word-break: break-word;
  font-size: 12px;
  margin: 0;
}}
details {{
  margin: 8px 0;
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 8px 10px;
  background: #fafafa;
}}
summary {{
  cursor: pointer;
  font-weight: bold;
}}
.muted {{
  color: var(--muted);
}}
.badge {{
  display: inline-block;
  padding: 3px 8px;
  border-radius: 999px;
  font-size: 12px;
  background: #e5e7eb;
}}

@media (max-width: 1000px) {{
  .grid {{ grid-template-columns: repeat(2, minmax(160px, 1fr)); }}
}}
@media (max-width: 640px) {{
  main {{ padding: 18px; }}
  header {{ padding: 22px 18px; }}
  .grid {{ grid-template-columns: 1fr; }}
  .header-wrap {{ align-items: flex-start; }}
  .header-logo img {{ width: 72px; height: 72px; }}
}}

@media print {{
  body {{ background: white; }}
  main {{ padding: 0; }}
  .card {{ box-shadow: none; page-break-inside: avoid; }}
  details {{ page-break-inside: avoid; }}
}}
</style>
</head>
<body>
<header>
  <div class="header-wrap">
    <div class="header-copy">
      <h1>Reporte de Auditoría Linux</h1>
      <div class="subtitle">
        Equipo: <strong>{esc(meta.get("hostname"))}</strong> |
        IP principal: <strong>{esc(primary_ip)}</strong> |
        Fecha: {esc(meta.get("started_at"))}
      </div>
    </div>
    {header_logo_html}
  </div>
</header>

<main>
<section class="card">
  <h2>Resumen ejecutivo</h2>
  <div class="grid">
    <div class="metric"><span>IP principal</span><strong>{esc(primary_ip)}</strong></div>
    <div class="metric"><span>Hostname</span><strong>{esc(meta.get("hostname"))}</strong></div>
    <div class="metric"><span>ID de máquina</span><strong>{esc(identidad.get("id_maquina"))}</strong></div>
    <div class="metric"><span>MAC principal</span><strong>{esc(identidad.get("mac_principal"))}</strong></div>
    <div class="metric"><span>Sistema operativo</span><strong>{esc(get_os_name(audit))}</strong></div>
    <div class="metric"><span>Kernel</span><strong>{esc(get_kernel(audit))}</strong></div>
    <div class="metric"><span>CPU</span><strong>{esc(get_cpu_summary(audit))}</strong></div>
    <div class="metric"><span>Memoria RAM</span><strong>{esc(get_memory_summary(audit))}</strong></div>
    <div class="metric"><span>Ejecutado como root</span><strong>{esc(meta.get("is_root"))}</strong></div>
    <div class="metric"><span>Duración</span><strong>{esc(meta.get("duration_seconds"))} s</strong></div>
    <div class="metric"><span>Memoria (Disco)</span><strong>{esc(get_disk_memory_summary(audit))}</strong></div>
  </div>
  <p class="muted">{esc(meta.get("privilege_note"))}</p>
</section>

<section class="card">
  <h2>Resumen de seguridad</h2>
  <div class="grid">
    <div class="metric"><span>Total</span><strong>{esc(summary.get("total", 0))}</strong></div>
    <div class="metric"><span>High</span><strong>{esc(summary.get("high", 0))}</strong></div>
    <div class="metric"><span>Medium</span><strong>{esc(summary.get("medium", 0))}</strong></div>
    <div class="metric"><span>Info</span><strong>{esc(summary.get("info", 0))}</strong></div>
  </div>
</section>

<section class="card">
  <h2>Hallazgos priorizados</h2>
  <table>
    <thead><tr><th>Severidad</th><th>Hallazgo</th><th>Evidencia</th><th>Recomendación</th></tr></thead>
    <tbody>{''.join(finding_rows)}</tbody>
  </table>
</section>

<section class="card">
  <h2>Red</h2>
  <h3>Interfaces</h3>
  {table(["Interfaz", "Estado", "IPv4", "IPv6", "MAC"], interface_rows)}
  <h3>Puertos escuchando</h3>
  {table(["Protocolo", "Estado", "Dirección local", "Puerto", "Proceso"], ports_rows)}
  {command_block("Rutas", network.get("routes", {}))}
  {command_block("DNS - resolvectl", network.get("dns_resolvectl", {}))}
  {command_block("DNS - /etc/resolv.conf", network.get("dns_resolv_conf", {}))}
  {command_block("Vecinos ARP/IP", network.get("neighbors", {}).get("ip_neigh", {}))}
</section>

<section class="card">
  <h2>Inventario de hardware</h2>
  <div class="grid">
    <div class="metric"><span>Arquitectura</span><strong>{esc(hardware.get("architecture"))}</strong></div>
    <div class="metric"><span>CPU</span><strong>{esc(get_cpu_summary(audit))}</strong></div>
    <div class="metric"><span>RAM</span><strong>{esc(get_memory_summary(audit))}</strong></div>
    <div class="metric"><span>Plataforma</span><strong>{esc(hardware.get("platform"))}</strong></div>
  </div>
  <h3>Discos y particiones</h3>
  {table(["Detalle"], disk_rows)}
  {command_block("Uso de disco", hardware.get("disk_usage", {}))}
  {command_block("GPU detectada", hardware.get("gpu_hint", {}))}
  {command_block("Dispositivos PCI", hardware.get("pci_devices", {}))}
  {command_block("Dispositivos USB", hardware.get("usb_devices", {}))}
  {command_block("Sensores / temperatura", hardware.get("sensors", {}))}
  {command_block("DMI / motherboard / serial", hardware.get("dmidecode", {}))}
</section>

<section class="card">
  <h2>Software y servicios</h2>
  <div class="grid">
    <div class="metric"><span>Gestor de paquetes</span><strong>{esc(software.get("package_manager"))}</strong></div>
    <div class="metric"><span>Kernel</span><strong>{esc(get_kernel(audit))}</strong></div>
    <div class="metric"><span>SO</span><strong>{esc(get_os_name(audit))}</strong></div>
    <div class="metric"><span>Hostname</span><strong>{esc(meta.get("hostname"))}</strong></div>
  </div>
  <h3>Runtimes detectados</h3>
  {table(["Runtime", "Estado", "Versión"], runtime_rows)}
  <h3>Servicios activos principales</h3>
  {table(["Servicio", "Estado", "Subestado"], service_rows)}
  {command_block("Paquetes desactualizados", software.get("outdated_packages", {}))}
  {command_block("Servicios habilitados al inicio", software.get("enabled_services", {}))}
  {command_block("Procesos activos", software.get("processes", {}))}
</section>

<section class="card">
  <h2>Configuración del sistema</h2>
  <div class="grid">
    <div class="metric"><span>Usuarios UID 0</span><strong>{esc(', '.join(sudo_users.get("uid0_users", [])))}</strong></div>
    <div class="metric"><span>Grupos sudo/wheel</span><strong>{esc(sudo_users.get("sudo_or_wheel_groups", {}))}</strong></div>
    <div class="metric"><span>Shell</span><strong>{esc(system_config.get("environment", {}).get("SHELL"))}</strong></div>
    <div class="metric"><span>Usuario</span><strong>{esc(system_config.get("environment", {}).get("USER"))}</strong></div>
  </div>
  {command_block("Configuración SSH", system_config.get("ssh_config", {}))}
  {command_block("Firewall UFW", system_config.get("ufw", {}))}
  {command_block("Firewall firewalld", system_config.get("firewalld", {}))}
  {command_block("Reglas nftables", system_config.get("nftables", {}))}
  {command_block("Reglas iptables", system_config.get("iptables", {}))}
  {command_block("Montajes activos", system_config.get("mounts", {}))}
  {command_block("fstab", system_config.get("fstab", {}))}
  {command_block("hosts", system_config.get("hosts", {}))}
</section>


<section class="card">
  <h2>Datos omitidos o incompletos</h2>
  <p class="muted">Esta sección muestra información que no pudo recolectarse por falta de permisos, herramientas ausentes o timeouts.</p>
  {table(["Ruta", "Motivo", "Comando/Archivo"], [
      [item.get("ruta", ""), item.get("motivo", ""), item.get("comando") or item.get("archivo", "")]
      for item in datos_omitidos
  ])}
</section>

<section class="card">
  <h2>Datos técnicos completos</h2>
  <p class="muted">Sección para auditoría avanzada o importación posterior. El resumen anterior es la vista recomendada.</p>
  <details>
    <summary>JSON completo</summary>
    <pre>{raw_json}</pre>
  </details>
</section>
</main>
</body>
</html>
"""
    path.write_text(doc, encoding="utf-8")
