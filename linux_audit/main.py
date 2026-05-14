#!/usr/bin/env python3
"""
Punto de entrada principal del sistema de auditoría local Linux.

No realiza cambios destructivos.
Solo recolecta información y evalúa configuraciones de forma pasiva.
"""

from __future__ import annotations

import argparse
import os
import time
from datetime import datetime
from pathlib import Path

from linux_audit.collectors.hardware import collect_hardware
from linux_audit.collectors.software import collect_software
from linux_audit.collectors.system_config import collect_system_config
from linux_audit.collectors.network import collect_network
from linux_audit.collectors.security import collect_security_findings
from linux_audit.reporters.json_report import write_json_report
from linux_audit.reporters.txt_report import write_txt_report
from linux_audit.reporters.html_report import write_html_report
from linux_audit.reporters.summary_report import write_summary_report
from linux_audit.utils.archive import create_zip_archive
from linux_audit.utils.common import (
    collect_omissions,
    get_hostname,
    get_machine_id,
    now_iso,
    print_step,
)


def print_terminal_banner() -> None:
    """
    Banner ASCII para terminal.
    Compatible con SSH, tmux y TTY estándar.
    """
    import shutil

    width = shutil.get_terminal_size((100, 30)).columns
    width = max(80, min(width, 140))

    sep = "=" * 60

    is_root = False
    try:
        is_root = os.geteuid() == 0
    except Exception:
        pass

    mode = "ROOT MODE" if is_root else "USER MODE"

    eagle = r"""
:::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::-::::::::::::::::::::::::::::::::::::
::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::
::::::::::::::::::::::::-----:-:-::::::::::::::::::::::::::::::::::-----:-:-::::::::::::::::::::::::::::::::::::::::
::::::::::::::::::::--=*#%%%%%*---:::-::::::::::-*###-:::::::::---*##%%%%*=--:::::::::::-::-+###=:::::::::::::::::::
:::::::::::::::::::--*%%%%%%%%%%#-::::::::::::--*%%%#=:::::::::-+%%%%%%%%%%#-::::::::::-:--+#%##=:::::::::::::::::::
:::::::::::::::::::-*%%%#=--=%%%%#-::::::::+###%%%%%#--::::::--*%%%%+--=#%%%#-::::::::=###%%%%%#=-::::::::::::::::::
:::::::::::::::::::=%%%%+::--+%%%%*:::::::-*###%%%%%#-:-::::::=%%%%+::-:+%%%%*-:::::::+%###%%%##=:::::::::::::::::::
::::::::::::::::::-*%%%#=:::-=#%%%#-:::::::----=*#%##=::::::::+%%%%=::::=#%%%#-:::::::----=*#%##=:::::::::::::::::::
::::::::::::::::::-+***+-::---*###+::::::::::-:-*%%%#-:::::::-=****--::--+###*-:::::::::-:-*%%%#=:::::::::::::::::::
::::::::::::::::::=*%%%%=-:---#%%%#-::::::::::--#%%%%--::::::=*@%@%=-:-:-#%%%#-::::::::::--*%%%#=:::::::::::::::::::
:::::::::::::::::::=%%%%*----+%%%%+::::::::::::-*%%%#-::::::::-#%%%%--:-+%%%%*-:::::::::::-*%%%#=:::::::::::::::::::
:::::::::::::::::::-+%%%%%++#%%%%*-::::::::::::-*%%%#-:::::::::+%%%%%*=*%%%%#-::::::::::::-*%%##-:-:::::::::::::::::
::::::::::::::::::::-+%%%%%%%%%%+--::::::::::::-*#%%#-:::::::::-=%%%%%%%%%%*--::::::::::::-*##%#=-::::::::::::::::::
::::::::::::::::::::::-=*###*+=:::::::::::::::::--==-:::::::::-:::=+*##*+=-::::-:::::::::-:--==-::::::::::::::::::::
::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::
::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::
::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::
::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::-:::::::::::::::::::::::::::::::::::::::::::::::::::
....   .......  ......  ....... .......  ................................  ...... ........  ...............  .........
.................................................:;;+xxXXXXx++;:................................................... ..
..  ........ .....   ......    .....   .......;+XXxXXXXXXXXXXXXxXx+:...........  ...... .......  .......  ......    ..
.. .....     ...    ....    .....    ......:xXXXXXXxXXXXXXXXXXxXXXXXX+.....    ....      ...    ....    ....    ..... 
....... ....... .......  ......   ........+XXXXXXXXXXXXXXXXXXXXXXXXXXXX;... ......  .....    .....    ......  .....  .
...................... .................;X$XXXXXXXXXXXXXXXXXXxXXXXXXXXXXx:............................................
.... ....... ......  .......   .......:+xXXXXXXXXXXXXXXXXXXXXxXXXXXXXXXXXx;...  .......  ....... ......   .....  .....
.. .....   . ...    ....    .... . ..:xxXX++XXXXXXXXxXXXXXXXxXXXXXXXXX++XXx;.. ....     ....    ....     ...     .... 
......  ......  ........ ...... .....+XXx+..:xXXXXXXXXXXXXXXxXXXXXXX+...xXXx;....... ....   ......  .......    .....  
...... ....... ....... .............;XXX+:.....+XXXXXXXxxxXXXXXXXx;....:;xXXx:........... .........................  .
... ........ ........ .............:xXXXXXX;.....:xXx++++++++XX+:.....+XXXXXX+.......... ........ ......  ........ ...
.. .......   ....    ......  .....:xXXXXXXXX+;::;+Xx++++++++++Xx+;::;xXXXXXXXX+......   ......  ......   .....    ....
........  ..... ....... ....... ..+xxXXXXXXXXXXXXXXx++xx++xx++XXXXXXXXXXXXXXX+x;..   ...... .......    .....  ........
....... ......  ....... .........::+XXXXXXXXXXXXXxx++x++++++x++xxXXXXXXXXXXXXX;::.................  .......  .........
..................................;XXXXXXXXXXXXXxx++x+++++++x+++xxXXXXXXXXXXXXX:................. ........ ...........
...  ....... ...... .......    ..;xXXXXXxxxxXXXXXx+x+++;;;+++xx+xXXXXXxxxxXXXXXx:......  ...............  .....   .. .
.. .....    ....    .....     ..:xXXxxXXXXXXXXXXXxxxx++++++++xxXxXXXXXXXXXXxxXXXx:.........     ....    ....      ... 
............... ....... .......:+x+xXXXXXXXXXXXXxXXXXx++++++XXXXXxXXXXXXXXXXXXx+x;.......    .....   ......   ...... .
...............................:..;XXXXXXXXXXXxXXXXXXXx+;++XXXXXXXXXXXXXXXXXXXX:......... ........................   .
...  .....    ...... .......   ...+XXXXXXXXXXXXXXXXXXXX+;+xXXXXXXXXXxXXXXXXXXXX+.......   ......  ....    ......    ..
..  ....     ....    ...     ....:xXXXXXXXXXXXXXXXXXXXXX;+XXXXXXXXXXXxXXXXXXXXXx...     ....   ......    ....    .....
.....   ....... ......  .........;XXXXXXXXXxXXXXXxxXXXXXxxXXXXXxXXXXXXxXXXXXXXXX:.   .....  .......  .......   .......
.............. ....... ..........+XXXXXXXXxxXXXXX+:xXXXXXXXXXX+:xXXXXX+xXXXXXXXX;........ ........ ........  ........ 
................................:xXXXXXXXXxxXXXXX:..+XXXXXXXX;..;XXXXxXxXXXXXXXX+....... ...... ........ .......  ....
... ....     ....    .......  ...;xXXXXXXxXXxXXX+....;XXXXXx:...:xXXXxXXxXXXXXXx:...... ......   ......   ....    ....
.. ..... ...... ........ .. ... ..:+XXXXxxXXxXXX;.....:xXX+:.....+XXxXXXxXXXXX+... ........    ....  . ....  . .....  
....... ....... ....... ............;xXX;:xXXxXx:.......+;.......;XxXXX+:+XXx:...  ......   ....... ............... ..
..... ................ ..............:+x:.:+XXxx:................;xxXX;..:+;............. .........................  .
.. .........  ......  .....    ....  ..:....:xxx:....   .........:xx+:.........  ......  .....   ......   ......    ..
........   .  ..   .....     ...   ...... ....;+:.     ...    ...:;:.......    .....   .....   ......    ....   ......
......  ....... ....... .......  ......   ...............................   .....   ......  .......  ......    .....  
..... ........ ....... ........ ....... ............... ......................... ........................ ...........
"""

    def center_block(text: str) -> str:
        lines = text.strip("\n").splitlines()
        return "\n".join(line.center(width) for line in lines)

    print()
    print(sep.center(width))
    print("Auditoria IT - Linux".center(width))
    print(f"[{mode}]".center(width))
    print(sep.center(width))
    print()
    print(center_block(eagle))
    print()
    print(sep.center(width))
    print()

    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    info_lines = [
        "[+] Iniciando auditoría del sistema...",
        f"[+] Fecha y hora: {now}",
        f"[+] Usuario: {'root' if is_root else os.getenv('USER', 'desconocido')}",
    ]

    for line in info_lines:
        print(line.center(width))

    print()
    print(sep.center(width))
    print()


def safe_folder_name(value: str | None) -> str:
    """
    Convierte IP/hostname en nombre seguro de carpeta.
    Mantiene puntos para que una IP quede legible: 192.168.1.20
    """
    value = (value or "ip_no_detectada").strip()
    value = value.replace("/", "_").replace("\\", "_")
    value = "".join(ch if ch.isalnum() or ch in ".-_" else "_" for ch in value)
    return value or "ip_no_detectada"


def build_audit() -> dict:
    """Ejecuta todos los recolectores y devuelve un diccionario consolidado."""
    started = time.time()
    is_root = os.geteuid() == 0 if hasattr(os, "geteuid") else False

    audit = {
        "metadata": {
            "hostname": get_hostname(),
            "identificacion_equipo": get_machine_id(),
            "started_at": now_iso(),
            "is_root": is_root,
            "privilege_note": (
                "Ejecución como root: se intentará recolectar información extendida."
                if is_root
                else "Ejecución sin root: algunos datos pueden estar incompletos."
            ),
        },
        "hardware": {},
        "software": {},
        "system_config": {},
        "network": {},
        "security": {},
        "errors": [],
    }

    collectors = [
        ("Hardware", "hardware", collect_hardware),
        ("Software", "software", collect_software),
        ("Configuración del sistema", "system_config", collect_system_config),
        ("Red", "network", collect_network),
    ]

    for label, key, func in collectors:
        print_step(f"Recolectando {label}")
        try:
            audit[key] = func(is_root=is_root)
        except Exception as exc:
            audit["errors"].append({"collector": key, "error": str(exc)})

    print_step("Ejecutando checks pasivos de seguridad")
    try:
        audit["security"] = collect_security_findings(audit, is_root=is_root)
    except Exception as exc:
        audit["errors"].append({"collector": "security", "error": str(exc)})

    audit["metadata"]["finished_at"] = now_iso()
    audit["metadata"]["duration_seconds"] = round(time.time() - started, 2)
    audit["datos_omitidos"] = collect_omissions(audit)

    return audit


def main() -> int:
    print_terminal_banner()

    parser = argparse.ArgumentParser(description="Auditoría técnica local Linux")
    parser.add_argument(
        "--output",
        default="output",
        help="Directorio donde guardar reportes. Default: output",
    )
    parser.add_argument(
        "--no-zip",
        action="store_true",
        help="No generar archivo ZIP final.",
    )
    args = parser.parse_args()

    base_output_dir = Path(args.output)
    base_output_dir.mkdir(parents=True, exist_ok=True)

    audit = build_audit()

    hostname = audit["metadata"]["hostname"]
    primary_ip = audit.get("network", {}).get("primary_ip")
    timestamp = audit["metadata"]["started_at"].replace(":", "-")
    base_name = f"{hostname}_{timestamp}"

    output_dir = base_output_dir / safe_folder_name(primary_ip)
    output_dir.mkdir(parents=True, exist_ok=True)

    json_path = output_dir / f"{base_name}.json"
    txt_path = output_dir / f"{base_name}.txt"
    html_path = output_dir / f"{base_name}.html"
    summary_path = output_dir / f"{base_name}_resumen.json"

    print_step("Generando reporte JSON")
    write_json_report(audit, json_path)

    print_step("Generando reporte TXT")
    write_txt_report(audit, txt_path)

    print_step("Generando reporte HTML")
    write_html_report(audit, html_path)

    print_step("Generando resumen JSON")
    write_summary_report(audit, summary_path)

    if not args.no_zip:
        print_step("Comprimiendo reportes")
        zip_path = output_dir / f"{base_name}.zip"
        create_zip_archive(zip_path, [json_path, txt_path, html_path, summary_path])
        print(f"[OK] ZIP generado: {zip_path}")

    print("[OK] Auditoría finalizada")
    print(f"[OK] Reportes en: {output_dir.resolve()}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
