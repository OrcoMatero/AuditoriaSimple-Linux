# Linux Local Audit System

Sistema defensivo de auditoría técnica local para GNU/Linux.

Recolecta inventario de hardware, software, configuración del sistema, red y checks pasivos de seguridad. No modifica configuración, no borra archivos y no ejecuta acciones destructivas.

## Compatibilidad

Probado conceptualmente para:

- Debian
- Ubuntu
- Kali
- Fedora
- Arch Linux

Depende principalmente de Python estándar y comandos nativos del sistema.

## Ejecución rápida

```bash
python3 -m linux_audit.main --output ./output
```

Con privilegios elevados se obtiene más información:

```bash
sudo python3 -m linux_audit.main --output ./output
```

## Salidas generadas

Por cada equipo se generan:

- JSON estructurado
- TXT legible
- HTML profesional
- ZIP con todos los reportes

## Consolidación

Copiar los JSON de todas las máquinas a una carpeta central y ejecutar:

```bash
python3 scripts/consolidate_results.py ./all_json ./consolidated_report.json
```

## Despliegue masivo

Ejemplo con SSH desde una máquina administradora:

```bash
for host in $(cat hosts.txt); do
  scp -r linux_audit_system "$host:/tmp/"
  ssh "$host" 'cd /tmp/linux_audit_system && sudo python3 -m linux_audit.main --output output'
  mkdir -p collected/"$host"
  scp "$host:/tmp/linux_audit_system/output/"*.zip collected/"$host"/
done
```

Usar solo sobre equipos propios o autorizados.


## Reportes legibles

El reporte HTML abre con:

- IP principal de la máquina.
- Hostname.
- Sistema operativo.
- Kernel.
- CPU.
- RAM.
- Estado de ejecución root/no-root.
- Resumen de hallazgos por severidad.

Luego organiza los resultados en secciones:

1. Hallazgos priorizados.
2. Red.
3. Inventario de hardware.
4. Software y servicios.
5. Configuración del sistema.
6. JSON técnico completo expandible.

El TXT sigue el mismo orden para revisión rápida desde terminal.


## Cambios de la versión 3

Se agregaron:

- Identificación del equipo en español:
  - `id_maquina`
  - `mac_principal`
- Resumen JSON por máquina:
  - `<hostname>_<fecha>_resumen.json`
- Sección de datos omitidos o incompletos:
  - falta de root;
  - comandos ausentes;
  - archivos inaccesibles;
  - timeouts.
- Documento `docs/METODOLOGIA.md` con ejemplo de `risk_score`.

No se agregaron hashes SHA256 porque se decidió omitir esa función en esta versión.


## Cambios de la versión 4

### Carpeta por IP

Cada ejecución guarda los archivos dentro de una carpeta nombrada con la IP principal detectada.

Ejemplo:

```text
output/
└── 192.168.1.34/
    ├── equipo_2026-05-14T10-20-30.json
    ├── equipo_2026-05-14T10-20-30.txt
    ├── equipo_2026-05-14T10-20-30.html
    ├── equipo_2026-05-14T10-20-30_resumen.json
    └── equipo_2026-05-14T10-20-30.zip
```

Si no se detecta IP, usa:

```text
output/ip_no_detectada/
```

### Logo en reporte HTML

El reporte HTML soporta logo embebido en el margen superior derecho.

Para usarlo, colocar el PNG aquí:

```text
assets/app_logo.png
```

El HTML lo embebe en base64, por lo que el reporte final no depende del archivo PNG externo.


## Cambios de la versión 6

- `Memoria (Disco)` ahora toma el filesystem real montado en `/`.
- Se excluyen pseudo-filesystems como `tmpfs`, `devtmpfs`, `squashfs`, `proc`, `sysfs` y `cgroup`.
- El banner de terminal fue reemplazado por:
  - título `Auditoria IT - Linux`;
  - águila ASCII;
  - separadores simples.
- Se agregó `assets/terminal_eagle_reference.png` como referencia visual del banner simplificado.


## Cambios de la versión 7

- Banner terminal actualizado con águila ASCII más detallada.
- Centrado automático según ancho de terminal.
- Indicador de modo:
  - `[ROOT MODE]`
  - `[USER MODE]`
- Se guardó la referencia visual como `assets/terminal_eagle_reference_v2.png`.
