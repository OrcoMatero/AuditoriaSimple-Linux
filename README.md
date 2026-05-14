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
- Indicador de modo:
  - `[ROOT MODE]`
  - `[USER MODE]`
- Se guardó la referencia visual como `assets/terminal_eagle_reference_v2.png`.
