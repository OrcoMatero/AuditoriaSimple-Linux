# Metodología de auditoría local Linux

## Alcance

La herramienta recolecta información técnica local de equipos GNU/Linux para inventario, revisión administrativa y análisis defensivo.

No explota vulnerabilidades, no modifica configuración, no borra archivos y no ejecuta acciones destructivas.

## Identificación del equipo

Cada reporte incluye identificadores en español:

- `hostname`
- `ip_principal`
- `id_maquina`
- `mac_principal`

Esto facilita consolidar resultados cuando hay IPs dinámicas o hostnames repetidos.

## Resumen JSON por equipo

Además del reporte completo, se genera un archivo:

```text
<hostname>_<fecha>_resumen.json
```

Este archivo está pensado para consolidación rápida de múltiples máquinas.

## Datos omitidos

El reporte incluye una sección llamada `Datos omitidos o incompletos`.

Puede contener elementos omitidos por:

- falta de privilegios root;
- comandos no instalados;
- timeout;
- archivos inaccesibles;
- errores de lectura.

Esto evita interpretar como “seguro” algo que en realidad no pudo verificarse.

## Ejemplo de risk score propuesto

Este modelo todavía no está integrado en el código. Sirve como ejemplo para validar criterio antes de aplicarlo.

### Ponderación propuesta

| Condición | Puntos |
|---|---:|
| Hallazgo high | +15 |
| Hallazgo medium | +7 |
| Hallazgo info | +2 |
| SSH con root login habilitado | +20 |
| SSH con PasswordAuthentication habilitado | +10 |
| Telnet abierto | +25 |
| FTP abierto | +15 |
| SMB abierto | +10 |
| Redis/MongoDB expuesto | +20 |
| Firewall inactivo o no detectado | +10 |
| Docker socket presente | +15 |
| Clave SSH privada con permisos inseguros | +20 |
| Más de un usuario UID 0 | +25 |
| Paquetes desactualizados detectados | +10 |
| Datos críticos omitidos por no ejecutar como root | +5 |

### Clasificación propuesta

| Puntaje | Nivel |
|---:|---|
| 0-30 | Bajo |
| 31-60 | Medio |
| 61-80 | Alto |
| 81-100 | Crítico |

### Ejemplo

Equipo auditado:

- 1 hallazgo high;
- 3 hallazgos medium;
- SSH con contraseña habilitada;
- firewall no detectado;
- Docker socket presente.

Cálculo:

```text
1 high              = 15
3 medium            = 21
SSH password auth   = 10
Firewall no detect. = 10
Docker socket       = 15
TOTAL               = 71
```

Resultado:

```text
risk_score: 71
risk_level: Alto
```

## Recomendación

Antes de integrar este puntaje, conviene decidir si el informe debe medir:

1. exposición técnica;
2. incumplimiento de buenas prácticas;
3. criticidad operativa;
4. una mezcla de las anteriores.

Para un trabajo universitario, la mezcla es válida, siempre que la metodología quede explícita.
