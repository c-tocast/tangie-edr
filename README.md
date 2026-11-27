# Tangie-EDR

**ES** · [EN](#english)

Motor de detección de amenazas para Windows escrito en Python. Vigila el equipo y la red local, cruza los eventos con reglas mapeadas a **MITRE ATT&CK** y explica cada alerta en español, con una recomendación de qué hacer.

Lo empecé como un script que escaneaba la red y lo reconstruí desde cero como un servicio de Windows modular, con la seguridad del propio programa como prioridad: si algo no se puede verificar, falla cerrado en lugar de seguir a ciegas.

## Qué hace

- **Colectores de registros de Windows:** Sysmon, Seguridad, Sistema, Defender y PowerShell (incluido el reensamblado de bloques de script 4104). Usa marcadores para no perder eventos al reiniciar.
- **Motor de detección:** 53 reglas en YAML con severidad, técnica ATT&CK y recomendación; correlación por conteo y secuencia; condiciones sin `eval`; normalización contra evasiones (comillas, `^`, Unicode, ofuscación de PowerShell).
- **Detección de manipulación:** Sysmon detenido o alterado, canales desactivados, permisos cambiados, eventos falsificados (verifica qué proceso escribió cada evento) y huecos en los registros.
- **Inventario de red local:** descubre dispositivos de las redes privadas conectadas sin Npcap y avisa de equipos nuevos, cambios de MAC (crítico en la puerta de enlace) y dispositivos que desaparecen.
- **Persistencia:** línea base de claves de inicio, servicios, tareas programadas (incluidas las ocultas), carpetas de inicio y suscripciones WMI.
- **Almacenamiento:** SQLite con tablas `STRICT`, WAL, escritor por lotes en un solo hilo, deduplicación de alertas, historial de auditoría inmutable y retención por niveles.
- **Gestión de Sysmon:** configuración propia con cada regla etiquetada con su técnica ATT&CK y verificación de firma Authenticode del binario y del controlador.

## Estructura

```
tangie/
  collectors/   lectura de registros, red, persistencia, integridad y manipulación
  detection/    carga de reglas, normalización, condiciones, correlación y motor
  storage/      base SQLite, escritor por lotes, retención y consultas
  service/      núcleo del servicio de Windows y canalización
  sysmon/       verificación y configuración de Sysmon
  common/       configuración estricta (pydantic), ACL, rutas Win32, logging
  resources/    reglas YAML, configuración por defecto y configuración de Sysmon
tools/          CLI de estado, Sysmon, revisión de eventos y aprobación de regex
tests/          pruebas pytest
```

## Cómo correrlo

Requisitos: Windows 10/11 de 64 bits y Python 3.12.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --require-hashes -r requirements-service.txt -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pytest -m "not elevated"
.\.venv\Scripts\python.exe -I tools\service_cli.py status      # informe de solo lectura
```

`tools\service_cli.py debug` y `tools\sysmon_cli.py apply` necesitan una consola de administrador.

## Pruebas

**2511 pruebas automatizadas pasan** (pytest). El registro completo está en [`evidencia/pruebas.txt`](evidencia/pruebas.txt). Las pruebas que necesitan una consola de administrador o leer los registros reales del equipo se corren aparte.

El historial de versiones está en [`CHANGELOG.md`](CHANGELOG.md).

**Tecnologías:** Python 3.12, Win32 API (pywin32 / ctypes), Sysmon, MITRE ATT&CK, SQLite, pydantic, YAML, pytest.

---

## English

Windows threat detection engine written in Python. It watches the computer and the local network, matches events against rules mapped to **MITRE ATT&CK** and explains every alert in Spanish with a recommended action.

It started as a network-scanning script; I rebuilt it from scratch as a modular Windows service where the program's own security comes first: if something cannot be verified, it fails closed.

- **Windows log collectors:** Sysmon, Security, System, Defender and PowerShell (including 4104 script-block reassembly), with bookmarks so no events are lost on restart.
- **Detection engine:** 53 YAML rules with severity, ATT&CK technique and recommendation; count and sequence correlation; no `eval`; normalisation against evasion tricks.
- **Tamper detection:** stopped or altered Sysmon, disabled channels, changed permissions, forged events (it checks which process wrote each event) and log gaps.
- **Local network inventory:** discovers devices without Npcap and alerts on new devices, MAC changes (critical for the gateway) and devices that disappear.
- **Persistence:** baseline of run keys, services, scheduled tasks (including hidden ones), startup folders and WMI subscriptions.
- **Storage:** SQLite with `STRICT` tables, WAL, a single-thread batch writer, alert de-duplication, an immutable audit trail and tiered retention.

**Tests:** **2,511 automated tests pass** (pytest). Full log: [`evidencia/pruebas.txt`](evidencia/pruebas.txt). Tests that need an admin console or the machine's live event logs run separately.

**Run:** Windows 10/11 64-bit and Python 3.12 (commands above).

---

## Licencia / License

MIT © 2026 Cristhian D. Tocoche — ver / see [`LICENSE`](LICENSE). El material de terceros conserva su propia licencia / Third-party material keeps its own license: [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
