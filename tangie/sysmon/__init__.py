"""Gestión de Sysmon: localización, verificación, estado de la configuración y aplicación.

Constantes compartidas por el paquete y por el monitor de manipulación
(``tangie.collectors.tamper``).
"""

from __future__ import annotations

from typing import Final

# Esquema que imprime ``Sysmon64.exe -s`` del Sysmon 15.22 instalado en la máquina de
# desarrollo; ``tangie-sysmon.xml`` debe declarar exactamente este ``schemaversion``.
SYSMON_SCHEMA_VERSION: Final = "4.91"

# Versión mínima de Sysmon (VS_FIXEDFILEINFO) para el esquema anterior. Es la versión
# con la que se verificó el esquema; no se ha comprobado cuál fue la primera en
# aceptar 4.91, por lo que se toma la comprobada como cota inferior prudente.
MIN_SYSMON_VERSION: Final[tuple[int, int, int, int]] = (15, 22, 0, 0)

# Nombres de servicio que se consultan (Sysmon64 en 64 bits, Sysmon en 32 bits) y su
# controlador. Un controlador con otro nombre (opción -d de Sysmon) no está soportado.
SYSMON_SERVICE_NAMES: Final = ("Sysmon64", "Sysmon")
SYSMON_DRIVER_NAME: Final = "SysmonDrv"

# Proveedor ETW de Sysmon (Microsoft-Windows-Sysmon).
SYSMON_PROVIDER_GUID: Final = "{5770385F-C22A-43E0-BF4C-06F5698FFBD9}"

# Nombre del recurso con la configuración y del servicio de Tangie (H1g).
CONFIG_RESOURCE_NAME: Final = "tangie-sysmon.xml"
BASELINE_FILE_NAME: Final = "sysmon_baseline.json"
