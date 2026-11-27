"""Categoría y título por defecto de los eventos que se almacenan sin alerta.

La severidad de un evento almacenado es ``INFO`` salvo que una alerta la eleve
(lo decide la canalización, no este módulo).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

from tangie.common.models import Category
from tangie.detection.observation import Observation

P, R, PE, ID, MA, SC, MN, DV, CF, SI = (
    Category.PROCESOS,
    Category.RED,
    Category.PERSISTENCIA,
    Category.IDENTIDAD,
    Category.MALWARE,
    Category.SCRIPTS,
    Category.MANIPULACION,
    Category.DISPOSITIVOS,
    Category.CONFIGURACION,
    Category.SISTEMA,
)


@dataclass(frozen=True)
class EventDescription:
    category: Category
    title_es: str


_TABLE: Final[dict[tuple[str, int], tuple[Category, str]]] = {
    ("sysmon", 1): (P, "Proceso creado"),
    ("sysmon", 3): (R, "Conexión de red"),
    ("sysmon", 4): (MN, "Estado de Sysmon cambiado"),
    ("sysmon", 6): (P, "Controlador cargado"),
    ("sysmon", 7): (P, "Módulo cargado"),
    ("sysmon", 8): (P, "Hilo remoto creado"),
    ("sysmon", 10): (P, "Acceso a otro proceso"),
    ("sysmon", 11): (SI, "Archivo creado"),
    ("sysmon", 12): (PE, "Clave de registro creada o eliminada"),
    ("sysmon", 13): (PE, "Valor de registro modificado"),
    ("sysmon", 14): (PE, "Clave de registro renombrada"),
    ("sysmon", 15): (SI, "Flujo de archivo creado"),
    ("sysmon", 16): (MN, "Configuración de Sysmon cambiada"),
    ("sysmon", 17): (P, "Canalización creada"),
    ("sysmon", 18): (P, "Canalización conectada"),
    ("sysmon", 19): (PE, "Filtro WMI registrado"),
    ("sysmon", 20): (PE, "Consumidor WMI registrado"),
    ("sysmon", 21): (PE, "Enlace WMI registrado"),
    ("sysmon", 22): (R, "Consulta DNS"),
    ("sysmon", 23): (SI, "Archivo eliminado"),
    ("sysmon", 25): (MA, "Manipulación de proceso"),
    ("sysmon", 26): (SI, "Eliminación de archivo registrada"),
    ("sysmon", 255): (SI, "Error de Sysmon"),
    ("security", 4624): (ID, "Inicio de sesión correcto"),
    ("security", 4625): (ID, "Inicio de sesión fallido"),
    ("security", 4648): (ID, "Inicio de sesión con credenciales explícitas"),
    ("security", 4672): (ID, "Privilegios especiales asignados"),
    ("security", 4720): (ID, "Cuenta de usuario creada"),
    ("security", 4732): (ID, "Miembro añadido a un grupo local"),
    ("security", 1102): (MN, "Registro de auditoría borrado"),
    ("security", 4697): (PE, "Servicio instalado"),
    ("security", 4698): (PE, "Tarea programada creada"),
    ("security", 4719): (MN, "Política de auditoría cambiada"),
    ("system", 7045): (PE, "Servicio nuevo instalado"),
    ("system", 104): (MN, "Registro de eventos del sistema borrado"),
    ("defender", 1116): (MA, "Malware detectado"),
    ("defender", 1117): (MA, "Acción de Defender contra malware"),
    ("defender", 1118): (MA, "Defender no pudo completar la acción"),
    ("defender", 1119): (MA, "Error crítico de Defender al actuar"),
    ("defender", 5001): (MN, "Protección en tiempo real desactivada"),
    ("defender", 5007): (CF, "Configuración de Defender modificada"),
    ("defender", 5010): (MN, "Análisis de malware desactivado"),
    ("defender", 5012): (MN, "Análisis de virus desactivado"),
    ("powershell", 4104): (SC, "Bloque de script de PowerShell"),
    ("arp", 1): (DV, "Dispositivo nuevo en la red"),
    ("arp", 2): (DV, "Cambio de MAC de un dispositivo"),
    ("arp", 3): (DV, "Dispositivo desaparecido de la red"),
    ("persistence", 1): (PE, "Elemento de persistencia añadido"),
    ("persistence", 2): (PE, "Elemento de persistencia eliminado"),
    ("persistence", 3): (PE, "Elemento de persistencia modificado"),
    ("tamper", 1): (MN, "Sysmon no está instalado"),
    ("tamper", 2): (MN, "Sysmon no es de confianza"),
    ("tamper", 3): (MN, "Sysmon detenido"),
    ("tamper", 4): (MN, "Configuración de Sysmon alterada"),
    ("tamper", 5): (MN, "Canal de eventos desactivado"),
    ("tamper", 6): (MN, "Hueco en el registro de eventos"),
    ("tamper", 7): (MN, "Interrupción del servicio de Tangie"),
    ("tamper", 8): (MN, "Archivo de Tangie modificado"),
    ("tamper", 9): (MN, "Presión de almacenamiento"),
    ("tamper", 10): (MN, "Eventos descartados"),
    ("tamper", 11): (MN, "Evento falsificado en un registro de Windows"),
    ("tamper", 12): (MN, "Permisos de un registro de Windows alterados"),
    ("security", 1100): (MN, "Servicio de registro de eventos detenido"),
    ("security", 4616): (CF, "Hora del sistema cambiada"),
    ("system", 7036): (SI, "Estado de un servicio cambiado"),
    ("system", 7040): (CF, "Tipo de inicio de un servicio cambiado"),
    ("system", 7034): (SI, "Servicio terminado inesperadamente"),
    ("system", 7031): (SI, "Servicio terminado inesperadamente (con acción de recuperación)"),
    ("defender", 5013): (MN, "Configuración de Defender protegida por la protección contra alteraciones"),
}

_SOURCE_DEFAULT: Final[dict[str, Category]] = {
    "tamper": MN,
    "arp": DV,
    "persistence": PE,
}


def describe(obs: Observation) -> EventDescription:
    """Categoría y título en español para almacenar la observación."""
    hit = _TABLE.get((obs.source, obs.event_id))
    if hit is not None:
        return EventDescription(hit[0], hit[1])
    category = _SOURCE_DEFAULT.get(obs.source, SI)
    return EventDescription(category, f"Evento {obs.source} {obs.event_id}")
