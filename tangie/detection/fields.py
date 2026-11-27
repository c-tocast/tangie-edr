"""Nombres de campos conocidos por origen y contrato de los orígenes sintéticos.

Las reglas solo pueden referirse a campos de esta lista (para su origen); así
un error tipográfico en una regla se detecta al cargarla y no en silencio.

Contrato de los orígenes sintéticos (los producen los colectores H1e/H1f):

``arp`` (inventario de dispositivos de la red local). Toda observación lleva ``Ip``.
    * ``ARP_NEW_DEVICE`` = 1: dispositivo nuevo.
    * ``ARP_MAC_CHANGE`` = 2: la MAC de una IP conocida cambió (``PreviousMac``).
    * ``ARP_DEVICE_GONE`` = 3: dispositivo desaparecido.
    Campos: ``Ip``, ``Mac``, ``PreviousMac``, ``Hostname``, ``IsGateway`` ("true"/"false"),
    ``Detail`` (nota breve: una misma MAC que responde por muchas IP en un análisis, posible
    suplantación ARP; es un id 2 sin ``PreviousMac``; o resumen/estado final de cambios limitados),
    ``MacRandom`` / ``PreviousMacRandom`` ("true"/"false": la MAC nueva / anterior tiene el bit de
    administración local, típico de las MAC aleatorias de móviles). Como la MAC la elige quien
    responde, solo se baja a Media (TG-DEV-004) si AMBAS son aleatorias, sin ``Detail`` y no es la
    puerta de enlace; todo lo demás es TG-DEV-002 (Alta). ``Hostname`` lo controla la red (respuesta
    PTR): se sanea y SOLO se muestra, nunca decide nada.

``persistence`` (línea base de persistencia). Toda observación lleva ``Kind`` y ``Key``.
    * ``PERSISTENCE_ADDED`` = 1, ``PERSISTENCE_REMOVED`` = 2, ``PERSISTENCE_CHANGED`` = 3.
    Campos: ``Kind``, ``Key``, ``Data``, ``PreviousData``, ``Sha256``.
    La primera construcción de la línea base NO debe generar observaciones.
    ``Kind`` es uno de run_key, service, scheduled_task, startup_folder, wmi_subscription.
    Una tarea programada oculta (clave de ``TaskCache\\Tree`` sin ``SD`` o no listada por el
    Programador de tareas) lleva ``Data`` que empieza por "OCULTA:" (TG-PER-011). Lo que Tangie no
    puede verificar empieza por "ILEGIBLE:", "BLOQUEADO:", "TRUNCADO:" o "LNK no válido" (TG-PER-013);
    "HUERFANA:" (clave del Tree sin tarea) solo se registra.
    Los servicios añaden ``ImagePath`` y ``ServiceDll`` (ruta del binario sin argumentos, rutas del
    sistema resueltas y canonicalizadas; con un ``..`` restante empieza por "(no canónica)"),
    ``ServiceArgs`` (argumentos; la línea completa sigue en ``Data``), ``Launcher`` ("true" si es un
    intérprete/LOLBin o lleva argumentos que no son ``svchost -k <grupo>``) y, en un cambio (3), ``ChangedParts`` (lista separada por comas de ImagePath,
    ServiceDll, Account, Start, Type; "desconocido (sin datos previos)" tras reiniciar).

``tamper`` (integridad de la propia telemetría). Toda observación lleva ``Detail``
(texto breve y sin datos sensibles).
    * 1 ``TAMPER_SYSMON_MISSING``, 2 ``TAMPER_SYSMON_UNTRUSTED``, 3 ``TAMPER_SYSMON_STOPPED``,
      4 ``TAMPER_SYSMON_CONFIG_DRIFT``, 5 ``TAMPER_CHANNEL_DISABLED``,
      6 ``TAMPER_LOG_GAP`` (marcador perdido o reutilización de record id),
      7 ``TAMPER_SERVICE_GAP`` (tiempo de inactividad del servicio),
      8 ``TAMPER_FILE_CHANGED`` (archivo de Tangie modificado), 9 ``TAMPER_STORAGE_PRESSURE``,
      10 ``TAMPER_EVENTS_DROPPED``,
      11 ``TAMPER_FORGED_EVENT`` (evento con proveedor o proceso escritor no esperado en un
      canal de Windows; lo emite el colector de Event Log en lugar del evento falsificado),
      12 ``TAMPER_CHANNEL_ACL_ALTERED`` (un canal que solo debe escribir un administrador,
      Security o Sysmon, es escribible por otros o su descriptor no se puede leer).
    Campos: ``Channel``, ``Detail``, ``Expected``, ``Actual``, ``Path``, ``Seconds``, ``Count``.

Alertas integradas del motor (no son reglas YAML; todas manipulacion, Alta,
``is_tamper``; táctica y técnica en ``engine.BUILTIN_TACTIC/BUILTIN_TECHNIQUE``,
MITRE ATT&CK ``engine.ATTACK_VERSION``: TA0112 / T1685):
* ``TG-TMP-009`` "Regla de detección desactivada temporalmente" (evidencia:
  ``rule_id``, ``reason``, ``cooldown_seconds``, ``trips``): el disyuntor de CPU
  desactivó una regla.
* ``TG-TMP-010`` "Alertas suprimidas por exceso de volumen" (``rule_id``,
  ``suppressed``): como mucho una por regla cada 10 min.
* ``TG-TMP-011`` "Memoria de correlación saturada" (``rule_id``, ``evictions``,
  ``window_seconds``): más de 100 expulsiones de una regla en 10 min.

La condición ``always`` (siempre verdadera) solo existe para los orígenes
sintéticos; las reglas de integridad (tamper) no dependen de campos opcionales.

Los colectores de Event Log aplanan ``EventData`` y ``UserData`` (p. ej. el
``LogCleared`` del evento 1102) en un único mapeo nombre -> texto.

Campos que añaden los colectores (no existen en el evento original):
* ``ScriptBlockJoined`` (powershell 4104): los últimos 512 caracteres del fragmento
  anterior del mismo ``ScriptBlockId`` más el texto de este, para detectar marcadores
  partidos entre fragmentos.
* ``OriginalFileName`` en Sysmon 3: se completa cruzando ``ProcessGuid`` con el
  evento 1 de Sysmon, que sí lo trae.
* ``WriterUnverified`` = "1" (system, defender, powershell): no se pudo comprobar qué proceso
  escribió el evento (o, en PowerShell 4104, es imposible por naturaleza: lo escribe el propio
  proceso del usuario). El motor lo muestra en el título y la evidencia de las alertas.
* ``RenderError`` = "1" (cualquier origen): el evento no se pudo leer del todo; solo
  lleva las propiedades del sistema. Nunca se descarta el evento por esto. Las reglas
  no deben depender de este campo.
"""

from __future__ import annotations

from typing import Final

ARP_NEW_DEVICE: Final = 1
ARP_MAC_CHANGE: Final = 2
ARP_DEVICE_GONE: Final = 3

PERSISTENCE_ADDED: Final = 1
PERSISTENCE_REMOVED: Final = 2
PERSISTENCE_CHANGED: Final = 3

TAMPER_SYSMON_MISSING: Final = 1
TAMPER_SYSMON_UNTRUSTED: Final = 2
TAMPER_SYSMON_STOPPED: Final = 3
TAMPER_SYSMON_CONFIG_DRIFT: Final = 4
TAMPER_CHANNEL_DISABLED: Final = 5
TAMPER_LOG_GAP: Final = 6
TAMPER_SERVICE_GAP: Final = 7
TAMPER_FILE_CHANGED: Final = 8
TAMPER_STORAGE_PRESSURE: Final = 9
TAMPER_EVENTS_DROPPED: Final = 10
TAMPER_FORGED_EVENT: Final = 11
TAMPER_CHANNEL_ACL_ALTERED: Final = 12

SYSMON_FIELDS: Final = frozenset(
    {
        "RuleName", "UtcTime", "ProcessGuid", "ProcessId", "Image", "FileVersion",
        "Description", "Product", "Company", "OriginalFileName", "CommandLine",
        "CurrentDirectory", "User", "LogonGuid", "LogonId", "TerminalSessionId",
        "IntegrityLevel", "Hashes", "ParentProcessGuid", "ParentProcessId", "ParentImage",
        "ParentCommandLine", "ParentUser",
        # 3 (red)
        "Protocol", "Initiated", "SourceIsIpv6", "SourceIp", "SourceHostname", "SourcePort",
        "SourcePortName", "DestinationIsIpv6", "DestinationIp", "DestinationHostname",
        "DestinationPort", "DestinationPortName",
        # 4 (estado del servicio)
        "State", "Version", "SchemaVersion",
        # 6, 7 (controladores y módulos)
        "ImageLoaded", "Signed", "Signature", "SignatureStatus",
        # 8 (hilo remoto)
        "SourceProcessGuid", "SourceProcessId", "SourceImage", "TargetProcessGuid",
        "TargetProcessId", "TargetImage", "NewThreadId", "StartAddress", "StartModule",
        "StartFunction", "SourceUser", "TargetUser",
        # 10 (acceso a proceso)
        "SourceThreadId", "GrantedAccess", "CallTrace",
        # 11, 15, 23, 26 (archivos)
        "TargetFilename", "CreationUtcTime", "Hash", "Contents", "IsExecutable", "Archived",
        # 12, 13, 14 (registro)
        "EventType", "TargetObject", "Details", "NewName",
        # 16
        "Configuration", "ConfigurationFileHash",
        # 17, 18
        "PipeName",
        # 19, 20, 21 (WMI)
        "Operation", "EventNamespace", "Name", "Query", "Consumer", "Filter", "Destination",
        # 22 (DNS)
        "QueryName", "QueryStatus", "QueryResults",
        # 25, 255
        "Type", "ID",
    }
)  # fmt: skip

SECURITY_FIELDS: Final = frozenset(
    {
        "SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId",
        "TargetUserSid", "TargetUserName", "TargetDomainName", "TargetLogonId", "TargetSid",
        "LogonType", "LogonProcessName", "AuthenticationPackageName", "WorkstationName",
        "LogonGuid", "TransmittedServices", "LmPackageName", "KeyLength", "ProcessId",
        "ProcessName", "IpAddress", "IpPort", "ImpersonationLevel", "RestrictedAdminMode",
        "ElevatedToken", "Status", "SubStatus", "FailureReason", "PrivilegeList",
        "MemberName", "MemberSid", "SamAccountName", "DisplayName", "ServiceName",
        "ServiceFileName", "ServiceType", "ServiceStartType", "ServiceAccount", "TaskName",
        "TaskContent", "CategoryId", "SubcategoryId", "SubcategoryGuid", "AuditPolicyChanges",
        "TargetServerName", "TargetInfo",
        # 4616 (cambio de la hora del sistema)
        "PreviousTime", "NewTime",
    }
)  # fmt: skip

SYSTEM_FIELDS: Final = frozenset(
    {
        "ServiceName", "ImagePath", "ServiceType", "StartType", "AccountName",
        "Channel", "BackupPath", "SubjectUserName", "SubjectDomainName",
        # 7036, 7040, 7034, 7031 (Service Control Manager): param1 es el nombre mostrado del servicio
        "State", "OldStartType", "NewStartType", "CrashCount", "WriterUnverified",
    }
)  # fmt: skip

DEFENDER_FIELDS: Final = frozenset(
    {
        "Product Name", "Product Version", "Detection ID", "Detection Time", "Threat ID",
        "Threat Name", "Severity ID", "Severity Name", "Category ID", "Category Name",
        "FWLink", "Status Code", "Status Description", "State", "Source ID", "Source Name",
        "Process Name", "Detection User", "Path", "Origin ID", "Origin Name", "Execution ID",
        "Execution Name", "Type ID", "Type Name", "Pre Execution Status", "Action ID",
        "Action Name", "Error Code", "Error Description", "Post Clean Status",
        "Additional Actions ID", "Additional Actions String", "Remediation User",
        "Security intelligence Version", "Engine Version", "Feature Name", "Feature ID",
        "Old Value", "New Value", "WriterUnverified",
    }
)  # fmt: skip

POWERSHELL_FIELDS: Final = frozenset(
    {
        "ScriptBlockText", "ScriptBlockJoined", "ScriptBlockId", "MessageNumber",
        "MessageTotal", "Path", "WriterUnverified",
    }
)  # fmt: skip

ARP_FIELDS: Final = frozenset(
    {"Ip", "Mac", "PreviousMac", "Hostname", "IsGateway", "Detail", "MacRandom", "PreviousMacRandom"}
)
PERSISTENCE_FIELDS: Final = frozenset(
    {
        "Kind", "Key", "Data", "PreviousData", "Sha256", "ChangedParts", "ImagePath", "ServiceDll",
        "ServiceArgs", "Launcher",
    }  # fmt: skip
)
TAMPER_FIELDS: Final = frozenset(
    {"Channel", "Detail", "Expected", "Actual", "Path", "Seconds", "Count"}
)

KNOWN_FIELDS: Final[dict[str, frozenset[str]]] = {
    "sysmon": SYSMON_FIELDS,
    "security": SECURITY_FIELDS,
    "system": SYSTEM_FIELDS,
    "defender": DEFENDER_FIELDS,
    "powershell": POWERSHELL_FIELDS,
    "arp": ARP_FIELDS,
    "persistence": PERSISTENCE_FIELDS,
    "tamper": TAMPER_FIELDS,
}

# Campos cuyo valor es una ruta de archivo (se normalizan como tales al comparar).
PATH_FIELDS: Final = frozenset(
    {
        "Image", "ParentImage", "TargetFilename", "SourceImage", "TargetImage", "ImageLoaded",
        "ImagePath", "Path", "ServiceFileName", "ProcessName", "Process Name",
        "CurrentDirectory", "ServiceDll",
    }
)  # fmt: skip

MAX_FIELDS: Final = 256
DEFAULT_CAP: Final = 8192
_PATH_CAP: Final = 32767
_CAPS: Final[dict[str, int]] = {
    "CommandLine": 32768,
    "ParentCommandLine": 32768,
    "ScriptBlockText": 65536,
    "ScriptBlockJoined": 65536 + 512,
    "Details": 16384,
    "DestinationHostname": 253,
    "SourceHostname": 253,
    "WorkstationName": 253,
    "Hostname": 253,
    "QueryName": 253,
    "TargetObject": _PATH_CAP,
    **{name: _PATH_CAP for name in PATH_FIELDS},
}


def field_cap(name: str) -> int:
    """Longitud máxima (en caracteres) que se conserva de un campo al ingerirlo."""
    return _CAPS.get(name, DEFAULT_CAP)


def known_fields(source: str) -> frozenset[str]:
    """Campos conocidos de un origen (vacío si el origen no existe)."""
    return KNOWN_FIELDS.get(source, frozenset())
