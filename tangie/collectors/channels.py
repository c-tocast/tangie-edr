"""Tabla de canales de Windows Event Log: datos puros, sin lógica.

Por canal: origen (``Observation.source``), ruta del canal, proveedores permitidos
y, por evento, los campos que se extraen. Los nombres de campo son los de
``tangie.detection.fields`` (lo comprueba una prueba). Las consultas son
constantes de código: XML estructurado ``<QueryList>`` con varios ``<Select>``
(como mucho ``MAX_IDS_PER_SELECT`` términos ``EventID`` cada uno, porque Windows
limita el número de términos de una expresión XPath).

Los campos se leen con rutas XPath de contexto de valores (``EvtRenderContextValues``):
``Event/EventData/Data[@Name='X']`` o, en eventos con ``UserData``
(p. ej. Security 1102, System 104), ``Event/UserData/<elemento>/<clave>``.

Validación anti-falsificación (ver ``validate.py``):
* ``providers`` del canal (y ``EventSpec.providers`` si un evento admite otros) son una
  lista cerrada de nombres de proveedor.
* ``EventSpec.writer`` exige además que el proceso que escribió el evento sea el
  esperado: ``WRITER_EVENTLOG`` (servicio EventLog), ``WRITER_SCM`` (services.exe) o
  ``WRITER_DEFENDER`` (proceso del servicio WinDefend). ``WRITER_HOST`` (PowerShell 4104)
  marca eventos que escribe el propio proceso del usuario: no se pueden validar y todos
  llevan ``WriterUnverified="1"`` (los puede falsificar quien ejecute PowerShell).

Nota sobre permisos (leídos con ``EvtChannelConfigAccess`` en esta máquina, Windows 11):

* ``System``: el ACL por defecto da al grupo Interactivo solo LECTURA; escriben el grupo
  Service (SU), Backup Operators (BO) y S-1-5-33 (aplicaciones con escritura restringida).
* ``Microsoft-Windows-PowerShell/Operational`` y ``Microsoft-Windows-Windows Defender/
  Operational``: el grupo Interactivo (IU) SÍ puede escribir (derechos 0x3).
* ``Security`` y ``Microsoft-Windows-Sysmon/Operational``: solo escriben SYSTEM y
  Administradores.

Por eso ``user_writable_expected`` es ``True`` en System, PowerShell y Defender (tal cual
vienen de fábrica) y ``False`` en Security y Sysmon, donde cualquier otro escritor es una
alteración.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import cached_property
from typing import Final, Literal
from xml.sax.saxutils import escape, quoteattr

MAX_IDS_PER_SELECT: Final = 20

WRITER_EVENTLOG: Final = "eventlog"
WRITER_SCM: Final = "scm"
WRITER_DEFENDER: Final = "defender"  # proceso del motor (servicio WinDefend, MsMpEng.exe)
WRITER_HOST: Final = "host"  # lo escribe el propio proceso del usuario: no verificable (inherente)
Writer = Literal["eventlog", "scm", "defender", "host"]

P_SYSMON: Final = "Microsoft-Windows-Sysmon"
P_SECURITY: Final = "Microsoft-Windows-Security-Auditing"
P_EVENTLOG: Final = "Microsoft-Windows-Eventlog"
P_SCM: Final = "Service Control Manager"
P_DEFENDER: Final = "Microsoft-Windows-Windows Defender"
P_POWERSHELL: Final = "Microsoft-Windows-PowerShell"


@dataclass(frozen=True)
class FieldSpec:
    """Un campo a extraer: nombre en la observación y dónde está en el evento."""

    name: str
    area: Literal["data", "user"]
    key: str  # nombre del Data (area="data") o del elemento hijo (area="user")
    element: str = ""  # elemento de UserData que lo contiene (solo area="user")

    def __post_init__(self) -> None:
        for text in (self.name, self.key, self.element):
            if any(c in text for c in "'\"[]/*"):
                raise ValueError("Nombre de campo no válido para XPath.")
        if self.area == "user" and not self.element:
            raise ValueError("Los campos de UserData necesitan elemento.")

    @property
    def xpath(self) -> str:
        if self.area == "data":
            return f"Event/EventData/Data[@Name='{self.key}']"
        return f"Event/UserData/{self.element}/{self.key}"


@dataclass(frozen=True)
class EventSpec:
    """Un evento de un canal: campos a extraer y validaciones propias."""

    event_id: int
    fields: tuple[FieldSpec, ...] = ()
    providers: tuple[str, ...] | None = None  # None = los del canal
    writer: Writer | None = None

    @property
    def xpaths(self) -> tuple[str, ...]:
        return tuple(f.xpath for f in self.fields)


@dataclass(frozen=True)
class ChannelSpec:
    """Un canal: qué eventos se piden y de qué proveedores se aceptan."""

    source: str
    channel: str
    providers: tuple[str, ...]
    events: tuple[EventSpec, ...]
    user_writable_expected: bool = False

    @property
    def event_ids(self) -> tuple[int, ...]:
        return tuple(e.event_id for e in self.events)

    def event(self, event_id: int) -> EventSpec | None:
        return self._by_id.get(event_id)

    @cached_property
    def _by_id(self) -> dict[int, EventSpec]:
        return {e.event_id: e for e in self.events}

    def allowed_providers(self, event_id: int) -> tuple[str, ...]:
        spec = self.event(event_id)
        if spec is not None and spec.providers is not None:
            return spec.providers
        return self.providers

    def query(self, *, min_record_id: int | None = None) -> str:
        """Consulta XML (QueryList). ``min_record_id`` acota a ``EventRecordID > n``."""
        return build_query(self.channel, self.event_ids, min_record_id=min_record_id)


def build_query(channel: str, event_ids: tuple[int, ...], *, min_record_id: int | None = None) -> str:
    """Construye ``<QueryList>`` con varios ``<Select>`` de ≤ ``MAX_IDS_PER_SELECT`` EventID."""
    if not event_ids:
        raise ValueError("Se necesita al menos un EventID.")
    if min_record_id is not None and (type(min_record_id) is not int or min_record_id < 0):
        raise ValueError("min_record_id no válido.")
    ids = sorted(set(event_ids))
    selects: list[str] = []
    for start in range(0, len(ids), MAX_IDS_PER_SELECT):
        terms = " or ".join(f"EventID={i}" for i in ids[start : start + MAX_IDS_PER_SELECT])
        expr = f"({terms})"
        if min_record_id is not None:
            expr += f" and EventRecordID>{min_record_id}"
        selects.append(f"<Select Path={quoteattr(channel)}>*[System[{escape(expr)}]]</Select>")
    return '<QueryList><Query Id="0">' + "".join(selects) + "</Query></QueryList>"


def _d(names: str, **renames: str) -> tuple[FieldSpec, ...]:
    """Campos ``EventData``: nombres separados por espacios; ``renames`` = campo -> clave."""
    return tuple(FieldSpec(n, "data", renames.get(n, n)) for n in names.split())


def _dn(*names: str) -> tuple[FieldSpec, ...]:
    """Como ``_d`` pero con nombres que pueden llevar espacios (Defender)."""
    return tuple(FieldSpec(n, "data", n) for n in names)


def _u(element: str, names: str) -> tuple[FieldSpec, ...]:
    """Campos de ``UserData/<element>``."""
    return tuple(FieldSpec(n, "user", n, element) for n in names.split())


_SYS_PROC = "RuleName UtcTime ProcessGuid ProcessId Image"
_SYSMON: Final = ChannelSpec(
    source="sysmon",
    channel="Microsoft-Windows-Sysmon/Operational",
    providers=(P_SYSMON,),
    events=(
        EventSpec(1, _d(
            "RuleName UtcTime ProcessGuid ProcessId Image FileVersion Description Product Company "
            "OriginalFileName CommandLine CurrentDirectory User LogonGuid LogonId TerminalSessionId "
            "IntegrityLevel Hashes ParentProcessGuid ParentProcessId ParentImage ParentCommandLine "
            "ParentUser")),
        EventSpec(3, _d(
            _SYS_PROC + " User Protocol Initiated SourceIsIpv6 SourceIp SourceHostname SourcePort "
            "SourcePortName DestinationIsIpv6 DestinationIp DestinationHostname DestinationPort "
            "DestinationPortName")),
        EventSpec(4, _d("UtcTime State Version SchemaVersion")),
        EventSpec(6, _d("RuleName UtcTime ImageLoaded Hashes Signed Signature SignatureStatus")),
        EventSpec(7, _d(
            _SYS_PROC + " ImageLoaded FileVersion Description Product Company OriginalFileName "
            "Hashes Signed Signature SignatureStatus User")),
        EventSpec(8, _d(
            "RuleName UtcTime SourceProcessGuid SourceProcessId SourceImage TargetProcessGuid "
            "TargetProcessId TargetImage NewThreadId StartAddress StartModule StartFunction "
            "SourceUser TargetUser")),
        EventSpec(10, _d(
            "RuleName UtcTime SourceProcessGuid SourceProcessId SourceThreadId SourceImage "
            "TargetProcessGuid TargetProcessId TargetImage GrantedAccess CallTrace SourceUser "
            "TargetUser",
            SourceProcessGuid="SourceProcessGUID", TargetProcessGuid="TargetProcessGUID")),
        EventSpec(11, _d(_SYS_PROC + " TargetFilename CreationUtcTime User")),
        EventSpec(12, _d(_SYS_PROC + " EventType TargetObject User")),
        EventSpec(13, _d(_SYS_PROC + " EventType TargetObject Details User")),
        EventSpec(14, _d(_SYS_PROC + " EventType TargetObject NewName User")),
        EventSpec(15, _d(_SYS_PROC + " TargetFilename CreationUtcTime Hash Contents User")),
        EventSpec(16, _d("UtcTime Configuration ConfigurationFileHash")),
        EventSpec(17, _d(_SYS_PROC + " EventType PipeName User")),
        EventSpec(18, _d(_SYS_PROC + " EventType PipeName User")),
        EventSpec(19, _d("RuleName EventType UtcTime Operation User EventNamespace Name Query")),
        EventSpec(20, _d("RuleName EventType UtcTime Operation User Name Type Destination")),
        EventSpec(21, _d("RuleName EventType UtcTime Operation User Consumer Filter")),
        EventSpec(22, _d(_SYS_PROC + " QueryName QueryStatus QueryResults User")),
        EventSpec(23, _d(_SYS_PROC + " TargetFilename Hashes IsExecutable Archived User")),
        EventSpec(25, _d(_SYS_PROC + " Type User")),
        EventSpec(26, _d(_SYS_PROC + " TargetFilename Hashes IsExecutable User")),
        EventSpec(255, _d("UtcTime ID Description")),
    ),
)

_SUBJECT = "SubjectUserSid SubjectUserName SubjectDomainName SubjectLogonId"
_SECURITY: Final = ChannelSpec(
    source="security",
    channel="Security",
    providers=(P_SECURITY, P_EVENTLOG),
    events=(
        EventSpec(4624, _d(
            _SUBJECT + " TargetUserSid TargetUserName TargetDomainName TargetLogonId LogonType "
            "LogonProcessName AuthenticationPackageName WorkstationName LogonGuid "
            "TransmittedServices LmPackageName KeyLength ProcessId ProcessName IpAddress IpPort "
            "ImpersonationLevel RestrictedAdminMode ElevatedToken"), providers=(P_SECURITY,)),
        EventSpec(4625, _d(
            _SUBJECT + " TargetUserSid TargetUserName TargetDomainName Status FailureReason "
            "SubStatus LogonType LogonProcessName AuthenticationPackageName WorkstationName "
            "TransmittedServices LmPackageName KeyLength ProcessId ProcessName IpAddress IpPort"),
            providers=(P_SECURITY,)),
        EventSpec(4648, _d(
            _SUBJECT + " LogonGuid TargetUserName TargetDomainName TargetServerName TargetInfo "
            "ProcessId ProcessName IpAddress IpPort"), providers=(P_SECURITY,)),
        EventSpec(4672, _d(_SUBJECT + " PrivilegeList"), providers=(P_SECURITY,)),
        EventSpec(4697, _d(
            _SUBJECT + " ServiceName ServiceFileName ServiceType ServiceStartType ServiceAccount"),
            providers=(P_SECURITY,)),
        EventSpec(4698, _d(_SUBJECT + " TaskName TaskContent"), providers=(P_SECURITY,)),
        EventSpec(4719, _d(
            _SUBJECT + " CategoryId SubcategoryId SubcategoryGuid AuditPolicyChanges"),
            providers=(P_SECURITY,)),
        EventSpec(4720, _d(
            _SUBJECT + " TargetUserName TargetDomainName TargetSid SamAccountName DisplayName"),
            providers=(P_SECURITY,)),
        EventSpec(4732, _d(
            _SUBJECT + " MemberName MemberSid TargetUserName TargetDomainName TargetSid"),
            providers=(P_SECURITY,)),
        EventSpec(1100, (), providers=(P_EVENTLOG,)),
        EventSpec(1102, _u("LogFileCleared", _SUBJECT), providers=(P_EVENTLOG,)),
        EventSpec(4616, _d(_SUBJECT + " PreviousTime NewTime ProcessId ProcessName"),
                  providers=(P_SECURITY,)),
    ),
)

_SYSTEM: Final = ChannelSpec(
    source="system",
    channel="System",
    providers=(P_SCM, P_EVENTLOG),
    events=(
        EventSpec(104, _u("LogFileCleared", "SubjectUserName SubjectDomainName Channel BackupPath"),
                  providers=(P_EVENTLOG,), writer=WRITER_EVENTLOG),
        EventSpec(7045, _d("ServiceName ImagePath ServiceType StartType AccountName"),
                  providers=(P_SCM,), writer=WRITER_SCM),
        EventSpec(7036, _d("ServiceName State", ServiceName="param1", State="param2"),
                  providers=(P_SCM,), writer=WRITER_SCM),
        EventSpec(7040, _d("ServiceName OldStartType NewStartType", ServiceName="param1",
                           OldStartType="param2", NewStartType="param3"),
                  providers=(P_SCM,), writer=WRITER_SCM),
        EventSpec(7034, _d("ServiceName CrashCount", ServiceName="param1", CrashCount="param2"),
                  providers=(P_SCM,), writer=WRITER_SCM),
        EventSpec(7031, _d("ServiceName CrashCount", ServiceName="param1", CrashCount="param2"),
                  providers=(P_SCM,), writer=WRITER_SCM),
    ),
    user_writable_expected=True,
)

_DEF_DETECTION = (
    "Product Name", "Product Version", "Detection ID", "Detection Time", "Threat ID",
    "Threat Name", "Severity ID", "Severity Name", "Category ID", "Category Name", "FWLink",
    "Status Code", "Status Description", "State", "Source ID", "Source Name", "Process Name",
    "Detection User", "Path", "Origin ID", "Origin Name", "Execution ID", "Execution Name",
    "Type ID", "Type Name", "Pre Execution Status", "Action ID", "Action Name", "Error Code",
    "Error Description", "Post Clean Status", "Additional Actions ID",
    "Additional Actions String", "Remediation User", "Security intelligence Version",
    "Engine Version",
)  # fmt: skip
_DEF_PRODUCT = ("Product Name", "Product Version")
_DEFENDER: Final = ChannelSpec(
    source="defender",
    channel="Microsoft-Windows-Windows Defender/Operational",
    providers=(P_DEFENDER,),
    events=(
        EventSpec(1116, _dn(*_DEF_DETECTION), writer=WRITER_DEFENDER),
        EventSpec(1117, _dn(*_DEF_DETECTION), writer=WRITER_DEFENDER),
        EventSpec(1118, _dn(*_DEF_DETECTION), writer=WRITER_DEFENDER),
        EventSpec(1119, _dn(*_DEF_DETECTION), writer=WRITER_DEFENDER),
        EventSpec(5001, _dn(*_DEF_PRODUCT), writer=WRITER_DEFENDER),
        EventSpec(5007, _dn(*_DEF_PRODUCT, "Old Value", "New Value"), writer=WRITER_DEFENDER),
        EventSpec(5010, _dn(*_DEF_PRODUCT), writer=WRITER_DEFENDER),
        EventSpec(5012, _dn(*_DEF_PRODUCT), writer=WRITER_DEFENDER),
        EventSpec(5013, _dn(*_DEF_PRODUCT, "Old Value", "New Value", "Feature Name", "Feature ID"),
                  writer=WRITER_DEFENDER),
    ),
    user_writable_expected=True,
)

_POWERSHELL: Final = ChannelSpec(
    source="powershell",
    channel="Microsoft-Windows-PowerShell/Operational",
    providers=(P_POWERSHELL,),
    events=(
        EventSpec(4104, _d("ScriptBlockText ScriptBlockId MessageNumber MessageTotal Path"),
                  writer=WRITER_HOST),
    ),
    user_writable_expected=True,
)

CHANNELS: Final[tuple[ChannelSpec, ...]] = (_SYSMON, _SECURITY, _SYSTEM, _DEFENDER, _POWERSHELL)


def spec_for_source(source: str) -> ChannelSpec | None:
    """Canal asociado a un origen (``None`` si no hay)."""
    for spec in CHANNELS:
        if spec.source == source:
            return spec
    return None
