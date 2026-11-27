"""Línea base de persistencia (origen sintético ``persistence``).

Cada ``collectors.persistence_interval_seconds`` (300 s) se toma una instantánea completa de cinco tipos
de elementos. Además, ``RegNotifyChangeKeyValue`` sobre las claves Run de HKLM/HKU y sobre la clave
``Services`` (solo creación/borrado de subclaves, sin subárbol) adelanta una instantánea SOLO del tipo
cuya clave cambió (``run_key`` o ``service``); tareas, WMI y carpetas de Inicio siguen con el intervalo.
Cada tipo está aislado: un fallo total se cuenta, degrada la salud y NUNCA se interpreta como "todo
desapareció".

* ``run_key``: Run, RunOnce, RunOnceEx, Policies\\Explorer\\Run, Winlogon Shell/Userinit y
  ``User Shell Folders\\Common Startup`` de HKLM; y de CADA hive de usuario cargado en HKEY_USERS
  (``S-1-5-21-*``, sin ``_Classes``) las mismas claves más Windows\\Load|Run,
  Environment\\UserInitMprLogonScript y ``User Shell Folders\\Startup``; en las vistas de 64 y 32 bits
  (las entradas idénticas en ambas vistas se informan una vez).
* ``service``: todos los servicios y controladores (``EnumServicesStatusEx`` + ``QueryServiceConfig``) y
  ``Parameters\\ServiceDll`` de los alojados en svchost. Las instancias por usuario se normalizan al nombre
  de la plantilla. Las observaciones de servicios llevan ``ImagePath`` y ``ServiceDll`` (ruta del binario,
  sin argumentos y con ``\\SystemRoot``/``%SystemRoot%`` resueltos con la API) y, si cambió, ``ChangedParts``.
* ``scheduled_task``: API COM del Programador de tareas (incluidas las ocultas) más ``TaskCache\\Tree``. Una
  clave del Tree sin ``Tasks\\{Id}`` es "HUERFANA:" (se registra, sin regla); sin valor ``SD`` u omitida por la
  API (confirmado con ``GetFolder(padre).GetTask(nombre)``) es "OCULTA:" (TG-PER-011). Lo segundo solo con
  la lista completa (elevado/SYSTEM y sin llegar al tope de tareas). Una tarea ilegible es un elemento
  "ILEGIBLE:" (no un fallo del tipo).
* ``startup_folder``: Inicio común (``SHGetKnownFolderPath``), la Startup por defecto de cada perfil
  (``ProfileList``, ruta validada) y la carpeta Inicio EFECTIVA de cada usuario con hive cargado
  (``User Shell Folders\\Startup``: solo se expande ``%USERPROFILE%`` con el perfil validado; cualquier otra
  variable o una ruta no local es un elemento "ILEGIBLE:"). Los directorios se listan y los archivos se
  abren con ``NtCreateFile`` + ``OBJ_DONT_REPARSE`` (ningún enlace de la ruta se sigue, sin carreras) y
  ``FILE_OPEN_REQUIRING_OPLOCK`` (un archivo con un oplock ajeno no bloquea: es "BLOQUEADO:" en cada ciclo,
  con tamaño + fecha + índice + ChangeTime como base; nunca se reutiliza un hash anterior). Un punto de
  reanálisis es "ILEGIBLE:". Una carpeta Inicio redirigida fuera del perfil validado del usuario no se
  lista ("ILEGIBLE:"; evita que SYSTEM con SeBackupPrivilege lea por cuenta del usuario) y las carpetas
  redirigidas nunca se abren con intención de copia de seguridad. Los ``.lnk`` se analizan en Python puro
  desde los bytes ya leídos (``tangie.collectors.lnkparse``); uno incoherente es "LNK no válido" y uno
  cuyos destinos discrepan (o solo de red/variable/lista de IDs) es "LNK ambiguo:".
* ``wmi_subscription``: filtros, consumidores de línea de comandos y de script y enlaces de TODOS los
  espacios de nombres (``__NAMESPACE`` desde ``root``, profundidad ≤ 3, ≤ 64 espacios) con un plazo duro.

Lo que SYSTEM no puede leer (un usuario puede denegarle el acceso a sus claves o archivos) se reintenta
con ``SeBackupPrivilege`` (``REG_OPTION_BACKUP_RESTORE`` / ``FILE_OPEN_FOR_BACKUP_INTENT``) y, si aun así
falla, es un elemento "ILEGIBLE: acceso denegado a SYSTEM" (clave = contenedor + ``\\(DENEGADO)``). Al
llegar a un tope (256 entradas de una carpeta, 4096 valores o subclaves) se añade "TRUNCADO: más de N
entradas". ILEGIBLE/BLOQUEADO/TRUNCADO/LNK no válido los detecta TG-PER-013. Bajo un contenedor que falló
(o truncado) no se deducen eliminaciones; tampoco bajo ``HKU\\<sid>`` de un hive que no está cargado.

Los trabajos COM (tareas y WMI) van a UN hilo persistente por colector (``BoundedCaller`` persistente,
COM inicializado una vez); si un trabajo se bloquea, ese hilo se abandona (se cuenta, máximo 4) y se crea
otro. Los objetos COM se liberan dentro del trabajo.

Diferencias: ``known_items`` (``(kind, key) -> sha256``) y ``learned_kinds`` (tipos que ya completaron su
aprendizaje; ambos los persiste y carga el servicio, H1g: ``stats()['learned_kinds']``). Un tipo que no ha
aprendido toma su PRIMERA instantánea (completa o parcial) como línea base sin observaciones; después:
añadido -> 1, eliminado -> 2, cambiado -> 3 con ``PreviousData`` si se vio en esta ejecución. Máximo
``MAX_OBS_PER_CYCLE`` observaciones por ciclo (lo que no cabe se reintenta). Límites documentados: un
elemento eliminado sigue en el almacenamiento y se vuelve a informar tras reiniciar; un archivo
permanentemente bloqueado se informa como BLOQUEADO tras reiniciar (no hay hash previo en memoria).
"""

from __future__ import annotations

import hashlib
import logging
import ntpath
import re
import time
import winreg
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Final, Iterable, Mapping, Protocol, Sequence

import pythoncom
import pywintypes
import win32api
import win32con
import win32event
import win32service

from tangie.collectors.base import RecordSink
from tangie.collectors.lnkparse import MAX_LNK_BYTES, LnkError, ambiguity, parse_lnk
from tangie.collectors.synthetic import BoundedCaller, SyntheticCollector, WorkerBusy, WorkerTimeout, utc_now
from tangie.common import privileges, win32util, winpaths
from tangie.common.config import TangieConfig
from tangie.common.models import sanitize_text
from tangie.common.win32util import (
    DirectoryIsReparse,
    DirectoryTruncated,
    FileMeta,
    FileRead,
    OplockError,
)
from tangie.detection.fields import PERSISTENCE_ADDED, PERSISTENCE_CHANGED, PERSISTENCE_REMOVED
from tangie.storage.records import PERSISTENCE_KINDS, PersistenceRecord
from tangie.sysmon.registry import KEY_NOTIFY_64

log = logging.getLogger("tangie.collectors.persistence")

NAME: Final = "persistence"
PROVIDER: Final = "Tangie-EDR.Persistence"
KINDS: Final[tuple[str, ...]] = ("run_key", "service", "scheduled_task", "startup_folder", "wmi_subscription")

MAX_DATA: Final = 16384
MAX_KEY: Final = 1024
MAX_OBS_PER_CYCLE: Final = 200
MAX_ITEMS_PER_KIND: Final = 20000
MAX_PREVIOUS_DATA: Final = 4096
MAX_BINARY_BYTES: Final = 4096
MAX_REG_ENTRIES: Final = 4096
MAX_SERVICES: Final = 4096
MAX_TASKS: Final = 5000
MAX_TREE_NODES: Final = 20000
MAX_TREE_DEPTH: Final = 16
MAX_HIDDEN_CONFIRM: Final = 64
MAX_PROFILES: Final = 64
MAX_STARTUP_ENTRIES: Final = 256
MAX_WMI_ROWS: Final = 1000
MAX_WMI_NAMESPACES: Final = 64
MAX_WMI_DEPTH: Final = 3
MAX_HASH_BYTES: Final = 64 * 1024 * 1024
TASK_BUDGET_SECONDS: Final = 60.0
WMI_TIMEOUT_SECONDS: Final = 60.0  # plazo duro del trabajo COM
WMI_SOFT_BUDGET_SECONDS: Final = 40.0  # presupuesto blando: se devuelve lo reunido hasta entonces
STARTUP_BUDGET_SECONDS: Final = 30.0
FILE_HASH_TIMEOUT_SECONDS: Final = 5.0
EVENT_MIN_GAP_SECONDS: Final = 60.0
EVENT_DEBOUNCE_SECONDS: Final = 2.0
_WORKER_GRACE_SECONDS: Final = 15.0

UNREADABLE: Final = "ILEGIBLE:"
BLOCKED: Final = "BLOQUEADO:"
TRUNCATED: Final = "TRUNCADO:"
BAD_LNK: Final = "LNK no válido"
AMBIGUOUS_LNK: Final = "LNK ambiguo:"
HIDDEN: Final = "OCULTA:"
ORPHAN: Final = "HUERFANA:"
DENIED_SUFFIX: Final = "\\(DENEGADO)"
DENIED_DATA: Final = "ILEGIBLE: acceso denegado a SYSTEM"
WMI_DENIED_DATA: Final = "ILEGIBLE: espacio de nombres WMI denegado a SYSTEM"
BACKUP_NOTE: Final = (
    "SeBackupPrivilege no disponible (proceso sin elevar): lo que un usuario oculte a SYSTEM aparece como ILEGIBLE"
)

_SID_RE: Final = re.compile(r"S-1-5-21(-[0-9]{1,10}){3,5}", re.ASCII)
_INSTANCE_SUFFIX_RE: Final = re.compile(r"_[0-9a-fA-F]{4,8}$", re.ASCII)
_BINARY_END_RE: Final = re.compile(r"\.(exe|sys|dll|com|scr|cpl|ocx)(?=[\s,]|$)", re.IGNORECASE)
_USERPROFILE_RE: Final = re.compile(r"%userprofile%", re.IGNORECASE)
_START_TYPES: Final = {0: "boot", 1: "system", 2: "auto", 3: "manual", 4: "disabled"}
_TRIGGER_TYPES: Final = {
    0: "event", 1: "time", 2: "daily", 3: "weekly", 4: "monthly", 5: "monthlydow", 6: "idle",
    7: "registration", 8: "boot", 9: "logon", 11: "session",
}  # fmt: skip
_ATTR_DIRECTORY: Final = 0x10
_ATTR_REPARSE: Final = 0x400

_RUN_PATHS: Final[tuple[str, ...]] = (
    r"Software\Microsoft\Windows\CurrentVersion\Run",
    r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
    r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
)
_RUNONCEEX_PATH: Final = r"Software\Microsoft\Windows\CurrentVersion\RunOnceEx"
_WINLOGON_PATH: Final = r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon"
_WINDOWS_PATH: Final = r"Software\Microsoft\Windows NT\CurrentVersion\Windows"
_ENVIRONMENT_PATH: Final = "Environment"
_USER_SHELL_FOLDERS: Final = r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
_PROFILELIST: Final = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"
_TASK_TREE: Final = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree"
_TASK_TASKS: Final = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks"
_SERVICES_PATH: Final = r"SYSTEM\CurrentControlSet\Services"
_USER_STARTUP: Final = r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"

WMI_CLASSES: Final[dict[str, tuple[str, ...]]] = {
    "__EventFilter": ("Name", "Query", "QueryLanguage", "EventNamespace"),
    "CommandLineEventConsumer": ("Name", "CommandLineTemplate", "ExecutablePath", "WorkingDirectory"),
    "ActiveScriptEventConsumer": ("Name", "ScriptingEngine", "ScriptFileName", "ScriptText"),
    "__FilterToConsumerBinding": ("Filter", "Consumer"),
}
WMI_ROOT: Final = "root"

Item = tuple[str, str]  # (datos saneados y acotados, sha256 en minúsculas)
Snapshot = dict[tuple[str, str], Item]


class SnapshotTimeout(Exception):
    """La instantánea de un tipo superó su presupuesto de tiempo."""


class SnapshotError(Exception):
    """La instantánea de un tipo falló por completo (no se interpreta como eliminación)."""


@dataclass
class Problems:
    """Fallos PARCIALES de una instantánea.

    ``failed``: prefijos de clave (en minúsculas, acabados en ``\\`` o ``:``) bajo los que no se deducen
    eliminaciones; ``whole``: no deducir ninguna eliminación del tipo; ``loaded_sids``: hives de usuario
    cargados (las claves ``HKU\\<sid>`` de hives no cargados se conservan).
    """

    errors: list[str] = field(default_factory=list)
    failed: set[str] = field(default_factory=set)
    whole: bool = False
    loaded_sids: frozenset[str] | None = None
    visited: frozenset[str] | None = None  # WMI con tope: espacios de nombres revisados

    def fail(self, prefix: str, text: str) -> None:
        self.errors.append(text)
        self.failed.add(prefix.casefold())

    def fail_all(self, text: str) -> None:
        self.errors.append(text)
        self.whole = True

    @property
    def partial(self) -> bool:
        return bool(self.errors) or self.whole or bool(self.failed)

    def suppresses(self, kind: str, key: str) -> bool:
        if self.whole:
            return True
        folded = key.casefold()
        if any(folded.startswith(p) or folded + "\\" == p for p in self.failed):
            return True
        if self.visited is not None and folded.split(":", 1)[0] not in self.visited:
            return True
        if kind == "run_key" and self.loaded_sids is not None:
            sid = _hku_sid(key)
            if sid is not None and sid not in self.loaded_sids:
                return True  # SEC-02: hive no cargado; no es una eliminación
        return False


def _hku_sid(key: str) -> str | None:
    for prefix in ("HKU\\", "HKU(x86)\\"):
        if key.startswith(prefix):
            return key[len(prefix) :].split("\\", 1)[0]
    return None


# --- utilidades de datos ---------------------------------------------------------------------


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def make_item(data: str, basis: str | None = None) -> Item:
    """``(datos saneados ≤ 16 KiB, sha256)``; el hash cubre ``basis`` (o los datos completos)."""
    return (sanitize_text(data, MAX_DATA), _sha(data if basis is None else basis))


def fit_key(key: str) -> str:
    """Clave saneada de como mucho 1024 caracteres (si se recorta, con un sufijo que la hace única)."""
    clean = sanitize_text(key, MAX_KEY * 8)
    if len(clean) <= MAX_KEY:
        return clean
    return clean[: MAX_KEY - 10] + "~" + _sha(clean)[:8]


def render_value(value: Any, regtype: int) -> str:
    """Texto de un valor del registro: SZ/EXPAND_SZ sin expandir, MULTI_SZ con " | ", números en hex, binario en hex."""
    if value is None:
        return ""
    if regtype in (winreg.REG_SZ, winreg.REG_EXPAND_SZ):
        return str(value)
    if regtype == winreg.REG_MULTI_SZ and isinstance(value, (list, tuple)):
        return " | ".join(str(v) for v in value)
    if regtype in (winreg.REG_DWORD, winreg.REG_DWORD_BIG_ENDIAN) and isinstance(value, int):
        return f"0x{value & 0xFFFFFFFF:08x}"
    if regtype == winreg.REG_QWORD and isinstance(value, int):
        return f"0x{value & 0xFFFFFFFFFFFFFFFF:016x}"
    if isinstance(value, (bytes, bytearray)):
        cut = bytes(value[:MAX_BINARY_BYTES]).hex()
        return "hex:" + cut + ("..." if len(value) > MAX_BINARY_BYTES else "")
    return str(value)


def _value_basis(value: Any, regtype: int) -> str:
    if isinstance(value, (bytes, bytearray)):
        return f"{regtype}|bin|{hashlib.sha256(bytes(value)).hexdigest()}"
    return f"{regtype}|{render_value(value, regtype)}"


def _iso_ns(ns: int) -> str:
    try:
        return datetime.fromtimestamp(ns / 1e9, tz=timezone.utc).isoformat(timespec="seconds")
    except (OverflowError, OSError, ValueError):
        return "?"


def _denied_item(container: str, exc: BaseException | None = None) -> tuple[str, Item]:
    if exc is None or isinstance(exc, PermissionError):
        data = DENIED_DATA
    else:
        data = f"{UNREADABLE} no se pudo leer ({type(exc).__name__})"
    return fit_key(container + DENIED_SUFFIX), make_item(data)


def _truncated_item(container: str, limit: int) -> tuple[str, Item]:
    return fit_key(container + "\\(TRUNCADO)"), make_item(f"{TRUNCATED} más de {limit} entradas")


NONCANONICAL: Final = "(no canónica) "
LAUNCHERS: Final = frozenset({
    "cmd.exe", "powershell.exe", "pwsh.exe", "rundll32.exe", "regsvr32.exe", "mshta.exe", "wscript.exe",
    "cscript.exe", "msiexec.exe", "certutil.exe", "bitsadmin.exe", "schtasks.exe",
})  # fmt: skip


def _canonical(path: str) -> str:
    """``ntpath.normpath``; si queda algún ``..`` (o no es absoluta) se marca como no canónica (nunca de confianza)."""
    if not path:
        return path
    norm = ntpath.normpath(path)
    if ".." in norm.split("\\") or not (ntpath.isabs(norm) and ntpath.splitdrive(norm)[0]):
        return NONCANONICAL + path
    return norm


def expand_system_path(raw: str, windir: str) -> str:
    """Resuelve ``\\SystemRoot``, ``%SystemRoot%``, ``%windir%``, ``\\??\\`` y ``system32\\`` relativo (sin entorno)
    y canonicaliza (``..`` restante -> "(no canónica)")."""
    path = raw.strip()
    low = path.casefold()
    win = windir.rstrip("\\")
    for prefix in ("\\systemroot\\", "%systemroot%\\", "%windir%\\"):
        if low.startswith(prefix):
            return _canonical(win + "\\" + path[len(prefix) :])
    if low.startswith("\\??\\"):
        return _canonical(path[4:])
    if low.startswith("system32\\") or low.startswith("syswow64\\"):
        return _canonical(win + "\\" + path)
    return _canonical(path)


def split_command(image_path: str) -> tuple[str, str]:
    """``(binario, argumentos)`` de un ``ImagePath`` (comillas respetadas; sin comillas, corta tras la extensión)."""
    text = image_path.strip()
    if text.startswith('"'):
        end = text.find('"', 1)
        if end < 0:
            return text[1:], ""
        return text[1:end], text[end + 1 :].strip()
    match = _BINARY_END_RE.search(text)
    if match:
        return text[: match.end()], text[match.end() :].strip()
    return text, ""


def _svchost_args(binary: str, args: str) -> bool:
    """Solo ``...\\System32\\svchost.exe -k <grupo>`` (con ``-p`` y ``-s <nombre>`` opcionales) es de confianza."""
    if ntpath.basename(binary).casefold() != "svchost.exe" or ntpath.basename(ntpath.dirname(binary)).casefold() != "system32":
        return False
    tokens = args.split()
    if len(tokens) < 2 or tokens[0].casefold() != "-k" or tokens[1].startswith(("-", "/")):
        return False
    rest = tokens[2:]
    while rest:
        if rest[0].casefold() == "-p":
            rest = rest[1:]
        elif rest[0].casefold() == "-s" and len(rest) >= 2 and not rest[1].startswith(("-", "/")):
            rest = rest[2:]
        else:
            return False
    return True


def service_command(image_path: str, windir: str) -> tuple[str, str, bool]:
    """``(binario canónico, argumentos, lanzador)``.

    ``lanzador`` es verdadero si el binario es un intérprete o LOLBin (cmd, powershell, rundll32...) o si
    lleva argumentos que no son ``svchost -k <grupo>``: así la exención de System32 de TG-PER-012 no la
    aprovecha ``C:\\Windows\\System32\\cmd.exe /c <carga>``.
    """
    text = image_path.strip()
    binary, args = split_command(text)
    path = expand_system_path(binary, windir)
    name = ntpath.basename(path).casefold()
    stem, ext = ntpath.splitext(name)
    launcher = (
        name in LAUNCHERS
        or stem + ".exe" in LAUNCHERS  # "cmd" sin extensión también es cmd.exe
        or ext not in (".exe", ".dll", ".sys")  # sin extensión ejecutable reconocida: no se sabe qué se ejecuta
        or (bool(args) and not _svchost_args(path, args))
    )
    # Sin comillas y con espacios: el cargador podría probar otros cortes; solo se admite svchost -k <grupo>.
    if not text.startswith('"') and any(c.isspace() for c in text) and not _svchost_args(path, args):
        launcher = True
    return path, args, launcher


def service_binary(image_path: str, windir: str) -> str:
    """Ruta del binario de un ``ImagePath`` (sin comillas ni argumentos, rutas del sistema resueltas)."""
    return service_command(image_path, windir)[0]


# --- registro -------------------------------------------------------------------------------


class RegList(list):  # type: ignore[type-arg]
    """Lista de valores o subclaves que marca si se cortó en el tope."""

    truncated: bool = False
    total: int = 0


class RegistryReader(Protocol):
    """Lectura del registro (solo lectura). ``FileNotFoundError`` si la clave no existe."""

    def subkeys(self, hive: str, path: str, view: int = 64) -> list[str]: ...

    def values(self, hive: str, path: str, view: int = 64) -> list[tuple[str, Any, int]]: ...


class WinRegistry:
    """Lectura real con ``winreg`` (HKLM y HKU; vistas de 64 y 32 bits).

    Si la apertura normal se deniega se reintenta con ``REG_OPTION_BACKUP_RESTORE`` (con SeBackupPrivilege
    activo, SYSTEM lee aunque un usuario le haya quitado el permiso en sus propias claves).
    """

    _ROOTS = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKU": winreg.HKEY_USERS}

    def __init__(self, max_entries: int = MAX_REG_ENTRIES) -> None:
        self._max = max_entries

    def _open(self, hive: str, path: str, view: int) -> Any:
        flag = winreg.KEY_WOW64_64KEY if view == 64 else winreg.KEY_WOW64_32KEY
        root = self._ROOTS[hive]
        try:
            return winreg.OpenKey(root, path, 0, winreg.KEY_READ | flag)
        except PermissionError:
            return winreg.OpenKey(root, path, winreg.REG_OPTION_BACKUP_RESTORE, winreg.KEY_READ | flag)

    def subkeys(self, hive: str, path: str, view: int = 64) -> list[str]:
        with self._open(hive, path, view) as key:
            count = winreg.QueryInfoKey(key)[0]
            names = RegList()
            names.total = count
            names.truncated = count > self._max
            for index in range(min(count, self._max)):
                try:
                    names.append(winreg.EnumKey(key, index))
                except OSError:
                    break
            return names

    def values(self, hive: str, path: str, view: int = 64) -> list[tuple[str, Any, int]]:
        with self._open(hive, path, view) as key:
            count = winreg.QueryInfoKey(key)[1]
            out = RegList()
            out.total = count
            out.truncated = count > self._max
            for index in range(min(count, self._max)):
                try:
                    out.append(winreg.EnumValue(key, index))
                except OSError:
                    break
            return out


def _truncated(lst: object) -> bool:
    return bool(getattr(lst, "truncated", False))


def user_sids(reg: RegistryReader, errors: list[str] | None = None) -> list[str]:
    """SIDs de usuario (``S-1-5-21-*``) con el hive cargado en HKEY_USERS (sin ``_Classes``)."""
    try:
        names = reg.subkeys("HKU", "", 64)
    except OSError as exc:
        if errors is not None:
            errors.append(f"no se pudo enumerar HKEY_USERS ({type(exc).__name__})")
        raise
    return sorted(n for n in names if _SID_RE.fullmatch(n))


def _loaded_sids(reg: RegistryReader) -> list[str]:
    try:
        return user_sids(reg)
    except OSError:
        return []


# --- servicios -----------------------------------------------------------------------------------


@dataclass(frozen=True)
class ServiceInfo:
    name: str
    service_type: int
    start_type: int
    image_path: str
    account: str
    readable: bool = True


class ServiceApi(Protocol):
    def list_services(self) -> list[ServiceInfo]: ...


class Win32ServiceApi:
    def list_services(self) -> list[ServiceInfo]:
        scm = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_ENUMERATE_SERVICE)
        try:
            entries = win32service.EnumServicesStatusEx(
                scm, win32service.SERVICE_WIN32 | win32service.SERVICE_DRIVER, win32service.SERVICE_STATE_ALL
            )
            out: list[ServiceInfo] = []
            for entry in entries[: MAX_SERVICES + 1]:
                name = str(entry["ServiceName"])
                stype = int(entry["ServiceType"])
                try:
                    handle = win32service.OpenService(scm, name, win32service.SERVICE_QUERY_CONFIG)
                    try:
                        cfg = win32service.QueryServiceConfig(handle)
                    finally:
                        win32service.CloseServiceHandle(handle)
                except pywintypes.error:
                    out.append(ServiceInfo(name, stype, -1, "", "", readable=False))
                    continue
                out.append(ServiceInfo(name, stype, int(cfg[1]), str(cfg[3]), str(cfg[7] or "")))
            return out
        finally:
            win32service.CloseServiceHandle(scm)


# --- tareas programadas ----------------------------------------------------------------------------


@dataclass(frozen=True)
class TaskInfo:
    path: str
    data: str
    ok: bool = True  # False: la tarea no se pudo leer (``data`` empieza por ILEGIBLE:)
    folder: str = "\\"


class TaskApi(Protocol):
    def list_tasks(self, expired: Callable[[], bool]) -> list[TaskInfo]:
        """Todas las tareas (incluidas las ocultas; como mucho ``MAX_TASKS``). ``SnapshotTimeout`` si ``expired()``."""
        ...

    def get_task(self, path: str) -> TaskInfo | None:
        """La tarea por consulta directa (``GetFolder(padre).GetTask(nombre)``); ``None`` si no existe."""
        ...


class ComTaskApi:
    """Programador de tareas por COM (``Schedule.Service``). Se ejecuta en el trabajador COM persistente."""

    def list_tasks(self, expired: Callable[[], bool]) -> list[TaskInfo]:
        import win32com.client

        service = win32com.client.Dispatch("Schedule.Service")
        try:
            service.Connect()
            out: list[TaskInfo] = []
            stack: list[tuple[Any, int]] = [(service.GetFolder("\\"), 0)]
            while stack:
                folder, depth = stack.pop()
                if expired():
                    raise SnapshotTimeout("tareas programadas")
                folder_path = str(folder.Path)
                tasks = folder.GetTasks(1)  # TASK_ENUM_HIDDEN
                for index in range(1, int(tasks.Count) + 1):
                    if expired():
                        raise SnapshotTimeout("tareas programadas")
                    if len(out) >= MAX_TASKS:
                        return out
                    out.append(self._safe_describe(tasks, index, folder_path))
                if depth < MAX_TREE_DEPTH:
                    subs = folder.GetFolders(0)
                    for index in range(1, int(subs.Count) + 1):
                        stack.append((subs.Item(index), depth + 1))
                del tasks, folder
            return out
        finally:
            del service  # los objetos COM se liberan dentro del trabajo (QA-01)

    def get_task(self, path: str) -> TaskInfo | None:
        import win32com.client

        parent, _, name = path.rpartition("\\")
        service = win32com.client.Dispatch("Schedule.Service")
        try:
            service.Connect()
            try:
                folder = service.GetFolder(parent or "\\")
                task = folder.GetTask(name)
            except pywintypes.com_error:
                return None
            return self._describe(task, parent or "\\")
        finally:
            del service

    def _safe_describe(self, tasks: Any, index: int, folder_path: str) -> TaskInfo:
        try:
            return self._describe(tasks.Item(index), folder_path)
        except pywintypes.com_error as exc:
            base = folder_path.rstrip("\\")
            return TaskInfo(
                f"{base}\\(ilegible #{index})", f"{UNREADABLE} tarea no legible (0x{exc.hresult & 0xFFFFFFFF:08x})",
                ok=False, folder=folder_path,
            )  # fmt: skip

    @staticmethod
    def _describe(task: Any, folder_path: str) -> TaskInfo:
        path = str(task.Path)
        enabled = "1" if bool(task.Enabled) else "0"
        try:
            definition = task.Definition
            actions: list[str] = []
            collection = definition.Actions
            for i in range(1, min(int(collection.Count), 32) + 1):
                action = collection.Item(i)
                kind = int(action.Type)
                if kind == 0:
                    actions.append(f"exec: {action.Path} {action.Arguments or ''}".rstrip())
                elif kind == 5:
                    actions.append(f"com: {action.ClassId}")
                else:
                    actions.append(f"tipo {kind}")
            principal = definition.Principal
            user = str(principal.UserId or principal.GroupId or "")
            level = "highest" if int(principal.RunLevel) == 1 else "limited"
            triggers: list[str] = []
            trig = definition.Triggers
            for i in range(1, min(int(trig.Count), 32) + 1):
                triggers.append(_TRIGGER_TYPES.get(int(trig.Item(i).Type), "otro"))
            hidden = "1" if bool(definition.Settings.Hidden) else "0"
            body = (
                f"enabled={enabled}; actions=[{']['.join(actions)}]; user={user}; "
                f"runlevel={level}; triggers={','.join(triggers)}; hidden={hidden}"
            )
        except pywintypes.com_error:
            body = f"enabled={enabled}; (definición no accesible)"
        return TaskInfo(path, body, folder=folder_path)


# --- archivos de las carpetas Inicio -------------------------------------------------------------------


@dataclass(frozen=True)
class FileEntry:
    name: str
    is_dir: bool
    is_reparse: bool
    size: int
    mtime_ns: int


class FileApi(Protocol):
    def list_dir(self, path: str) -> list[FileEntry]:
        """Entradas (≤ ``MAX_STARTUP_ENTRIES``). ``FileNotFoundError``, ``PermissionError``,
        ``DirectoryIsReparse`` o ``DirectoryTruncated`` (con las primeras entradas)."""
        ...

    def read(self, path: str, keep_bytes: int) -> FileRead:
        """Hash y (si cabe) contenido desde un handle sin enlaces. ``OplockError`` si está bloqueado."""
        ...

    def stat(self, path: str) -> FileMeta: ...


class Win32FileApi:
    """Archivos con ``NtCreateFile`` + ``OBJ_DONT_REPARSE`` (``tangie.common.win32util``)."""

    def __init__(self) -> None:
        self.backup = False

    @staticmethod
    def _entry(e: win32util.DirEntry) -> FileEntry:
        return FileEntry(
            e.name, bool(e.attributes & _ATTR_DIRECTORY), bool(e.attributes & _ATTR_REPARSE), e.size, e.mtime_ns
        )

    def list_dir(self, path: str) -> list[FileEntry]:
        try:
            raw = win32util.list_dir_nofollow(path, MAX_STARTUP_ENTRIES, backup=self.backup)
        except DirectoryTruncated as exc:
            raise DirectoryTruncated([self._entry(e) for e in exc.entries], exc.total) from None  # type: ignore[misc]
        return [self._entry(e) for e in raw]

    def read(self, path: str, keep_bytes: int) -> FileRead:
        return win32util.read_hash_nofollow(
            path, MAX_HASH_BYTES, keep_bytes=keep_bytes, require_oplock=True, backup=self.backup
        )

    def stat(self, path: str) -> FileMeta:
        return win32util.stat_file_nofollow(path, backup=self.backup)


# --- WMI -----------------------------------------------------------------------------------------------


class WmiNotFound(Exception):
    """El espacio de nombres o la clase no existen (no es un error: no hay elementos)."""


class WmiApi(Protocol):
    def query(self, namespace: str, class_name: str, props: Sequence[str]) -> list[dict[str, str]]: ...

    def namespaces(self, namespace: str) -> list[str]:
        """Nombres de los espacios hijos (``__NAMESPACE``)."""
        ...


class ComWmiApi:
    """WMI por COM (``WbemScripting.SWbemLocator``), semisíncrono. Se ejecuta en el trabajador COM persistente."""

    _FLAGS = 0x10 | 0x20  # wbemFlagReturnImmediately | wbemFlagForwardOnly
    _NOT_FOUND = frozenset({0x8004100E, 0x80041010})  # WBEM_E_INVALID_NAMESPACE, WBEM_E_INVALID_CLASS
    # WBEM_E_ACCESS_DENIED, E_ACCESSDENIED, WBEM_E_ENCRYPTED_CONNECTION_REQUIRED
    _DENIED = frozenset({0x80041003, 0x80070005, 0x80041087})

    def _rows(self, namespace: str, wql: str, props: Sequence[str]) -> list[dict[str, str]]:
        import win32com.client

        locator = win32com.client.Dispatch("WbemScripting.SWbemLocator")
        services = rows = obj = None
        try:
            services = locator.ConnectServer(".", namespace)
            rows = services.ExecQuery(wql, "WQL", self._FLAGS)
            out: list[dict[str, str]] = []
            for obj in rows:
                if len(out) >= MAX_WMI_ROWS:
                    break
                row: dict[str, str] = {}
                for prop in props:
                    try:
                        value = getattr(obj, prop)
                    except (AttributeError, pywintypes.com_error):
                        value = None
                    row[prop] = "" if value is None else str(value)
                out.append(row)
            return out
        except pywintypes.com_error as exc:
            codes = {int(exc.hresult) & 0xFFFFFFFF}
            if exc.excepinfo and len(exc.excepinfo) > 5 and isinstance(exc.excepinfo[5], int):
                codes.add(exc.excepinfo[5] & 0xFFFFFFFF)
            if codes & self._NOT_FOUND:
                raise WmiNotFound(namespace) from exc
            if codes & self._DENIED:
                raise PermissionError(5, f"WMI {namespace}: acceso denegado") from exc
            raise
        finally:
            del obj, rows, services, locator  # liberar COM dentro del trabajo (QA-01)

    def query(self, namespace: str, class_name: str, props: Sequence[str]) -> list[dict[str, str]]:
        return self._rows(namespace, f"SELECT * FROM {class_name}", props)

    def query_namespace(
        self, namespace: str, classes: Mapping[str, Sequence[str]]
    ) -> list[tuple[str, list[dict[str, str]], BaseException | None]]:
        """Todas las clases de un espacio con UNA conexión (una conexión denegada cuesta segundos)."""
        import win32com.client

        locator = win32com.client.Dispatch("WbemScripting.SWbemLocator")
        services = None
        try:
            try:
                services = locator.ConnectServer(".", namespace)
            except pywintypes.com_error as exc:
                err = self._classify(exc, namespace)
                return [(name, [], err) for name in classes]
            out: list[tuple[str, list[dict[str, str]], BaseException | None]] = []
            for class_name, props in classes.items():
                rows = obj = None
                try:
                    rows = services.ExecQuery(f"SELECT * FROM {class_name}", "WQL", self._FLAGS)
                    found: list[dict[str, str]] = []
                    for obj in rows:
                        if len(found) >= MAX_WMI_ROWS:
                            break
                        found.append({p: self._prop(obj, p) for p in props})
                    out.append((class_name, found, None))
                except pywintypes.com_error as exc:
                    err = self._classify(exc, namespace)
                    out.append((class_name, [], None if isinstance(err, WmiNotFound) else err))
                finally:
                    del obj, rows
            return out
        finally:
            del services, locator  # liberar COM dentro del trabajo (QA-01)

    @staticmethod
    def _prop(obj: Any, prop: str) -> str:
        try:
            value = getattr(obj, prop)
        except (AttributeError, pywintypes.com_error):
            return ""
        return "" if value is None else str(value)

    def _classify(self, exc: pywintypes.com_error, namespace: str) -> BaseException:
        codes = {int(exc.hresult) & 0xFFFFFFFF}
        if exc.excepinfo and len(exc.excepinfo) > 5 and isinstance(exc.excepinfo[5], int):
            codes.add(exc.excepinfo[5] & 0xFFFFFFFF)
        if codes & self._NOT_FOUND:
            return WmiNotFound(namespace)
        if codes & self._DENIED:
            return PermissionError(5, f"WMI {namespace}: acceso denegado")
        return exc

    def namespaces(self, namespace: str) -> list[str]:
        return [r["Name"] for r in self._rows(namespace, "SELECT Name FROM __NAMESPACE", ("Name",)) if r["Name"]]


# --- instantáneas ----------------------------------------------------------------------------------------


def _never() -> bool:
    return False


@dataclass(frozen=True)
class WmiWalk:
    """Resultado del recorrido WMI: espacios encontrados, revisados, filas por clase y si fue parcial."""

    found: list[str]
    visited: list[str]
    results: list[tuple[str, str, list[dict[str, str]], BaseException | None]]
    truncated: bool  # más espacios que MAX_WMI_NAMESPACES
    incomplete: bool  # presupuesto blando agotado o parada


def _enter_backup_privilege() -> bool:
    """Activa SeBackupPrivilege en el hilo actual (``ImpersonateSelf``); ``False`` sin elevar."""
    return privileges.enter_thread_privilege("SeBackupPrivilege")


class Snapshotter:
    """Las cinco instantáneas. Cada método se llama como su tipo, recibe un ``Problems`` y devuelve
    ``{(kind, key): (datos, sha256)}``. Un fallo total lanza ``SnapshotError``/``SnapshotTimeout``."""

    _stopping: Callable[[], bool] = staticmethod(_never)

    def __init__(
        self,
        reg: RegistryReader | None = None,
        services: ServiceApi | None = None,
        tasks: TaskApi | None = None,
        wmi: WmiApi | None = None,
        files: FileApi | None = None,
        *,
        monotonic: Callable[[], float] = time.monotonic,
        stopping: Callable[[], bool] = _never,
        task_listing_complete: bool | None = None,
        system_drive: str | None = None,
        windows_dir: str | None = None,
        common_startup: Callable[[], str] = winpaths.common_startup_dir,
        com_caller: BoundedCaller | None = None,
        hash_caller: BoundedCaller | None = None,
        task_budget: float = TASK_BUDGET_SECONDS,
        wmi_timeout: float = WMI_TIMEOUT_SECONDS,
        wmi_soft_budget: float = WMI_SOFT_BUDGET_SECONDS,
        startup_budget: float = STARTUP_BUDGET_SECONDS,
        file_timeout: float = FILE_HASH_TIMEOUT_SECONDS,
        worker_grace: float = _WORKER_GRACE_SECONDS,
    ) -> None:
        self.reg: RegistryReader = reg if reg is not None else WinRegistry()
        self._services: ServiceApi = services if services is not None else Win32ServiceApi()
        self._tasks: TaskApi = tasks if tasks is not None else ComTaskApi()
        self._wmi: WmiApi = wmi if wmi is not None else ComWmiApi()
        self._files: FileApi = files if files is not None else Win32FileApi()
        self._mono = monotonic
        self._stopping = stopping
        self._listing_complete = task_listing_complete
        self._system_drive = system_drive
        self._windows_dir = windows_dir
        self._common_startup = common_startup
        self.com_caller = com_caller if com_caller is not None else BoundedCaller(com=True, name="tangie-com")
        # SEC (H1g): SeBackupPrivilege solo se activa en los hilos que lo necesitan (nunca en el proceso).
        self.hash_caller = (
            hash_caller
            if hash_caller is not None
            else BoundedCaller(
                name="tangie-hash",
                persistent=True,
                thread_init=_enter_backup_privilege,
                thread_exit=privileges.leave_thread_privilege,
            )
        )
        self._task_budget = task_budget
        self._wmi_timeout = wmi_timeout
        self._wmi_soft_budget = min(wmi_soft_budget, wmi_timeout)
        self._startup_budget = startup_budget
        self._file_timeout = file_timeout
        self._grace = worker_grace
        self.notes: dict[str, str] = {}
        self.hash_timeouts = 0
        self.task_listing_partial = False
        self.service_parts: dict[str, dict[str, str]] = {}
        self._effective: dict[str, str] = {}  # sid -> carpeta Inicio efectiva vista la última vez

    def enable_backup(self, enabled: bool) -> None:
        """Indica que SeBackupPrivilege está activo (aperturas con intención de copia de seguridad)."""
        if hasattr(self._files, "backup"):
            self._files.backup = enabled  # type: ignore[attr-defined]

    def close(self) -> None:
        for caller in (self.com_caller, self.hash_caller):
            try:
                caller.close()
            except Exception:  # noqa: BLE001
                log.debug("No se pudo cerrar un trabajador.", exc_info=True)

    def _windir(self) -> str:
        if self._windows_dir is None:
            self._windows_dir = winpaths.windows_dir()
        return self._windows_dir

    def _sids(self, p: Problems) -> list[str]:
        try:
            sids = user_sids(self.reg)
        except OSError as exc:
            p.fail_all(f"no se pudo enumerar HKEY_USERS ({type(exc).__name__})")
            p.loaded_sids = None
            return []
        p.loaded_sids = frozenset(sids)
        return sids

    # -- run_key ----------------------------------------------------------------------------

    def run_key(self, p: Problems) -> Snapshot:
        out: Snapshot = {}
        seen: dict[tuple[str, str, str], str] = {}
        sids = self._sids(p)
        targets: list[tuple[str, str, str]] = [("HKLM", "", "HKLM")]
        targets.extend(("HKU", f"{sid}\\", f"HKU\\{sid}") for sid in sids)
        for hive, prefix, label in targets:
            specs: list[tuple[str, frozenset[str] | None, bool]] = [(path, None, False) for path in _RUN_PATHS]
            specs.append((_RUNONCEEX_PATH, None, True))
            if hive == "HKLM":
                specs.append((_WINLOGON_PATH, frozenset({"shell", "userinit"}), False))
                specs.append((_USER_SHELL_FOLDERS, frozenset({"common startup"}), False))
            else:
                specs.append((_WINDOWS_PATH, frozenset({"load", "run"}), False))
                specs.append((_ENVIRONMENT_PATH, frozenset({"userinitmprlogonscript"}), False))
                specs.append((_USER_SHELL_FOLDERS, frozenset({"startup"}), False))
            for view in (64, 32):
                shown = label if view == 64 else label.replace(hive, f"{hive}(x86)", 1)
                for path, only, nested in specs:
                    self._read_run_values(hive, prefix, label, shown, path, only, nested, view, out, seen, p)
        return out

    def _read_run_values(
        self, hive: str, prefix: str, label: str, shown: str, path: str,
        only: frozenset[str] | None, nested: bool, view: int, out: Snapshot,
        seen: dict[tuple[str, str, str], str], p: Problems,
    ) -> None:  # fmt: skip
        full = prefix + path
        groups: list[tuple[str, str]] = [(full, path)]
        if nested:
            try:
                subs = self.reg.subkeys(hive, full, view)
            except FileNotFoundError:
                return
            except OSError as exc:
                self._unreadable(f"{shown}\\{path}", exc, out, p)
                return
            if _truncated(subs):
                self._truncate(f"{shown}\\{path}", MAX_REG_ENTRIES, out, p)
            groups.extend((f"{full}\\{sub}", f"{path}\\{sub}") for sub in subs)
        for reg_path, shown_path in groups:
            container = f"{shown}\\{shown_path}"
            try:
                values = self.reg.values(hive, reg_path, view)
            except FileNotFoundError:
                continue
            except OSError as exc:
                self._unreadable(container, exc, out, p)
                continue
            if _truncated(values):
                self._truncate(container, MAX_REG_ENTRIES, out, p)
            for name, value, regtype in values:
                if only is not None and name.casefold() not in only:
                    continue
                label_name = name or "(Default)"
                item = make_item(render_value(value, regtype), _value_basis(value, regtype))
                ident = (label, shown_path.casefold(), label_name.casefold())
                if view == 32:
                    if seen.get(ident) == item[1]:
                        continue  # clave compartida entre vistas: ya se informó en la vista de 64 bits
                else:
                    seen[ident] = item[1]
                if len(out) < MAX_ITEMS_PER_KIND:
                    out[("run_key", fit_key(f"{container}\\{label_name}"))] = item

    @staticmethod
    def _unreadable(container: str, exc: BaseException, out: Snapshot, p: Problems, kind: str = "run_key") -> None:
        key, item = _denied_item(container, exc)
        out[(kind, key)] = item
        p.fail(container + "\\", f"{container}: {type(exc).__name__}")

    @staticmethod
    def _truncate(container: str, limit: int, out: Snapshot, p: Problems, kind: str = "run_key") -> None:
        key, item = _truncated_item(container, limit)
        out[(kind, key)] = item
        p.fail(container + "\\", f"{container}: más de {limit} entradas")

    # -- service ----------------------------------------------------------------------------

    def service(self, p: Problems) -> Snapshot:
        try:
            services = self._services.list_services()
        except (OSError, pywintypes.error) as exc:
            raise SnapshotError(f"no se pudieron enumerar los servicios ({type(exc).__name__})") from exc
        out: Snapshot = {}
        parts_by_key: dict[str, dict[str, str]] = {}
        unreadable = 0
        if len(services) > MAX_SERVICES:
            key, item = _truncated_item("(servicios)", MAX_SERVICES)
            out[("service", key)] = item
            p.fail_all(f"más de {MAX_SERVICES} servicios")
            services = services[:MAX_SERVICES]
        for svc in services:
            if self._stopping():
                p.fail_all("instantánea interrumpida")
                break
            name = _INSTANCE_SUFFIX_RE.sub("", svc.name) if svc.service_type & 0x80 else svc.name
            key = fit_key(name)
            if ("service", key) in out:
                continue
            if not svc.readable:
                unreadable += 1
                dkey, ditem = _denied_item(name)
                out[("service", dkey)] = ditem
                p.fail(name + "\\", f"servicio {name} ilegible")
                continue
            parts = {
                "ImagePath": svc.image_path,
                "Start": _START_TYPES.get(svc.start_type, str(svc.start_type)),
                "Account": svc.account,
                "Type": f"0x{svc.service_type & ~0x80:x}",
            }
            if "svchost" in svc.image_path.casefold() and "\\" not in svc.name and "/" not in svc.name:
                dll = self._service_dll(svc.name, name, out, p)
                if dll:
                    parts["ServiceDll"] = dll
            data = "; ".join(f"{k}={v}" for k, v in parts.items())
            out[("service", key)] = make_item(data)
            parts_by_key[key] = parts
            if len(out) >= MAX_ITEMS_PER_KIND:
                break
        if unreadable:
            p.errors.append(f"{unreadable} servicios ilegibles")
        self.service_parts = parts_by_key
        return out

    def _service_dll(self, real_name: str, name: str, out: Snapshot, p: Problems) -> str:
        container = f"{name}\\Parameters"
        try:
            values = self.reg.values("HKLM", f"{_SERVICES_PATH}\\{real_name}\\Parameters", 64)
        except FileNotFoundError:
            return ""
        except OSError as exc:
            self._unreadable(container, exc, out, p, kind="service")
            p.failed.add(name.casefold() + "\\")
            return "(ilegible)"
        for vname, value, regtype in values:
            if vname.casefold() == "servicedll":
                return render_value(value, regtype)
        return ""

    # -- scheduled_task -----------------------------------------------------------------------

    def _complete_listing(self) -> bool:
        if self._listing_complete is not None:
            return self._listing_complete
        try:
            return bool(privileges.is_elevated())
        except (OSError, pywintypes.error):
            return False

    def scheduled_task(self, p: Problems) -> Snapshot:
        deadline = self._mono() + self._task_budget

        def expired() -> bool:
            return self._mono() > deadline or self._stopping()

        try:
            infos = self.com_caller.call(
                lambda _: self._tasks.list_tasks(expired), None,
                timeout=self._task_budget + self._grace, stop=self._stopping,
            )  # fmt: skip
        except (WorkerTimeout, SnapshotTimeout) as exc:
            raise SnapshotTimeout("tareas programadas") from exc
        except WorkerBusy as exc:
            raise SnapshotError("tareas programadas suspendidas: hay trabajadores COM bloqueados") from exc
        except (OSError, pywintypes.error, pythoncom.com_error) as exc:
            raise SnapshotError(f"no se pudo usar el Programador de tareas ({type(exc).__name__})") from exc
        out: Snapshot = {}
        listed: set[str] = set()
        for info in infos:
            out[("scheduled_task", fit_key(info.path))] = make_item(info.data)
            if info.ok:
                listed.add(info.path.casefold())
            else:
                p.fail(info.folder.rstrip("\\") + "\\", f"tarea ilegible en {info.folder}")
        truncated = len(infos) >= MAX_TASKS
        if truncated:
            key, item = _truncated_item("", MAX_TASKS)
            out[("scheduled_task", key)] = item
            p.fail_all(f"más de {MAX_TASKS} tareas")
        complete = self._complete_listing() and not truncated
        self.task_listing_partial = not complete
        if not self._complete_listing():
            self.notes["tasks"] = "enumeración de tareas parcial (sin privilegios): no se comprueban las tareas no listadas"
        else:
            self.notes.pop("tasks", None)
        task_ids = self._task_ids(p)
        candidates: list[tuple[str, str]] = []
        for path, task_id, has_sd in self._tree_tasks(out, p):
            key = ("scheduled_task", fit_key(path))
            if task_ids is not None and task_id.casefold() not in task_ids:
                out[key] = make_item(f"{ORPHAN} clave del Tree sin entrada en TaskCache\\Tasks; Id={task_id}")
            elif not has_sd:
                out[key] = make_item(f"{HIDDEN} sin descriptor de seguridad (SD); Id={task_id}")
            elif complete and path.casefold() not in listed:
                candidates.append((path, task_id))
        if candidates:
            self._confirm_hidden(candidates, out, p)
        return out

    def _task_ids(self, p: Problems) -> set[str] | None:
        try:
            ids = self.reg.subkeys("HKLM", _TASK_TASKS, 64)
        except FileNotFoundError:
            return set()
        except OSError as exc:
            p.errors.append(f"TaskCache\\Tasks: {type(exc).__name__} (no se comprueban huérfanas)")
            return None
        if _truncated(ids):
            return None
        return {i.casefold() for i in ids}

    def _confirm_hidden(self, candidates: list[tuple[str, str]], out: Snapshot, p: Problems) -> None:
        """SEC-10: antes de marcar "no listada" se pide la tarea directamente al Programador de tareas."""
        batch = candidates[:MAX_HIDDEN_CONFIRM]
        if len(candidates) > MAX_HIDDEN_CONFIRM:
            p.errors.append(f"{len(candidates)} tareas no listadas: solo se comprueban {MAX_HIDDEN_CONFIRM}")
        try:
            found = self.com_caller.call(
                lambda _: [self._tasks.get_task(path) for path, _ in batch], None,
                timeout=self._task_budget, stop=self._stopping,
            )  # fmt: skip
        except (WorkerTimeout, WorkerBusy, OSError, pywintypes.error, pythoncom.com_error) as exc:
            p.errors.append(f"no se pudieron confirmar las tareas no listadas ({type(exc).__name__})")
            return
        for (path, task_id), info in zip(batch, found):
            key = ("scheduled_task", fit_key(path))
            if info is None:
                out[key] = make_item(f"{HIDDEN} no listada por el Programador de tareas; Id={task_id}")
            else:
                out[key] = make_item(info.data)

    def _tree_tasks(self, out: Snapshot, p: Problems) -> list[tuple[str, str, bool]]:
        found: list[tuple[str, str, bool]] = []
        stack: list[tuple[str, int]] = [("", 0)]
        nodes = 0
        while stack:
            rel, depth = stack.pop()
            nodes += 1
            if nodes > MAX_TREE_NODES:
                key, item = _truncated_item("\\(TaskCache)", MAX_TREE_NODES)
                out[("scheduled_task", key)] = item
                p.fail_all("TaskCache\\Tree: demasiados nodos (recorrido parcial)")
                break
            path = _TASK_TREE + ("\\" + rel if rel else "")
            try:
                values = {name.casefold(): value for name, value, _ in self.reg.values("HKLM", path, 64)}
                subs = self.reg.subkeys("HKLM", path, 64) if depth < MAX_TREE_DEPTH else []
            except FileNotFoundError:
                if not rel:
                    return []  # sin TaskCache: no hay nada que comparar
                continue
            except OSError as exc:
                self._unreadable("\\" + rel if rel else "", exc, out, p, kind="scheduled_task")
                continue
            if _truncated(subs):
                self._truncate("\\" + rel if rel else "", MAX_REG_ENTRIES, out, p, kind="scheduled_task")
            if rel and "id" in values:
                found.append(("\\" + rel, str(values["id"]), "sd" in values))
            stack.extend((f"{rel}\\{sub}" if rel else sub, depth + 1) for sub in subs)
        return found

    # -- startup_folder -----------------------------------------------------------------------

    def _profiles(self, p: Problems) -> list[tuple[str, str]]:
        drive = self._system_drive
        if drive is None:
            drive = ntpath.splitdrive(self._windir())[0]
        out: list[tuple[str, str]] = []
        try:
            sids = [s for s in self.reg.subkeys("HKLM", _PROFILELIST, 64) if _SID_RE.fullmatch(s)]
        except FileNotFoundError:
            return out
        except OSError as exc:
            p.fail_all(f"ProfileList: {type(exc).__name__}")
            return out
        for sid in sorted(sids)[:MAX_PROFILES]:
            try:
                values = {n.casefold(): v for n, v, _ in self.reg.values("HKLM", f"{_PROFILELIST}\\{sid}", 64)}
            except OSError:
                p.fail_all(f"perfil {sid} ilegible")
                continue
            raw = values.get("profileimagepath")
            if not isinstance(raw, str) or not self._safe_profile(raw, drive):
                if raw is not None:
                    p.errors.append(f"perfil {sid}: ruta no válida (se omite)")
                continue
            out.append((sid, raw.rstrip("\\")))
        return out

    @staticmethod
    def _safe_profile(path: str, drive: str) -> bool:
        trimmed = path.rstrip("\\")
        parts = trimmed.split("\\")
        return (
            "%" not in path
            and "\x00" not in path
            and not path.startswith("\\\\")
            and ntpath.isabs(path)
            and ntpath.splitdrive(path)[0].casefold() == drive.casefold()
            and ntpath.normpath(trimmed) == trimmed
            and len(parts) >= 3
            and all(q not in ("", ".", "..") and q[-1] not in (".", " ") and ":" not in q for q in parts[1:])
        )

    @staticmethod
    def _local_path_ok(path: str) -> bool:
        trimmed = path.rstrip("\\")
        parts = trimmed.split("\\")
        return (
            len(trimmed) >= 3
            and trimmed[0].isascii()
            and trimmed[0].isalpha()
            and trimmed[1:3] == ":\\"
            and "\x00" not in trimmed
            and ntpath.normpath(trimmed) == trimmed
            and all(q not in ("", ".", "..") and ":" not in q for q in parts[1:])
        )

    def _effective_startup(self, sid: str, profile: str, out: Snapshot, p: Problems) -> str | None:
        """Carpeta Inicio efectiva del usuario (``User Shell Folders\\Startup``) o ``None``."""
        try:
            values = self.reg.values("HKU", f"{sid}\\{_USER_SHELL_FOLDERS}", 64)
        except FileNotFoundError:
            return None
        except OSError as exc:
            self._unreadable(f"{profile}\\(Inicio efectivo)", exc, out, p, kind="startup_folder")
            return None
        raw = next((str(v) for n, v, _ in values if n.casefold() == "startup" and isinstance(v, str)), None)
        if not raw:
            return None
        expanded = _USERPROFILE_RE.sub(lambda _: profile, raw).rstrip("\\")
        key = ("startup_folder", fit_key(f"{profile}\\(Inicio efectivo)"))
        if "%" in expanded or not self._local_path_ok(expanded):
            out[key] = make_item(f"{UNREADABLE} carpeta de Inicio efectiva no admitida (variables o ruta no local): {raw}")
            return None
        norm = ntpath.normpath(expanded)
        if not norm.casefold().startswith(ntpath.normpath(profile).casefold() + "\\"):
            # SEC (delegado confuso): SYSTEM con SeBackupPrivilege no lista lo que el usuario no puede leer.
            out[key] = make_item(
                f"{UNREADABLE} carpeta de inicio redirigida fuera del perfil (no admitida): {sanitize_text(raw, 512)}"
            )
            return None
        return norm

    def startup_folder(self, p: Problems) -> Snapshot:
        out: Snapshot = {}
        folders: list[str] = []
        try:
            folders.append(self._common_startup())
        except OSError as exc:
            p.fail_all(f"no se pudo resolver la carpeta Inicio común ({type(exc).__name__})")
        redirected: set[str] = set()
        loaded = set(_loaded_sids(self.reg))
        for sid, profile in self._profiles(p):
            default = f"{profile}\\{_USER_STARTUP}"
            if sid in loaded:
                effective = self._effective_startup(sid, profile, out, p)
                if effective is not None:
                    self._effective[sid] = effective
                    folders.append(effective)
                    if effective.casefold() != default.casefold():
                        redirected.add(effective.casefold())
            elif sid in self._effective:
                p.failed.add(self._effective[sid].casefold() + "\\")  # hive descargado: no es una eliminación
            folders.append(default)
        unique: list[str] = []
        for folder in folders:
            if folder.casefold() not in {u.casefold() for u in unique}:
                unique.append(folder)
        deadline = self._mono() + self._startup_budget
        backup = bool(getattr(self._files, "backup", False))
        try:
            for folder in unique:
                if self._stopping():
                    p.fail_all("instantánea interrumpida")
                    break
                # Una redirección la controla el usuario: nunca con intención de copia de seguridad.
                if hasattr(self._files, "backup"):
                    self._files.backup = backup and folder.casefold() not in redirected  # type: ignore[attr-defined]
                self._scan_folder(folder, out, p, deadline)
        finally:
            if hasattr(self._files, "backup"):
                self._files.backup = backup  # type: ignore[attr-defined]
        return out

    def _list(self, folder: str) -> list[FileEntry]:
        return self.hash_caller.call(self._files.list_dir, folder, timeout=self._file_timeout, stop=self._stopping)  # type: ignore[no-any-return]

    def _scan_folder(self, folder: str, out: Snapshot, p: Problems, deadline: float) -> None:
        truncated = False
        try:
            entries = self._list(folder)
        except FileNotFoundError:
            return
        except DirectoryIsReparse:
            out[("startup_folder", fit_key(folder))] = make_item(
                f"{UNREADABLE} la carpeta o un componente de su ruta es un punto de reanálisis; no se sigue"
            )
            p.fail(folder + "\\", f"{folder}: punto de reanálisis")
            return
        except DirectoryTruncated as exc:
            entries, truncated = list(exc.entries), True
        except (WorkerTimeout, WorkerBusy) as exc:
            self._unreadable(folder, exc, out, p, kind="startup_folder")
            return
        except OSError as exc:
            self._unreadable(folder, exc, out, p, kind="startup_folder")
            return
        if truncated:
            self._truncate(folder, MAX_STARTUP_ENTRIES, out, p, kind="startup_folder")
        for entry in sorted(entries, key=lambda e: e.name.casefold()):
            path = f"{folder}\\{entry.name}"
            key = ("startup_folder", fit_key(path))
            if entry.is_reparse:  # archivo o directorio enlazado: se informa y NO se sigue ni se abre
                out[key] = make_item(f"{UNREADABLE} punto de reanálisis, no se sigue; size={entry.size}")
            elif not entry.is_dir:  # el shell solo ejecuta los archivos del primer nivel
                out[key] = self._describe_file(path, entry, p, deadline)

    def _describe_file(self, path: str, entry: FileEntry, p: Problems, deadline: float) -> Item:
        head = f"size={entry.size}; mtime={_iso_ns(entry.mtime_ns)}"
        is_lnk = entry.name.casefold().endswith(".lnk")
        if entry.size > MAX_HASH_BYTES:
            prefix = f"{BAD_LNK}: " if is_lnk else ""
            return make_item(
                f"{prefix}{head}; sha256=(omitido: mayor de 64 MiB)", f"size={entry.size};mtime_ns={entry.mtime_ns}"
            )
        if self._mono() >= deadline:
            p.errors.append("presupuesto de tiempo de la carpeta Inicio agotado")
            return self._blocked(path, entry, None, "no leído a tiempo (presupuesto agotado)")
        keep = MAX_LNK_BYTES if is_lnk else 0
        try:
            result: FileRead = self.hash_caller.call(
                lambda target: self._files.read(target, keep), path, timeout=self._file_timeout, stop=self._stopping
            )
        except OplockError as exc:
            return self._blocked(path, entry, exc.meta, "no se pudo leer (oplock o bloqueo)")
        except (WorkerTimeout, WorkerBusy):
            self.hash_timeouts += 1
            p.errors.append(f"{entry.name}: no se pudo abrir a tiempo")
            return self._blocked(path, entry, None, "no se pudo leer (oplock o bloqueo)")
        except PermissionError:
            return make_item(f"{DENIED_DATA}; {head}", f"denied;size={entry.size};mtime_ns={entry.mtime_ns}")
        except (OSError, ValueError) as exc:
            return make_item(
                f"{UNREADABLE} no se pudo leer ({type(exc).__name__}); {head}",
                f"unreadable;size={entry.size};mtime_ns={entry.mtime_ns}",
            )
        digest = result.sha256.lower()
        data, basis = f"{head}; sha256={digest}", f"sha256={digest}"
        if is_lnk:
            try:
                if result.data is None:
                    raise LnkError(BAD_LNK)
                link = parse_lnk(result.data)
            except LnkError:
                data = f"{BAD_LNK}; {data}"
            else:
                target, args = sanitize_text(link.target, 1024), sanitize_text(link.arguments, 1024)
                reason = ambiguity(link, self._expand_env)
                if reason is not None:
                    shown = sanitize_text("; ".join(link.candidates), 2048)
                    data = f"{AMBIGUOUS_LNK} {reason}; {shown}; args={args}; {data}"
                else:
                    data += f"; target={target}; args={args}"
        return make_item(data, basis)

    def _expand_env(self, text: str) -> str:
        """Variables de máquina conocidas (por API, nunca del entorno del proceso)."""
        known: dict[str, str] = {}
        try:
            windir = self._windir()
            known.update({"%windir%": windir, "%systemroot%": windir, "%systemdrive%": ntpath.splitdrive(windir)[0]})
            known["%programfiles%"] = winpaths.program_files_dir()
            known["%programdata%"] = winpaths.program_data_dir()
        except OSError:
            pass
        out = text
        for var, value in known.items():
            out = re.sub(re.escape(var), lambda _m, v=value: v, out, flags=re.IGNORECASE)
        return out

    def _blocked(self, path: str, entry: FileEntry, meta: FileMeta | None, why: str) -> Item:
        """SEC-04: sin poder leer el contenido NUNCA se reutiliza un hash anterior (la fecha se puede falsear desde
        modo usuario). Se informa BLOQUEADO en cada ciclo; la base de comparación es tamaño + fecha + índice de
        archivo + ChangeTime, así que cualquier cambio de esos datos también se ve."""
        if meta is None or not meta.change_ns:
            try:
                meta = self._files.stat(path)  # solo atributos: no rompe ni espera oplocks
            except (OSError, ValueError):
                pass
        size = meta.size if meta is not None else entry.size
        mtime = meta.mtime_ns if meta is not None else entry.mtime_ns
        index = meta.index if meta is not None else -1
        change = meta.change_ns if meta is not None else 0
        return make_item(
            f"{BLOCKED} {why}; size={size}; mtime={_iso_ns(mtime)}",
            f"blocked;size={size};mtime_ns={mtime};index={index};change_ns={change}",
        )

    # -- wmi_subscription -----------------------------------------------------------------------

    def wmi_subscription(self, p: Problems) -> Snapshot:
        try:
            rows = self.com_caller.call(
                lambda _: self._wmi_collect(), None, timeout=self._wmi_timeout, stop=self._stopping
            )
        except WorkerTimeout as exc:
            raise SnapshotTimeout("WMI") from exc
        except WorkerBusy as exc:
            raise SnapshotError("WMI suspendido: hay trabajadores COM bloqueados") from exc
        except (OSError, pywintypes.error, pythoncom.com_error) as exc:
            raise SnapshotError(f"no se pudo consultar WMI ({type(exc).__name__})") from exc
        walk: WmiWalk = rows
        out: Snapshot = {}
        failures = 0
        denied: set[str] = set()
        for namespace, class_name, entries, problem in walk.results:
            if problem is not None:
                failures += 1
                if isinstance(problem, PermissionError):
                    # SEC-B: solo una denegación real es un elemento, con texto estable (sin el tipo de excepción)
                    if namespace.casefold() not in denied:
                        denied.add(namespace.casefold())
                        out[("wmi_subscription", fit_key(f"{namespace}:(DENEGADO)"))] = make_item(WMI_DENIED_DATA)
                    p.fail(f"{namespace}:", f"{namespace}: acceso denegado")
                else:  # error transitorio (apagado, RPC, COM...): solo no se deducen eliminaciones allí
                    p.fail(f"{namespace}:", f"{namespace}:{class_name}: {type(problem).__name__}")
                continue
            for row in entries:
                name, data = self._wmi_item(class_name, row)
                out[("wmi_subscription", fit_key(f"{namespace}:{class_name}:{name}"))] = make_item(data)
        if walk.truncated:
            key, item = _truncated_item(f"{WMI_ROOT}:(espacios de nombres)", MAX_WMI_NAMESPACES)
            out[("wmi_subscription", key)] = item
            p.errors.append(f"más de {MAX_WMI_NAMESPACES} espacios de nombres WMI (revisión parcial)")
        if walk.truncated or walk.incomplete:
            # solo se deducen eliminaciones dentro de los espacios realmente revisados
            p.visited = frozenset(ns.casefold() for ns in walk.visited)
        if walk.incomplete:
            p.errors.append("WMI: presupuesto de tiempo agotado (revisión parcial)")
        if walk.results and failures == len(walk.results):
            raise SnapshotError("no se pudo consultar ninguna clase WMI")
        self.notes.pop("wmi", None)
        if walk.incomplete:
            self.notes["wmi"] = (
                f"WMI: revisión parcial por tiempo ({len(walk.visited)} de {len(walk.found)} espacios de nombres)"
            )
        elif walk.found:
            self.notes["wmi"] = f"WMI: {len(walk.visited)} espacios de nombres revisados"
        return out

    @staticmethod
    def _wmi_item(class_name: str, row: Mapping[str, str]) -> tuple[str, str]:
        if class_name == "__FilterToConsumerBinding":
            return (
                f"{row.get('Filter', '')}->{row.get('Consumer', '')}",
                f"Filter={row.get('Filter', '')}; Consumer={row.get('Consumer', '')}",
            )
        if class_name == "__EventFilter":
            return row.get("Name", ""), (
                f"Query={row.get('Query', '')}; Language={row.get('QueryLanguage', '')}; "
                f"EventNamespace={row.get('EventNamespace', '')}"
            )
        if class_name == "CommandLineEventConsumer":
            return row.get("Name", ""), (
                f"CommandLine={row.get('CommandLineTemplate', '')}; Exe={row.get('ExecutablePath', '')}; "
                f"WorkingDirectory={row.get('WorkingDirectory', '')}"
            )
        return row.get("Name", ""), (
            f"Engine={row.get('ScriptingEngine', '')}; ScriptFile={row.get('ScriptFileName', '')}; "
            f"Script={row.get('ScriptText', '')}"
        )

    def _wmi_over(self, deadline: float | None) -> bool:
        return self._stopping() or (deadline is not None and getattr(self, "_mono", time.monotonic)() >= deadline)

    def _wmi_namespaces(
        self, deadline: float | None = None
    ) -> tuple[list[str], list[tuple[str, BaseException]], bool, bool]:
        """Recorrido en anchura de ``__NAMESPACE`` desde ``root`` (profundidad ≤ 3, ≤ 64 espacios).

        Devuelve ``(espacios, problemas, truncado, incompleto)``; ``incompleto`` = se agotó el presupuesto
        o se pidió parar."""
        # Los espacios donde viven las suscripciones permanentes se revisan siempre, aunque haya tope.
        found: list[str] = [WMI_ROOT, "root\\subscription", "root\\default"]
        problems: list[tuple[str, BaseException]] = []
        queue: list[tuple[str, int]] = [(WMI_ROOT, 0)]
        truncated = False
        while queue:
            if self._wmi_over(deadline):
                return found, problems, truncated, True
            namespace, depth = queue.pop(0)
            if depth >= MAX_WMI_DEPTH:
                continue
            try:
                children = self._wmi.namespaces(namespace)
            except WmiNotFound:
                continue
            except Exception as exc:  # noqa: BLE001 - un espacio ilegible no detiene el recorrido
                problems.append((namespace, exc))
                continue
            for child in sorted(children, key=str.casefold):
                full = f"{namespace}\\{child}"
                if full.casefold() in {f.casefold() for f in found}:
                    queue.append((full, depth + 1))  # ya incluido de antemano: se recorren sus hijos
                    continue
                if len(found) >= MAX_WMI_NAMESPACES:
                    truncated = True
                    break
                found.append(full)
                queue.append((full, depth + 1))
        return found, problems, truncated, False

    def _wmi_collect(self) -> WmiWalk:
        """Recorrido completo con un presupuesto BLANDO (``wmi_soft_budget``): al agotarse se devuelve lo
        reunido y los espacios no revisados quedan fuera de ``visited`` (nunca se descarta todo). Entre espacios
        y clases se comprueba la parada, así un recorrido abandonado termina enseguida."""
        budget = getattr(self, "_wmi_soft_budget", WMI_SOFT_BUDGET_SECONDS)
        deadline = getattr(self, "_mono", time.monotonic)() + budget
        namespaces, ns_problems, truncated, incomplete = self._wmi_namespaces(deadline)
        results: list[tuple[str, str, list[dict[str, str]], BaseException | None]] = [
            (ns, "__NAMESPACE", [], exc) for ns, exc in ns_problems
        ]
        failed_ns = {ns for ns, _ in ns_problems}
        denied = {ns for ns, exc in ns_problems if isinstance(exc, PermissionError)}
        visited: list[str] = []
        batch = getattr(self._wmi, "query_namespace", None)
        for namespace in namespaces:
            if self._wmi_over(deadline):
                incomplete = True
                break
            if namespace in denied:
                continue  # ya se sabe denegado (y ya es un elemento ILEGIBLE): no se paga otra conexión
            if namespace not in failed_ns:
                visited.append(namespace)
            if callable(batch):
                try:
                    for class_name, rows, exc in batch(namespace, WMI_CLASSES):
                        results.append((namespace, class_name, rows, exc))
                except Exception as exc:  # noqa: BLE001
                    results.append((namespace, "*", [], exc))
                continue
            for class_name, props in WMI_CLASSES.items():
                if self._stopping():
                    incomplete = True
                    break
                try:
                    results.append((namespace, class_name, self._wmi.query(namespace, class_name, props), None))
                except WmiNotFound:
                    results.append((namespace, class_name, [], None))
                except Exception as exc:  # noqa: BLE001 - se informa como fallo parcial de esa clase
                    results.append((namespace, class_name, [], exc))
        return WmiWalk(namespaces, visited, results, truncated, incomplete)


# --- vigilancia del registro ----------------------------------------------------------------------------


REG_NOTIFY_CHANGE_NAME: Final = 0x1
REG_NOTIFY_CHANGE_LAST_SET: Final = 0x4
_RUN_FILTER: Final = 0x1 | 0x2 | 0x4 | 0x8  # nombre | atributos | último cambio | seguridad


@dataclass(frozen=True)
class WatchTarget:
    hive: int  # win32con.HKEY_LOCAL_MACHINE / HKEY_USERS
    subkey: str
    subtree: bool = False
    kind: str = "run_key"
    notify_filter: int = _RUN_FILTER


_ERR_NOT_FOUND: Final = frozenset({2, 3})
WATCH_RETRY_SECONDS: Final = 60.0


def default_watch_targets(sids: Iterable[str]) -> list[WatchTarget]:
    hklm = win32con.HKEY_LOCAL_MACHINE
    targets = [
        WatchTarget(hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
        WatchTarget(hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
        WatchTarget(hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx", True),
        WatchTarget(hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"),
        WatchTarget(hklm, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
        WatchTarget(hklm, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"),
        # SEC-09: solo altas/bajas de servicios (sin subárbol: los valores de cada servicio cambian a menudo)
        WatchTarget(hklm, _SERVICES_PATH, False, "service", REG_NOTIFY_CHANGE_NAME),
    ]
    for sid in sids:
        users = win32con.HKEY_USERS
        targets.append(WatchTarget(users, f"{sid}\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"))
        targets.append(WatchTarget(users, f"{sid}\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"))
    return targets


class KeyWatcher:
    """Eventos de ``RegNotifyChangeKeyValue`` (mismo patrón que ``tamper.RegistryWatcher``, con HKU).

    Las claves ausentes se reintentan cada ``retry_seconds``; si una existe pero no se puede registrar,
    ``failed`` es verdadero y el colector sigue sondeando por intervalo. ``consume`` devuelve el objetivo
    que disparó (para tomar solo el tipo afectado).
    """

    def __init__(
        self,
        targets: Sequence[WatchTarget],
        *,
        api: Any = win32api,
        event: Any = win32event,
        retry_seconds: float = WATCH_RETRY_SECONDS,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self._targets = tuple(targets)
        self._api = api
        self._event = event
        self._retry = retry_seconds
        self._mono = monotonic
        self._slots: dict[int, tuple[Any, Any, WatchTarget]] = {}
        self._next_try: dict[int, float] = {}
        self._failed: set[int] = set()
        self._closed = False

    @property
    def failed(self) -> bool:
        return bool(self._failed)

    @property
    def active(self) -> int:
        return len(self._slots)

    def refresh(self) -> None:
        if self._closed:
            return
        now = self._mono()
        for index, target in enumerate(self._targets):
            if index in self._slots or now < self._next_try.get(index, 0.0):
                continue
            self._next_try[index] = now + self._retry
            self._register(index, target)

    def _register(self, index: int, target: WatchTarget) -> None:
        try:
            key = self._api.RegOpenKeyEx(target.hive, target.subkey, 0, KEY_NOTIFY_64)
        except pywintypes.error as exc:
            if exc.winerror in _ERR_NOT_FOUND:
                self._failed.discard(index)
            else:
                self._failed.add(index)
            return
        try:
            evt = self._event.CreateEvent(None, False, False, None)
        except pywintypes.error:
            key.Close()
            self._failed.add(index)
            return
        try:
            self._api.RegNotifyChangeKeyValue(key, target.subtree, target.notify_filter, evt, True)
        except pywintypes.error:
            self._close(key, evt)
            self._failed.add(index)
            return
        self._failed.discard(index)
        self._slots[index] = (key, evt, target)

    def handles(self) -> list[Any]:
        return [self._slots[i][1] for i in sorted(self._slots)]

    def consume(self, position: int) -> WatchTarget | None:
        order = sorted(self._slots)
        if not 0 <= position < len(order):
            return None
        index = order[position]
        key, evt, target = self._slots[index]
        try:
            self._api.RegNotifyChangeKeyValue(key, target.subtree, target.notify_filter, evt, True)
        except pywintypes.error:
            self._close(key, evt)
            del self._slots[index]
            self._next_try[index] = self._mono() + self._retry
        return target

    @staticmethod
    def _close(*handles: Any) -> None:
        for handle in handles:
            try:
                handle.Close()
            except (pywintypes.error, AttributeError):
                log.debug("No se pudo cerrar un identificador del registro.", exc_info=True)

    def close(self) -> None:
        self._closed = True
        for key, evt, _ in list(self._slots.values()):
            self._close(key, evt)
        self._slots.clear()


# --- el colector ------------------------------------------------------------------------------------------


@dataclass
class _Change:
    priority: int  # 0 cambiado, 1 añadido, 2 eliminado
    kind: str
    key: str
    data: str
    sha: str
    previous: str | None


_EVENT_KINDS: Final = frozenset({"run_key", "service"})
_PATH_PARTS: Final = ("ImagePath", "ServiceDll", "Account", "Start", "Type")


class PersistenceCollector(SyntheticCollector):
    """Colector del origen ``persistence`` (ver el docstring del módulo)."""

    name = NAME
    SOURCE = "persistence"
    PROVIDER = PROVIDER

    def __init__(
        self,
        config: TangieConfig,
        sink: RecordSink,
        *,
        known_items: Mapping[tuple[str, str], str] | None = None,
        learned_kinds: Iterable[str] = frozenset(),
        snapshotter: Any | None = None,
        reg: RegistryReader | None = None,
        watcher_factory: Callable[[Sequence[WatchTarget]], Any] | None = None,
        clock: Callable[[], datetime] = utc_now,
        monotonic: Callable[[], float] = time.monotonic,
        win: Any = win32event,
        interval_seconds: float | None = None,
        event_min_gap_seconds: float = EVENT_MIN_GAP_SECONDS,
        debounce_seconds: float = EVENT_DEBOUNCE_SECONDS,
        com: bool = True,
        privilege: Callable[[], bool] | None = None,
        windows_dir: str | None = None,
    ) -> None:
        super().__init__(
            sink,
            interval_seconds=float(
                config.collectors.persistence_interval_seconds if interval_seconds is None else interval_seconds
            ),
            logger=log,
            clock=clock,
            monotonic=monotonic,
            win=win,
            enabled=config.collectors.persistence,
            disabled_reason="colector de persistencia desactivado en la configuración",
        )
        self._reg: RegistryReader = reg if reg is not None else WinRegistry()
        self._snap = (
            snapshotter
            if snapshotter is not None
            else Snapshotter(self._reg, monotonic=monotonic, stopping=self._stopping)
        )
        self._factory = (
            watcher_factory if watcher_factory is not None else (lambda targets: KeyWatcher(targets, monotonic=monotonic))
        )
        # SEC (H1g): el privilegio se activa SOLO en el hilo del colector (y en el trabajador de archivos),
        # con ``ImpersonateSelf``; ``_thread_cleanup`` lo revierte. Un ``privilege`` inyectado (pruebas) no se revierte.
        self._privilege = privilege if privilege is not None else _enter_backup_privilege
        self._owns_privilege = privilege is None
        self._privilege_entered = False
        self._windows_dir = windows_dir
        self._watcher: Any | None = None
        self._watch_sids: tuple[str, ...] | None = None
        self._min_gap = float(event_min_gap_seconds)
        self._debounce = float(debounce_seconds)
        self._com = com
        self._com_ready = False
        self.backup_privilege: bool | None = None
        self._known: dict[str, dict[str, str]] = {kind: {} for kind in KINDS}
        self._data: dict[str, dict[str, str]] = {kind: {} for kind in KINDS}
        self._parts: dict[str, dict[str, str]] = {}
        skipped = 0
        for (kind, key), sha in (known_items or {}).items():
            if kind in PERSISTENCE_KINDS and isinstance(key, str) and isinstance(sha, str) and key:
                self._known[kind][key] = sha.lower()
            else:
                skipped += 1
        self.known_skipped = skipped
        self._learning: set[str] = set(KINDS) - {k for k in learned_kinds if k in KINDS}
        self._last_snapshot = -1e18
        self._next_full = -1e18
        self._event_kinds: set[str] = set()
        # contadores
        self.wakeups = 0
        self.event_cycles = 0
        self.snapshot_failures: dict[str, int] = {kind: 0 for kind in KINDS}
        self.snapshot_timeouts = 0
        self.snapshot_partials = 0
        self.overflow_dropped = 0
        self.removals_suppressed = 0
        self.items: dict[str, int] = {kind: 0 for kind in KINDS}
        self.durations: dict[str, float] = {}
        self._update_learning_note()

    # --- estado -----------------------------------------------------------------------------

    @property
    def learned_kinds(self) -> frozenset[str]:
        """Tipos que ya completaron el aprendizaje (el servicio lo persiste, H1g)."""
        return frozenset(KINDS) - frozenset(self._learning)

    def stats(self) -> dict[str, Any]:
        out = super().stats()
        out.update(
            items=dict(self.items),
            durations={k: round(v, 3) for k, v in self.durations.items()},
            snapshot_failures=dict(self.snapshot_failures),
            snapshot_timeouts=self.snapshot_timeouts,
            snapshot_partials=self.snapshot_partials,
            overflow_dropped=self.overflow_dropped,
            removals_suppressed=self.removals_suppressed,
            wakeups=self.wakeups,
            event_cycles=self.event_cycles,
            learning=sorted(self._learning),
            learned_kinds=sorted(self.learned_kinds),
            known_skipped=self.known_skipped,
            backup_privilege=self.backup_privilege,
            com_abandoned=getattr(getattr(self._snap, "com_caller", None), "abandoned_total", 0),
            hash_abandoned=getattr(getattr(self._snap, "hash_caller", None), "abandoned_total", 0),
        )
        return out

    def _update_learning_note(self) -> None:
        if self._learning:
            self._set_note("learning", "aprendiendo la línea base de persistencia (sin alertas en la primera lectura)")
        else:
            self._clear_note("learning")

    # --- hilo --------------------------------------------------------------------------------

    def _thread_init(self) -> None:
        self.enable_backup_privilege()
        if not self._com:
            return
        try:
            pythoncom.CoInitializeEx(pythoncom.COINIT_MULTITHREADED)
            self._com_ready = True
        except pythoncom.com_error:
            self._wlog.warning("No se pudo inicializar COM en el hilo del colector.", exc_info=True)
            self._set_reason("com", "COM no se pudo inicializar (las tareas y WMI pueden fallar)")

    def enable_backup_privilege(self) -> bool:
        """SEC-01: activa SeBackupPrivilege una vez (sin elevar no existe: se anota en la salud)."""
        try:
            ok = bool(self._privilege())
        except Exception:  # noqa: BLE001 - nunca impide el colector
            ok = False
        self.backup_privilege = ok
        self._privilege_entered = ok and self._owns_privilege
        enable = getattr(self._snap, "enable_backup", None)
        if callable(enable):
            enable(ok)
        if ok:
            self._clear_note("backup")
        else:
            self._set_note("backup", BACKUP_NOTE)
        return ok

    def _thread_cleanup(self) -> None:
        if self._privilege_entered:
            self._privilege_entered = False
            try:
                privileges.leave_thread_privilege()
            except Exception:  # noqa: BLE001 - el hilo termina de todos modos
                log.warning("No se pudo revertir la suplantación del hilo del colector.", exc_info=True)
        if self._com_ready:
            self._com_ready = False
            try:
                pythoncom.CoUninitialize()
            except pythoncom.com_error:
                log.debug("CoUninitialize falló.", exc_info=True)

    def _on_cleanup(self) -> None:
        watcher, self._watcher = self._watcher, None
        if watcher is not None:
            watcher.close()
        close = getattr(self._snap, "close", None)
        if callable(close):
            close()

    # --- espera con notificaciones --------------------------------------------------------------

    def _ensure_watcher(self) -> None:
        try:
            sids = tuple(_loaded_sids(self._reg))
            if sids != self._watch_sids or self._watcher is None:
                old, self._watcher = self._watcher, self._factory(default_watch_targets(sids))
                self._watch_sids = sids
                if old is not None:
                    old.close()
            self._watcher.refresh()
            if getattr(self._watcher, "failed", False):
                self._set_reason("watch", "notificaciones del registro no disponibles (se consulta por intervalo)")
            else:
                self._clear_reason("watch")
        except Exception:  # noqa: BLE001 - la vigilancia es opcional
            self._wlog.warning("Falló el registro de notificaciones.", exc_info=True)
            self._set_reason("watch", "notificaciones del registro no disponibles (se consulta por intervalo)")

    def _wait(self) -> bool:
        self._ensure_watcher()
        watched = self._watcher.handles()[:62] if self._watcher is not None else []  # MAXIMUM_WAIT_OBJECTS = 64
        handles = [self._stop_evt, *watched]
        timeout = 2.0 if self._pending else max(0.0, self._next_full - self._mono())
        base = self._win.WAIT_OBJECT_0
        result = self._win.WaitForMultipleObjects(handles, False, max(0, int(timeout * 1000)))
        if result == base:
            return True
        position = result - base
        if 0 < position < len(handles):
            self.wakeups += 1
            target = None
            try:
                target = self._watcher.consume(position - 1)
            except Exception:  # noqa: BLE001
                self._wlog.warning("Falló el rearme de una notificación.", exc_info=True)
            kind = getattr(target, "kind", None)
            self._event_kinds |= {kind} if kind in _EVENT_KINDS else set(_EVENT_KINDS)
            # agrupa ráfagas y respeta el espacio mínimo entre instantáneas disparadas por eventos
            remaining = self._min_gap - (self._mono() - self._last_snapshot)
            return self._sleep(max(self._debounce, remaining))
        if result != self._win.WAIT_TIMEOUT:
            return self._sleep(self._debounce)  # espera fallida: evita girar en vacío
        return False

    # --- ciclo --------------------------------------------------------------------------------------

    def _cycle(self) -> None:
        now = self._mono()
        if self._event_kinds and now < self._next_full:
            kinds = tuple(k for k in KINDS if k in self._event_kinds)
            self.event_cycles += 1
        else:
            kinds = KINDS
            self._next_full = now + self._interval
        self._event_kinds = set()
        self.snapshot_cycle(kinds)

    def snapshot_cycle(self, kinds: Sequence[str] = KINDS) -> None:
        """Una instantánea de cada tipo pedido (aislados), diferencias, observaciones y registros."""
        self._last_snapshot = self._mono()
        results: dict[str, tuple[Snapshot, Problems]] = {}
        for kind in kinds:
            if self._stopping():
                return
            outcome = self._take(kind)
            if outcome is not None:
                results[kind] = outcome
        if self._stopping():
            return
        records = self._diff(results)
        self._submit_records(records)

    def _take(self, kind: str) -> tuple[Snapshot, Problems] | None:
        problems = Problems()
        started = self._mono()
        reason_key = f"snap_{kind}"
        try:
            snap: Snapshot = getattr(self._snap, kind)(problems)
        except SnapshotTimeout:
            self.snapshot_timeouts += 1
            self._set_reason(reason_key, f"la instantánea de '{kind}' superó su plazo (no se usa)", "snapshot_partial")
            return None
        except Exception as exc:  # noqa: BLE001 - un tipo fallido no afecta a los demás
            self.snapshot_failures[kind] += 1
            self.check_errors += 1
            self._wlog.warning("Falló la instantánea de '%s'.", kind, exc_info=True)
            detail = f": {sanitize_text(exc, 160)}" if isinstance(exc, SnapshotError) else ""
            self._set_reason(reason_key, f"la instantánea de '{kind}' falló (se reintenta){detail}")
            return None
        finally:
            self.durations[kind] = self._mono() - started
        if problems.partial:
            self.snapshot_partials += 1
            texts = problems.errors[:3] or ["sin detalle"]
            by_time = any("presupuesto" in e or "parcial por tiempo" in e for e in problems.errors)
            self._set_reason(
                reason_key,
                f"instantánea parcial de '{kind}': " + "; ".join(sanitize_text(e, 120) for e in texts),
                "snapshot_partial" if by_time else None,
            )
        else:
            self._clear_reason(reason_key)
        notes = getattr(self._snap, "notes", None)
        if isinstance(notes, dict):
            if notes:
                self._set_note("snapshotter", "; ".join(notes.values()))
            else:
                self._clear_note("snapshotter")
        if len(snap) > MAX_ITEMS_PER_KIND:
            snap = dict(sorted(snap.items())[:MAX_ITEMS_PER_KIND])
            problems.whole = True
        self.items[kind] = len(snap)
        return snap, problems

    def _diff(self, results: dict[str, tuple[Snapshot, Problems]]) -> list[PersistenceRecord]:
        changes: list[_Change] = []
        now = self._clock()
        current: dict[tuple[str, str], Item] = {}
        new_parts = dict(getattr(self._snap, "service_parts", {}) or {}) if "service" in results else {}
        for kind, (snap, problems) in results.items():
            known = self._known[kind]
            if kind in self._learning:
                for (_, key), (data, sha) in snap.items():
                    known[key] = sha
                    self._data[kind][key] = data[:MAX_PREVIOUS_DATA]
                    current[(kind, key)] = (data, sha)
                self._learning.discard(kind)  # SEC-01: el aprendizaje acaba tras la primera instantánea
                continue
            for (_, key), (data, sha) in snap.items():
                previous = known.get(key)
                if previous is None:
                    changes.append(_Change(1, kind, key, data, sha, None))
                elif previous != sha:
                    changes.append(_Change(0, kind, key, data, sha, self._data[kind].get(key)))
                else:
                    current[(kind, key)] = (data, sha)
            present = {key for (_, key) in snap}
            for key, sha in known.items():
                if key in present:
                    continue
                if problems.suppresses(kind, key):
                    self.removals_suppressed += 1
                    continue
                changes.append(_Change(2, kind, key, "", sha, self._data[kind].get(key)))
        self._update_learning_note()
        changes.sort(key=lambda c: (c.priority, c.kind, c.key))
        selected = changes[:MAX_OBS_PER_CYCLE]
        dropped = len(changes) - len(selected)
        if dropped:
            self.overflow_dropped += dropped
            self._set_note("overflow", f"{dropped} cambios de persistencia no cupieron en un ciclo (se reintentan)")
        else:
            self._clear_note("overflow")
        fresh: list[tuple[str, str, Item]] = []
        for change in selected:
            self._commit(change, new_parts)
            if change.priority != 2:
                fresh.append((change.kind, change.key, (change.data, change.sha)))
        if "service" in results:
            snap = results["service"][0]
            for key, parts in new_parts.items():
                item = snap.get(("service", key))
                if item is not None and self._known["service"].get(key) == item[1]:
                    self._parts[key] = dict(parts)  # solo lo que ya está en la línea base
        records: list[PersistenceRecord] = []
        for kind, key, (data, sha) in fresh:
            records.extend(self._record(kind, key, data, sha, now))
        for (kind, key), (data, sha) in current.items():
            records.extend(self._record(kind, key, data, sha, now))
        return records

    def _windir(self) -> str:
        if self._windows_dir is None:
            try:
                self._windows_dir = winpaths.windows_dir()
            except OSError:
                self._windows_dir = "C:\\Windows"
        return self._windows_dir

    def _service_fields(self, change: _Change, new_parts: Mapping[str, Mapping[str, str]]) -> dict[str, str]:
        parts = new_parts.get(change.key)
        if parts is None:
            return {}
        binary, args, launcher = service_command(parts.get("ImagePath", ""), self._windir())
        fields = {"ImagePath": binary, "ServiceArgs": args, "Launcher": "true" if launcher else "false"}
        dll = parts.get("ServiceDll", "")
        if dll and dll != "(ilegible)":
            fields["ServiceDll"] = expand_system_path(dll, self._windir())
        if change.priority == 0:
            old = self._parts.get(change.key)
            if old is None:
                fields["ChangedParts"] = "desconocido (sin datos previos)"
            else:
                changed = [name for name in _PATH_PARTS if old.get(name, "") != parts.get(name, "")]
                fields["ChangedParts"] = ",".join(changed) or "ninguna"
        return fields

    def _commit(self, change: _Change, new_parts: Mapping[str, Mapping[str, str]]) -> None:
        known, store = self._known[change.kind], self._data[change.kind]
        fields: dict[str, str] = {"Kind": change.kind, "Key": change.key}
        if change.priority == 2:
            event_id = PERSISTENCE_REMOVED
            fields["PreviousData"] = change.previous or ""
            fields["Sha256"] = change.sha
            known.pop(change.key, None)
            store.pop(change.key, None)
            if change.kind == "service":
                self._parts.pop(change.key, None)
        else:
            event_id = PERSISTENCE_CHANGED if change.priority == 0 else PERSISTENCE_ADDED
            fields["Data"] = change.data
            fields["PreviousData"] = change.previous or ""
            fields["Sha256"] = change.sha
            if change.kind == "service":
                fields.update(self._service_fields(change, new_parts))
            known[change.key] = change.sha
            store[change.key] = change.data[:MAX_PREVIOUS_DATA]
        self._emit(event_id, fields)

    def _record(self, kind: str, key: str, data: str, sha: str, now: datetime) -> list[PersistenceRecord]:
        try:
            return [PersistenceRecord(kind, key, sha, data, now)]  # type: ignore[arg-type]
        except ValueError:
            self.records_invalid += 1
            return []


__all__ = [
    "KINDS",
    "ComTaskApi",
    "ComWmiApi",
    "KeyWatcher",
    "PersistenceCollector",
    "Problems",
    "RegistryReader",
    "Snapshotter",
    "SnapshotError",
    "SnapshotTimeout",
    "WinRegistry",
    "default_watch_targets",
    "expand_system_path",
    "make_item",
    "render_value",
    "service_binary",
    "user_sids",
]
