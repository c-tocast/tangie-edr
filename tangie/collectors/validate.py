"""Validación anti-falsificación de eventos de Windows Event Log.

Canales como ``System``, ``Microsoft-Windows-PowerShell/Operational`` y Defender
admiten escritura de cuentas sin privilegios, así que un programa de usuario puede
fabricar eventos (p. ej. un 7045 de "servicio instalado" o un 104 de "registro borrado").
Se comprueba:

1. El NOMBRE del proveedor está en la lista cerrada del canal/evento.
2. Para los eventos con ``EventSpec.writer`` el proceso que escribió el evento
   (``Execution ProcessID``) es el esperado:

   * ``eventlog``: el proceso del servicio EventLog (``QueryServiceStatusEx``);
   * ``scm``: ``services.exe``, identificado como el PADRE del proceso del servicio
     EventLog, con la ruta de ``services.exe`` en System32 y creado antes que el hijo;
   * ``defender``: los procesos de los servicios WinDefend, WdNisSvc y MDCoreSvc (los que
     existan);
   * ``host`` (PowerShell 4104): lo escribe el propio proceso del usuario; no hay nada que
     validar. Se marca ``unverified`` + ``inherent``.

   El ``Security UserID`` NO se usa como prueba (lo controla quien llama en los escritores
   de ReportEvent).

Instancias de escritor (``WriterResolver``): cada escritor se guarda como ``(pid, creado,
retirado)`` y mantiene abierto un identificador del proceso (``OpenProcess`` con
``PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE``): eso impide que Windows reutilice el PID
mientras la instancia está registrada y da la hora EXACTA de salida (``GetProcessTimes``) en
cuanto el identificador se señala. Un PID solo vale para un evento si ``creado - 1 <= hora del
evento <= retirado`` (o sin límite si sigue vivo). Si no se puede abrir el proceso, esa
instancia nunca produce un OK limpio (solo ``unverified``). Si una instancia conocida, aunque
retirada, cubría la hora del evento y el PID es otro, el evento es falsificado (sin atenuantes).

Eventos que no se pueden atribuir -> ``unverified`` (NUNCA un OK limpio):

* anteriores al arranque actual: ``EventRecordID`` menor que el primero de este arranque Y hora
  anterior al arranque (si falta uno de los dos datos decide el otro);
* dentro de los 60 s siguientes al arranque, si el PID no coincide;
* con hora anterior a la creación de la instancia actual del escritor (p. ej. los eventos que
  escribió un ``MsMpEng.exe`` previo, que se reinicia con cada actualización). Un evento
  falsificado ahora siempre lleva una hora posterior: la hora la asigna el sistema;
* sin PID en el evento, o sin ninguna instancia resoluble del escritor (para Defender
  además el colector queda degradado: "Defender no está en ejecución...").

Pendiente de verificación por el usuario: qué PID registra Windows en ``Execution
ProcessID`` para eventos escritos con ``ReportEvent`` (la comprobación del PID supone que
es el del proceso que llama). No se han escrito eventos de prueba en ningún registro.
"""

from __future__ import annotations

import functools
import logging
import os
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Final

import psutil
import pywintypes
import win32api
import win32event
import win32process
import win32service

from tangie.collectors.channels import (
    WRITER_DEFENDER,
    WRITER_EVENTLOG,
    WRITER_HOST,
    WRITER_SCM,
    ChannelSpec,
    EventSpec,
)
from tangie.collectors.render import Rendered
from tangie.common import winpaths

log = logging.getLogger("tangie.collectors.validate")

SYSTEM_SID: Final = "S-1-5-18"
BOOT_MARGIN_SECONDS: Final = 60.0
DEFENDER_SERVICES: Final = ("WinDefend", "WdNisSvc", "MDCoreSvc")
DEFENDER_DOWN_REASON: Final = "Defender no está en ejecución; no se puede verificar el origen"
WRITER_UNVERIFIED_REASON: Final = "no se pudo comprobar el proceso escritor de algunos eventos"
UNKNOWN_CREATED_REASON: Final = (
    "hora de creación del proceso escritor desconocida; el origen no se puede atribuir"
)
UNOPENED_REASON: Final = (
    "no se pudo abrir el proceso escritor ({kind}); el origen de los eventos queda sin verificar"
)
_REFRESH_SECONDS: Final = 30.0
_MAX_INSTANCES: Final = 16
_CREATED_SLACK: Final = 1.0

PidInfo = tuple[int, "float | None"]  # (pid, hora de creación en segundos desde la época)


def _locked(method: Callable[..., Any]) -> Callable[..., Any]:
    """Serializa el método con el ``RLock`` del objeto (SEC-04: el validador se comparte entre la
    instancia vieja y la nueva de un colector y la resolución de escritores muta su estado)."""

    @functools.wraps(method)
    def wrapper(self: Any, *args: Any, **kwargs: Any) -> Any:
        with self._lock:
            return method(self, *args, **kwargs)

    return wrapper


@dataclass(frozen=True)
class Verdict:
    """Resultado de validar un evento."""

    ok: bool
    detail: str = ""
    expected: str = ""
    actual: str = ""
    unverified: bool = False  # aceptado, pero no se pudo comprobar el escritor
    inherent: bool = False  # inverificable por naturaleza (no se cuenta ni degrada)
    quiet: bool = False  # inverificable por antigüedad (se cuenta, pero no degrada)
    reason: str = ""  # motivo de degradación específico (vacío = el genérico)


OK: Final = Verdict(True)
_LABELS: Final = {
    WRITER_EVENTLOG: "servicio EventLog",
    WRITER_SCM: "services.exe",
    WRITER_DEFENDER: "servicios de Defender (WinDefend, MsMpEng.exe)",
}


# --- resolución de procesos ---------------------------------------------------------


def _create_time(pid: int, process: Callable[[int], Any] = psutil.Process) -> float | None:
    try:
        return float(process(pid).create_time())
    except (psutil.Error, OSError):
        return None


def query_service_pid(name: str, *, quiet: bool = False) -> int | None:
    """PID del proceso de un servicio en ejecución (``QueryServiceStatusEx``); ``None`` si no."""
    scm = svc = None
    try:
        scm = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
        svc = win32service.OpenService(scm, name, win32service.SERVICE_QUERY_STATUS)
        pid = win32service.QueryServiceStatusEx(svc).get("ProcessId", 0)
        return int(pid) if pid else None
    except pywintypes.error:
        (log.debug if quiet else log.warning)(
            "No se pudo consultar el PID del servicio %s.", name, exc_info=True
        )
        return None
    finally:
        for handle in (svc, scm):
            if handle is not None:
                try:
                    win32service.CloseServiceHandle(handle)
                except pywintypes.error:
                    log.debug("No se pudo cerrar un identificador de servicio.", exc_info=True)


def query_service_instance(name: str, *, quiet: bool = False) -> PidInfo | None:
    pid = query_service_pid(name, quiet=quiet)
    return None if pid is None else (pid, _create_time(pid))


def query_eventlog_pid() -> int | None:
    """PID del proceso que aloja el servicio EventLog."""
    return query_service_pid("EventLog")


def query_eventlog_instance() -> PidInfo | None:
    return query_service_instance("EventLog")


def query_defender_instances() -> list[PidInfo]:
    """Procesos de los servicios de Defender que existan y estén en ejecución."""
    found: list[PidInfo] = []
    for name in DEFENDER_SERVICES:
        inst = query_service_instance(name, quiet=name != "WinDefend")
        if inst is not None and inst not in found:
            found.append(inst)
    return found


def query_defender_pid() -> int | None:
    found = query_defender_instances()
    return found[0][0] if found else None


def find_scm_instance(
    *,
    eventlog: Callable[[], PidInfo | None] = query_eventlog_instance,
    process: Callable[[int], Any] = psutil.Process,
    system_dir: Callable[[], str] = winpaths.system_dir,
) -> PidInfo | None:
    """``services.exe``: PADRE del proceso del servicio EventLog, con ruta en System32 y
    creado antes que el hijo. ``None`` si no se puede establecer con certeza."""
    inst = eventlog()
    if inst is None:
        return None
    try:
        child = process(inst[0])
        parent = child.parent()
        if parent is None:
            return None
        expected = os.path.join(system_dir(), "services.exe").casefold()
        if (parent.exe() or "").casefold() != expected:
            return None
        created = float(parent.create_time())
        if created > float(child.create_time()):
            return None
        return (int(parent.pid), created)
    except (psutil.Error, OSError):
        log.warning("No se pudo identificar services.exe.", exc_info=True)
        return None


def find_scm_pid() -> int | None:
    inst = find_scm_instance()
    return None if inst is None else inst[0]


def _normalize(result: Any) -> list[PidInfo]:
    """Acepta ``None``, un PID, ``(pid, creado)`` o una lista de ellos."""
    if result is None:
        return []
    if isinstance(result, list):
        out: list[PidInfo] = []
        for item in result:
            out.extend(_normalize(item))
        return out
    if isinstance(result, int):
        return [(result, None)]
    if isinstance(result, tuple) and len(result) == 2 and isinstance(result[0], int):
        return [(result[0], result[1])]
    return []


PROCESS_QUERY_LIMITED_INFORMATION: Final = 0x1000
SYNCHRONIZE: Final = 0x00100000


class Win32ProcessApi:
    """Identificadores de proceso reales.

    Mantener abierto un identificador impide que Windows reutilice el PID mientras la
    instancia está registrada, y permite saber al instante (y con la hora exacta de salida)
    cuándo terminó. Se abre con ``PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE``.

    Requiere privilegios: sin elevación ``OpenProcess`` devuelve "acceso denegado" para el
    svchost de EventLog, services.exe y los servicios de Defender (comprobado en esta máquina);
    ejecutado elevado o como LocalSystem (el caso del servicio de Tangie) se abren todos
    (confirmado por el usuario con las pruebas elevadas). Lo que no se abre queda ``unopened``:
    nunca un OK limpio, y el colector lo indica en su salud."""

    def open(self, pid: int) -> Any:
        return win32api.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, False, pid)

    def creation_time(self, handle: Any) -> float | None:
        try:
            return float(win32process.GetProcessTimes(handle)["CreationTime"].timestamp())
        except (pywintypes.error, KeyError, AttributeError, OverflowError, OSError, ValueError):
            return None

    def exit_time(self, handle: Any) -> float | None:
        """Hora de salida (época, segundos) si el proceso terminó; ``None`` si sigue vivo."""
        if win32event.WaitForSingleObject(handle, 0) != win32event.WAIT_OBJECT_0:
            return None
        try:
            return float(win32process.GetProcessTimes(handle)["ExitTime"].timestamp())
        except (pywintypes.error, KeyError, AttributeError, OverflowError, OSError, ValueError):
            return time.time()  # terminó, pero sin hora exacta: la de ahora (cota superior)

    def close(self, handle: Any) -> None:
        handle.Close()


@dataclass
class _Instance:
    pid: int
    created: float | None
    retired: float | None = None
    handle: Any = None  # identificador abierto (impide la reutilización del PID)
    opened: bool = False  # si no se pudo abrir, la instancia nunca produce "ok"

    def same(self, other: PidInfo) -> bool:
        if self.pid != other[0]:
            return False
        if self.created is None or other[1] is None:
            return True
        return abs(self.created - other[1]) <= _CREATED_SLACK

    def covers(self, ts: float) -> bool:
        if self.created is not None and ts < self.created - _CREATED_SLACK:
            return False
        return self.retired is None or ts <= self.retired


class WriterResolver:
    """Resuelve y recuerda las instancias de los escritores esperados."""

    def __init__(
        self,
        *,
        eventlog_pid: Callable[[], Any] = query_eventlog_instance,
        scm_pid: Callable[[], Any] = find_scm_instance,
        defender_pid: Callable[[], Any] = query_defender_instances,
        boot_time: Callable[[], float] = psutil.boot_time,
        monotonic: Callable[[], float] = time.monotonic,
        wall: Callable[[], float] = time.time,
        process_api: Any = None,
    ) -> None:
        self._api = process_api if process_api is not None else Win32ProcessApi()
        self._lookup = {WRITER_EVENTLOG: eventlog_pid, WRITER_SCM: scm_pid, WRITER_DEFENDER: defender_pid}
        self._inst: dict[str, list[_Instance]] = {k: [] for k in self._lookup}
        self._at: dict[str, float] = {}
        self._boot_time = boot_time
        self._monotonic = monotonic
        self._wall = wall
        self._lock = threading.RLock()

    def boot_epoch(self) -> float:
        return float(self._boot_time())

    def refresh(self, kind: str) -> None:
        """Vuelve a consultar el escritor; retira las instancias que ya no aparecen.

        Las llamadas lentas (SCM, psutil, ``OpenProcess``) se hacen FUERA del cerrojo; los
        resultados se incorporan después bajo el cerrojo (D1). Si otro hilo renovó a la vez, el
        identificador sobrante se cierra.
        """
        with self._lock:
            self._at[kind] = self._monotonic()
            self._poll(kind)
            live = [i for i in self._inst[kind] if i.retired is None]
        current = _normalize(self._lookup[kind]())
        now = self._wall()
        opened = [(cur, self._open_instance(cur)) for cur in current if not any(i.same(cur) for i in live)]
        retries = [  # reintento: p. ej. tras obtener privilegios
            (inst, self._open_instance((inst.pid, inst.created), quiet=True)) for inst in live if not inst.opened
        ]
        with self._lock:
            known = self._inst[kind]
            for inst in known:
                if inst.retired is None and not any(inst.same(c) for c in current):
                    self._retire(inst, self._exit_of(inst) or now)  # otro proceso ocupa su lugar
            for cur, new in opened:
                if any(i.retired is None and i.same(cur) for i in known):
                    self._release(new)  # otro hilo ya lo incorporó
                else:
                    known.append(new)
            for inst, retry in retries:
                if inst.retired is None and not inst.opened and retry.opened:
                    inst.handle, inst.opened = retry.handle, True
                    inst.created = inst.created if inst.created is not None else retry.created
                else:
                    self._release(retry)
            for old in known[:-_MAX_INSTANCES]:
                self._release(old)
            del known[:-_MAX_INSTANCES]

    # --- identificadores de proceso (B-02) ---

    def _open_instance(self, info: PidInfo, *, quiet: bool = False) -> _Instance:
        inst = _Instance(info[0], info[1])
        say = log.debug if quiet else log.warning
        try:
            handle = self._api.open(info[0])
        except (OSError, pywintypes.error):
            say("No se pudo abrir el proceso %s: su instancia no podrá validar eventos.", info[0])
            return inst
        started = self._api.creation_time(handle)
        if info[1] is not None and started is not None and abs(started - info[1]) > 2.0:
            self._close_handle(handle)  # el PID se reutilizó entre la consulta y la apertura
            say("El PID %s cambió de proceso al abrirlo.", info[0])
            return inst
        inst.handle, inst.opened = handle, True
        if inst.created is None:
            inst.created = started  # sin hora de creación de psutil: la del propio identificador
        return inst

    def _close_handle(self, handle: Any) -> None:
        try:
            self._api.close(handle)
        except (OSError, pywintypes.error):
            log.debug("No se pudo cerrar un identificador de proceso.", exc_info=True)

    def _release(self, inst: _Instance) -> None:
        if inst.handle is not None:
            self._close_handle(inst.handle)
            inst.handle = None

    def _exit_of(self, inst: _Instance) -> float | None:
        if inst.handle is None:
            return None
        try:
            return self._api.exit_time(inst.handle)
        except (OSError, pywintypes.error):
            return None

    def _retire(self, inst: _Instance, when: float) -> None:
        inst.retired = when
        self._release(inst)  # ya no hace falta retener el PID

    def _poll(self, kind: str) -> None:
        """Retira, con su hora de salida exacta, las instancias cuyo proceso ya terminó."""
        for inst in self._inst[kind]:
            if inst.retired is None and inst.handle is not None:
                exit_time = self._exit_of(inst)
                if exit_time is not None:
                    self._retire(inst, exit_time)

    @_locked
    def close(self) -> None:
        """Cierra todos los identificadores de proceso (llamar al terminar)."""
        for instances in self._inst.values():
            for inst in instances:
                self._release(inst)

    @_locked
    def covered(self, kind: str, ts: float) -> bool:
        """¿Alguna instancia conocida (viva o retirada) CON hora de creación conocida era el
        escritor esperado en ``ts``? (Sin hora de creación una instancia "cubriría" cualquier
        momento anterior y daría falsificados.)"""
        return any(i.created is not None and i.covers(ts) for i in self._inst[kind])

    @_locked
    def has_unknown_created(self, kind: str) -> bool:
        """¿Hay una instancia viva sin hora de creación conocida?"""
        return any(i.retired is None and i.created is None for i in self._inst[kind])

    @_locked
    def unopened(self, kind: str) -> bool:
        """¿Hay una instancia viva cuyo proceso no se pudo abrir?"""
        return any(i.retired is None and not i.opened for i in self._inst[kind])

    def _fresh(self, kind: str, force: bool) -> None:
        with self._lock:
            last = self._at.get(kind)
        if force or last is None or self._monotonic() - last >= _REFRESH_SECONDS:
            self.refresh(kind)

    def pids(self, kind: str, *, refresh: bool = False) -> tuple[int, ...] | None:
        """PID conocidos (vivos y retirados) del escritor; ``None`` si nunca se resolvió ninguno."""
        self._fresh(kind, refresh)
        with self._lock:
            known = self._inst[kind]
            return tuple(i.pid for i in known) if known else None

    @_locked
    def active(self, kind: str) -> tuple[int, ...]:
        return tuple(i.pid for i in self._inst[kind] if i.retired is None)

    def match(self, kind: str, pid: int, ts: float, *, refresh: bool = False) -> str:
        """``"ok"`` (``pid`` era el escritor en ``ts``), ``"unopened"`` (coincide, pero no se pudo
        abrir el proceso y no hay garantía de que el PID no se reutilizara), ``"none"`` (no hay
        escritor vivo ni coincidencia) o ``"mismatch"``.

        La renovación (llamadas lentas al SCM/psutil/OpenProcess) se hace SIN el cerrojo: una
        comprobación con datos en caché nunca espera a otra que está resolviendo.
        """
        self._fresh(kind, refresh)
        with self._lock:
            self._poll(kind)  # la hora de salida exacta se conoce antes de decidir (consulta sin espera)
            known = self._inst[kind]
            covering = [i for i in known if i.pid == pid and i.covers(ts)]
            if any(i.opened for i in covering):
                return "ok"
            if covering:
                return "unopened"
            return "mismatch" if any(i.retired is None for i in known) else "none"

    @_locked
    def latest_current_created(self, kind: str) -> float | None:
        """Creación MÁS RECIENTE entre las instancias vivas (``None`` si no hay o alguna no tiene
        hora de creación conocida). Un evento posterior a ella lo escribió, como pronto, una
        instancia ya conocida."""
        alive = [i for i in self._inst[kind] if i.retired is None]
        if not alive or any(i.created is None for i in alive):
            return None
        return max(i.created for i in alive if i.created is not None)


class EventValidator:
    """Aplica las comprobaciones de un canal a los eventos leídos."""

    def __init__(
        self,
        spec: ChannelSpec,
        resolver: WriterResolver | None = None,
        *,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._lock = threading.RLock()
        self._spec = spec
        self._resolver = resolver if resolver is not None else WriterResolver()
        self._boot_rid: int | None = None
        self._kinds = tuple(
            sorted({e.writer for e in spec.events if e.writer in (WRITER_EVENTLOG, WRITER_SCM, WRITER_DEFENDER)})  # type: ignore[type-var]
        )
        # Resolución temprana de los escritores que necesita el canal (y se refresca al discrepar).
        for kind in self._kinds:
            try:
                self._resolver.refresh(kind)
            except Exception:  # noqa: BLE001 - no resolver no debe impedir arrancar
                log.warning("No se pudo resolver el escritor %s al iniciar.", kind, exc_info=True)
        # Desde este momento se vigila: todo escritor posterior se habría visto al discrepar.
        self._observed_from = clock()

    def unopened_kinds(self) -> tuple[str, ...]:
        """Escritores de este canal con una instancia viva que no se pudo abrir."""
        return tuple(k for k in self._kinds if self._resolver.unopened(k))

    def boot_epoch(self) -> float:
        return self._resolver.boot_epoch()

    @property
    def boot_record_id(self) -> int | None:
        return self._boot_rid

    @_locked
    def set_boot_record_id(self, record_id: int | None) -> None:
        """``EventRecordID`` del primer registro de este arranque (los menores son de arranques previos)."""
        self._boot_rid = record_id

    def writer_set(self, event_id: int) -> tuple[int, ...] | None:
        """PID conocidos del escritor esperado de un evento (para la herramienta de muestra)."""
        event = self._spec.event(event_id)
        if event is None or event.writer not in (WRITER_EVENTLOG, WRITER_SCM, WRITER_DEFENDER):
            return None
        return self._resolver.pids(event.writer)

    def check(self, rendered: Rendered) -> Verdict:
        # Sin cerrojo propio: el único estado mutable es el del resolutor (que lo protege con el suyo y
        # renueva sin retenerlo); así una comprobación con datos en caché no espera a una renovación lenta.
        if not rendered.system_ok:
            return OK  # sin propiedades del sistema no hay nada que comprobar (ya se contó el error)
        allowed = self._spec.allowed_providers(rendered.event_id)
        if rendered.provider not in allowed:
            return Verdict(
                False,
                f"evento {rendered.event_id} con un proveedor no esperado",
                expected=", ".join(allowed),
                actual=rendered.provider or "(sin nombre)",
            )
        event = self._spec.event(rendered.event_id)
        if event is None or event.writer is None:
            return OK
        return self._check_writer(event, rendered)

    @_locked
    def close(self) -> None:
        self._resolver.close()

    def _previous_boot(self, rendered: Rendered, ts: float) -> bool:
        """De un arranque anterior: el registro es anterior al primero de este arranque Y la
        hora es anterior al arranque (si falta alguno de los dos datos, decide el otro)."""
        before_time = ts < self._resolver.boot_epoch()
        if self._boot_rid is not None and rendered.record_id is not None:
            return rendered.record_id < self._boot_rid and before_time
        return before_time

    def _check_writer(self, event: EventSpec, rendered: Rendered) -> Verdict:
        """Valida el proceso escritor de un evento (ver el docstring del módulo).

        Residuo documentado: un evento anterior al inicio de la vigilancia Y a la creación de la
        instancia viva más reciente, cuyo PID no se conoce, pudo escribirlo una instancia que este
        validador nunca vio (reinicio del servicio, actualización de MsMpEng.exe, arranque
        retrasado, colector recreado). Es la única situación en la que un PID desconocido no se
        marca falsificado y se devuelve ``unverified`` en silencio (``quiet``): se cuenta y la
        alerta lleva "(escritor sin verificar)". Los otros silencios son un arranque anterior y el
        margen de arranque. Si alguna instancia viva no tiene hora de creación conocida, nunca se
        calla: ``unverified`` con motivo, que degrada el colector.
        """
        # El SID de usuario del evento NO prueba el origen (un escritor basado en ReportEvent
        # puede fijarlo): solo cuenta el PID del proceso escritor.
        if event.writer == WRITER_HOST:
            # Lo escribe el propio proceso del usuario (PowerShell): no hay escritor que validar.
            return Verdict(True, unverified=True, inherent=True)
        kind = event.writer
        if kind is None:
            return OK
        pid = rendered.process_id
        stamp = rendered.time_utc
        if pid is None or stamp is None:
            return Verdict(True, unverified=True)
        ts = stamp.timestamp()
        if self._previous_boot(rendered, ts):
            return Verdict(True, unverified=True, quiet=True)  # PID de otro arranque: no atribuible
        result = self._resolver.match(kind, pid, ts)
        if result in ("mismatch", "none"):
            result = self._resolver.match(kind, pid, ts, refresh=True)
        if result == "ok":
            return OK
        if result == "unopened":
            # El PID coincide, pero no se pudo abrir el proceso: no se puede descartar que el
            # PID se reutilizara. Nunca un OK limpio.
            return Verdict(True, unverified=True, reason=UNOPENED_REASON.format(kind=kind))
        # ¿Se conocían TODOS los escritores posibles en ese momento? Sí si el evento es posterior
        # al inicio de la vigilancia (todo escritor nuevo se habría visto al discrepar) o posterior
        # a la creación de la instancia viva más reciente. Si no, pudo escribirlo una instancia
        # que este validador nunca vio (reinicio del servicio, actualización de la plataforma,
        # arranque retrasado, colector recreado).
        latest = self._resolver.latest_current_created(kind)
        complete = ts >= self._observed_from - _CREATED_SLACK or (
            latest is not None and ts >= latest + _CREATED_SLACK
        )
        if complete and self._resolver.covered(kind, ts):
            # Una instancia conocida (aunque ya retirada) era el escritor en ese momento y no
            # es el PID del evento: falsificado, sin atenuantes.
            return self._forged(event, kind, pid)
        if result == "none":
            reason = DEFENDER_DOWN_REASON if kind == WRITER_DEFENDER else ""
            return Verdict(True, unverified=True, reason=reason)
        if ts < self._resolver.boot_epoch() + BOOT_MARGIN_SECONDS:
            return Verdict(True, unverified=True, quiet=True)  # margen de arranque: no se concluye
        if not complete:
            if self._resolver.has_unknown_created(kind):
                # No se puede razonar por fechas: nunca en silencio (degrada y se cuenta).
                return Verdict(True, unverified=True, reason=UNKNOWN_CREATED_REASON)
            return Verdict(True, unverified=True, quiet=True)  # residuo documentado (ver arriba)
        return self._forged(event, kind, pid)

    def _forged(self, event: EventSpec, kind: str, pid: int) -> Verdict:
        return Verdict(
            False,
            f"evento {event.event_id} escrito por un proceso que no es el esperado",
            expected=f"{_LABELS.get(kind, kind)} (PID {', '.join(str(p) for p in self._resolver.active(kind))})",
            actual=f"PID {pid}",
        )


def boot_query(boot_epoch: float) -> str:
    """XPath: eventos con ``TimeCreated`` desde el arranque (para hallar el primer registro)."""
    iso = datetime.fromtimestamp(boot_epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    return f"*[System[TimeCreated[@SystemTime>='{iso}']]]"
