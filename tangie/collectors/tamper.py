"""Monitor de manipulación (tamper): evidencia, no prevención.

Un atacante administrador siempre puede desactivar un EDR de modo usuario; este monitor
deja EVIDENCIA (observaciones sintéticas del origen ``tamper``, contrato en
``detection/fields.py``) de que la telemetría de la que depende Tangie fue alterada.

Un hilo acotado (no demonio) ejecuta cada ``collectors.tamper_interval_seconds`` (30 s) o
al instante cuando cambia el registro (``RegNotifyChangeKeyValue`` sobre las claves de los
servicios de Sysmon; si el registro falla se sondea por intervalo) estas comprobaciones, cada
una aislada de las demás (un fallo se cuenta, degrada el colector y nunca mata el hilo):

* id 1 Sysmon ausente: falta el servicio y/o el controlador (una vez por transición; el
  detalle dice qué parte);
* id 2 Sysmon no fiable: el binario no supera ``verify_sysmon`` (al iniciar, cada 10 min y
  cuando cambian el ``ImagePath`` o el tamaño/fecha del archivo), el ``ImagePath`` es
  inaceptable o el registro del proveedor ETW de Sysmon ya no apunta al binario verificado.
  La advertencia "hash no fijado" NO es manipulación: solo degrada la salud;
* id 3 Sysmon detenido: servicio o controlador no están en ejecución (una vez por
  transición y de nuevo cada hora mientras siga así). Además del ciclo de 30 s, cada 5 s se
  consulta solo el estado del servicio y del controlador (``QueryServiceStatus``); una parada
  y reinicio entre dos sondeos solo la ven las reglas por eventos (System 7036/7040 y Sysmon 4,
  TG-TMP-002), que son el respaldo basado en eventos;
* id 4 deriva de configuración: la huella de ``SysmonDrv\\Parameters`` (todos sus valores más la
  altitud del minifiltro) difiere de la línea base escrita por ``python -I tools\\sysmon_cli.py apply``
  (una vez por huella distinta). Sin línea base solo se degrada la salud;
* id 8 archivo de Tangie modificado, añadido o eliminado: solo en una instalación congelada
  bajo Program Files (``tangie.collectors.integrity``: manifiesto SHA-256, primera instantánea y
  ``install_manifest.json`` que generará H4). En desarrollo (sin congelar) no se comprueba y la
  salud lo indica. También se usa cuando la línea base de Sysmon es inválida o insegura, se
  elimina ("línea base de Sysmon eliminada"; se sigue comparando con la última conocida) o se
  reemplaza ("línea base de Sysmon reemplazada": también tras un ``apply`` legítimo, a propósito:
  es la pista de auditoría);
* id 7 interrupción del servicio: ``downtime_observation`` (función pura) la llama el servicio
  al arrancar con el último latido guardado (H1g). El monitor ofrece el gancho ``heartbeat``
  del constructor: se invoca con la hora UTC en cada ciclo para que el servicio la persista.

Los canales de eventos desactivados o con ACL alterada ya los cubre el colector de Event
Log (H1d) y no se duplican aquí.

El formato de ``install_manifest.json`` y el contrato con H4 (autenticidad por el ejecutable
firmado) están en ``tangie/collectors/integrity.py``.

``record_id`` de cada observación: contador propio del monitor sembrado con la hora en ms,
de modo que el ``event_uid`` es único y determinista por emisión. Si el destino aplica
contrapresión (``submit_observation`` devuelve ``False``) las observaciones quedan en una
cola local (256) y se reintentan; si desborda se descarta la más antigua y se cuenta.
"""

from __future__ import annotations

import dataclasses
import logging
import os
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Final, Mapping, Sequence

import pywintypes
import win32api
import win32con
import win32event

from tangie.collectors.base import CollectorHealth, CollectorState, RateLimitedLog, Sink
from tangie.collectors.integrity import (  # noqa: F401  (se reexportan para los usuarios del monitor)
    DEV_MODE_REASON,
    MANIFEST_NAME,
    UNPLACED_REASON,
    SENT_UNREADABLE,
    InstallIntegrity,
    IntegrityAborted,
    IntegrityChange,
    build_integrity,
)
from tangie.common import winpaths
from tangie.common.config import TangieConfig
from tangie.common.paths import TangiePaths
from tangie.detection.fields import (
    TAMPER_FILE_CHANGED,
    TAMPER_SERVICE_GAP,
    TAMPER_SYSMON_CONFIG_DRIFT,
    TAMPER_SYSMON_MISSING,
    TAMPER_SYSMON_STOPPED,
    TAMPER_SYSMON_UNTRUSTED,
)
from tangie.detection.observation import Observation, make_observation
from tangie.storage.records import to_ms
from tangie.sysmon import SYSMON_DRIVER_NAME, SYSMON_SERVICE_NAMES
from tangie.sysmon.configstate import (
    Baseline,
    BaselineError,
    ConfigStateError,
    baseline_path,
    read_baseline,
    read_rules_fingerprint,
)
from tangie.sysmon.locate import (
    InvalidImagePathError,
    LocateError,
    SysmonInstall,
    locate_sysmon,
    query_driver_state,
    query_service_state,
)
from tangie.sysmon.publisher import PUBLISHER_TAMPER_DETAIL, publisher_mismatch
from tangie.sysmon.registry import KEY_NOTIFY_64, RegistryError
from tangie.sysmon.verify import SysmonVerdict, verify_sysmon

log = logging.getLogger("tangie.collectors.tamper")

NAME: Final = "tamper"
CHANNEL: Final = "Tangie-EDR"
PROVIDER: Final = "Tangie-EDR.Tamper"
VERIFY_EVERY_SECONDS: Final = 600.0
INTEGRITY_EVERY_SECONDS: Final = 600.0
STOPPED_REPEAT_SECONDS: Final = 3600.0
MIN_GAP_SECONDS: Final = 2.0
RETRY_PENDING_SECONDS: Final = 2.0
WATCH_RETRY_SECONDS: Final = 60.0
STATE_POLL_SECONDS: Final = 5.0
MAX_PENDING: Final = 256
MAX_CHANGES_PER_CYCLE: Final = 20
_STOPPED_STATES: Final = frozenset({"stopped", "stop_pending"})
_NOTIFY_FILTER: Final = 0x1 | 0x2 | 0x4 | 0x8  # nombre | atributos | último cambio | seguridad
_ERR_NOT_FOUND: Final = frozenset({2, 3})
_MAX_DETAIL: Final = 400


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _short_hash(value: str | None) -> str:
    if not value:
        return "(ausente)"
    return value[:12].lower()


def _clip(text: str, limit: int = _MAX_DETAIL) -> str:
    return text.replace("\r", " ").replace("\n", " ")[:limit]


def _query_states(install: SysmonInstall) -> tuple[str | None, str | None]:
    """Estado del servicio y del controlador con ``QueryServiceStatus`` (consulta barata)."""
    return query_service_state(install.service_name), query_driver_state()


def _fmt_hash(value: str) -> str:
    if value == SENT_UNREADABLE:
        return "(ilegible)"
    return _short_hash(value) if value else ""


# --- servicio detenido durante un tiempo (id 7) ------------------------------------


def downtime_observation(
    last_seen_utc: datetime | None,
    now_utc: datetime,
    threshold_s: float = 120.0,
    *,
    record_id: int | None = None,
) -> Observation | None:
    """Observación id 7 si pasaron más de ``threshold_s`` segundos desde el último latido.

    Función pura (sin E/S): el servicio la llama al arrancar con el último latido guardado
    (H1g). ``None`` si no hay latido previo o el hueco no supera el umbral. Un reloj que
    retrocede (diferencia negativa) tampoco genera observación: lo cubre el evento 4616.
    """
    if last_seen_utc is None:
        return None
    for value in (last_seen_utc, now_utc):
        if not isinstance(value, datetime) or value.tzinfo is None:
            raise ValueError("Las fechas deben incluir zona horaria.")
    gap = (now_utc - last_seen_utc).total_seconds()
    if gap <= threshold_s:
        return None
    rid = to_ms(now_utc) if record_id is None else record_id
    return make_observation(
        "tamper",
        TAMPER_SERVICE_GAP,
        {
            "Detail": "el servicio de Tangie estuvo inactivo",
            "Seconds": str(int(gap)),
            "Expected": f"hueco máximo de {int(threshold_s)} s",
            "Actual": f"{int(gap)} s sin latido",
        },
        time_utc=now_utc,
        channel=CHANNEL,
        provider=PROVIDER,
        record_id=rid,
    )


# (La integridad de la instalación -id 8- vive en ``tangie.collectors.integrity``.)


# --- notificaciones del registro -----------------------------------------------------

DEFAULT_WATCH_TARGETS: Final[tuple[tuple[str, bool], ...]] = tuple(
    (f"SYSTEM\\CurrentControlSet\\Services\\{name}", False) for name in SYSMON_SERVICE_NAMES
) + ((f"SYSTEM\\CurrentControlSet\\Services\\{SYSMON_DRIVER_NAME}", True),)


@dataclass
class _Slot:
    key: Any
    event: Any
    target: int
    subtree: bool


class RegistryWatcher:
    """Eventos de ``RegNotifyChangeKeyValue`` sobre claves de HKLM (asíncronos, un evento por clave).

    Las claves que no existen se reintentan cada ``retry_seconds`` (Sysmon puede instalarse
    después). Si una clave existe pero no se puede registrar, ``failed`` es verdadero y el
    monitor sigue sondeando por intervalo.
    """

    def __init__(
        self,
        targets: Sequence[tuple[str, bool]] = DEFAULT_WATCH_TARGETS,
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
        self._slots: dict[int, _Slot] = {}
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
        """Intenta registrar las claves que aún no lo están (acotado por ``retry_seconds``)."""
        if self._closed:
            return
        now = self._mono()
        for index, (subkey, subtree) in enumerate(self._targets):
            if index in self._slots or now < self._next_try.get(index, 0.0):
                continue
            self._next_try[index] = now + self._retry
            self._register(index, subkey, subtree)

    def _register(self, index: int, subkey: str, subtree: bool) -> None:
        try:
            key = self._api.RegOpenKeyEx(win32con.HKEY_LOCAL_MACHINE, subkey, 0, KEY_NOTIFY_64)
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
        slot = _Slot(key, evt, index, subtree)
        try:
            self._api.RegNotifyChangeKeyValue(key, subtree, _NOTIFY_FILTER, evt, True)
        except pywintypes.error:
            self._close_slot(slot)
            self._failed.add(index)
            return
        self._failed.discard(index)
        self._slots[index] = slot

    def handles(self) -> list[Any]:
        return [self._slots[i].event for i in sorted(self._slots)]

    def consume(self, position: int) -> None:
        """Vuelve a armar la notificación del ``position``-ésimo evento devuelto por ``handles()``."""
        order = sorted(self._slots)
        if not 0 <= position < len(order):
            return
        index = order[position]
        slot = self._slots[index]
        try:
            self._api.RegNotifyChangeKeyValue(slot.key, slot.subtree, _NOTIFY_FILTER, slot.event, True)
        except pywintypes.error:
            # La clave se borró o ya no es válida: se cierra y se reintenta más tarde.
            self._close_slot(self._slots.pop(index))
            self._next_try[index] = self._mono() + self._retry

    @staticmethod
    def _close_slot(slot: _Slot) -> None:
        for handle in (slot.key, slot.event):
            try:
                handle.Close()
            except (pywintypes.error, AttributeError):
                log.debug("No se pudo cerrar un identificador del registro.", exc_info=True)

    def close(self) -> None:
        self._closed = True
        for slot in list(self._slots.values()):
            self._close_slot(slot)
        self._slots.clear()


# --- el monitor ------------------------------------------------------------------------


class TamperMonitor:
    """Colector sintético de manipulación (ver el docstring del módulo)."""

    name = NAME

    def __init__(
        self,
        config: TangieConfig,
        sink: Sink,
        *,
        paths: TangiePaths,
        clock: Callable[[], datetime] = _utc_now,
        monotonic: Callable[[], float] = time.monotonic,
        win: Any = win32event,
        locate: Callable[[], SysmonInstall | None] | None = None,
        driver_state: Callable[[], str | None] = query_driver_state,
        verify: Callable[[SysmonInstall], SysmonVerdict] | None = None,
        fingerprint: Callable[[], str | None] = read_rules_fingerprint,
        baseline: Callable[[], Baseline | None] | None = None,
        publisher: Callable[[str], str | None] = publisher_mismatch,
        integrity: InstallIntegrity | None = None,
        integrity_reason: str | None = None,
        frozen: bool | None = None,
        watcher: RegistryWatcher | None = None,
        heartbeat: Callable[[datetime], None] | None = None,
        stat: Callable[[str], os.stat_result] = os.stat,
        min_gap_seconds: float = MIN_GAP_SECONDS,
        verify_every_seconds: float = VERIFY_EVERY_SECONDS,
        integrity_every_seconds: float = INTEGRITY_EVERY_SECONDS,
        stopped_repeat_seconds: float = STOPPED_REPEAT_SECONDS,
        state_poll_seconds: float = STATE_POLL_SECONDS,
        quick_states: Callable[[SysmonInstall], tuple[str | None, str | None]] | None = None,
    ) -> None:
        self._sink = sink
        self._clock = clock
        self._mono = monotonic
        self._win = win
        self._interval = float(config.collectors.tamper_interval_seconds)
        self._locate = locate if locate is not None else locate_sysmon
        self._driver_state = driver_state
        self._verify = verify if verify is not None else (lambda i: verify_sysmon(i, config.sysmon))
        self._fingerprint = fingerprint
        if baseline is not None:
            self._baseline = baseline
        else:
            data_dir = paths.data_dir
            self._baseline = lambda: read_baseline(data_dir, winpaths.program_data_dir())
        self._baseline_file = baseline_path(paths.data_dir)
        self._publisher = publisher
        self._heartbeat = heartbeat
        self._stat = stat
        self._min_gap = min_gap_seconds
        self._verify_every = verify_every_seconds
        self._integrity_every = integrity_every_seconds
        self._stopped_repeat = stopped_repeat_seconds
        self._poll = max(0.5, float(state_poll_seconds))
        self._quick_states = quick_states if quick_states is not None else _query_states
        self._last_baseline: Baseline | None = None
        self._baseline_deleted = False
        self._watcher = watcher if watcher is not None else RegistryWatcher()

        is_frozen = bool(getattr(sys, "frozen", False)) if frozen is None else frozen
        self._integrity = integrity
        self._integrity_reason = ""
        if integrity is None:
            self._integrity, self._integrity_reason = build_integrity(paths, frozen=is_frozen)
        elif integrity_reason:
            self._integrity_reason = integrity_reason

        self._wlog = RateLimitedLog(log, per_minute=10, monotonic=monotonic)
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._stop_evt = win.CreateEvent(None, True, False, None)
        self._stopped = False
        self._failed = False
        self._cleaned = False
        self._reasons: dict[str, str] = {}
        self._pending: deque[Observation] = deque()
        self._rid = to_ms(clock())
        self._events = 0
        self._backpressure = 0
        self._synthetic_dropped = 0
        self._last_event: datetime | None = None
        self.check_errors = 0
        self._check_errors_by: dict[str, int] = {}
        self.cycles = 0
        self.wakeups = 0

        # estado de las transiciones (solo lo toca el hilo del monitor o las pruebas)
        self._install: SysmonInstall | None = None
        self._invalid_image = False
        self._missing: frozenset[str] = frozenset()
        self._stopped_key: tuple[str, ...] | None = None
        self._stopped_at = 0.0
        self._verify_sig: tuple[str, tuple[int, int] | None] | None = None
        self._next_verify = 0.0
        self._untrusted_key: str | None = None
        self._publisher_key: str | None = None
        self._drift_key: str | None = None
        self._baseline_error_key: str | None = None
        self._next_integrity = 0.0
        self._integrity_seen: set[tuple[str, str, str]] = set()
        self._integrity_started = False
        if self._integrity_reason:
            self._reasons["integrity"] = self._integrity_reason

    # --- API pública ----------------------------------------------------------------

    def start(self) -> None:
        with self._lock:
            if self._thread is not None:
                raise RuntimeError("El monitor ya se inició.")
            self._thread = threading.Thread(target=self._run, name=f"tangie-{NAME}", daemon=False)
        self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        """Pide la parada y espera al hilo como máximo ``timeout`` segundos."""
        with self._lock:
            self._stopped = True
            thread = self._thread
        try:
            self._win.SetEvent(self._stop_evt)
        except pywintypes.error:
            log.debug("El evento de parada ya estaba cerrado.", exc_info=True)
        if thread is not None and thread is not threading.current_thread():
            thread.join(max(0.0, timeout))
            if thread.is_alive():
                log.error("El monitor de manipulación no terminó en %.1f s.", timeout)
                self._set_reason("stop", "el hilo no terminó a tiempo al detenerse")
                return
        self._cleanup()

    def alive(self) -> bool:
        """¿Sigue vivo el hilo del monitor? (``health().state`` puede decir "stopped" antes de la unión)."""
        with self._lock:
            thread = self._thread
        return thread is not None and thread.is_alive()

    def health(self) -> CollectorHealth:
        with self._lock:
            state: CollectorState
            if self._failed:
                state = "failed"
            elif self._stopped or self._thread is None:
                state = "stopped"
            elif self._reasons:
                state = "degraded"
            else:
                state = "running"
            return CollectorHealth(
                name=NAME,
                state=state,
                reason="; ".join(self._reasons.values()),
                events=self._events,
                backpressure_waits=self._backpressure,
                last_event_utc=self._last_event,
                synthetic_dropped=self._synthetic_dropped,
            )

    # --- hilo -----------------------------------------------------------------------

    def _stopping(self) -> bool:
        return self._win.WaitForSingleObject(self._stop_evt, 0) == self._win.WAIT_OBJECT_0

    def _sleep(self, seconds: float) -> bool:
        """Espera interrumpible; ``True`` si se pidió parar."""
        ms = max(0, int(seconds * 1000))
        return self._win.WaitForSingleObject(self._stop_evt, ms) == self._win.WAIT_OBJECT_0

    def _run(self) -> None:
        try:
            while not self._stopping():
                try:
                    self.check_once()
                except Exception:  # noqa: BLE001 - el hilo nunca debe morir por una comprobación
                    log.exception("Error inesperado en el monitor de manipulación; se reintenta.")
                    self._set_reason("internal", "error interno del monitor (se reintenta)")
                try:
                    stop = self._wait()
                except Exception:  # noqa: BLE001 - fallback: espera por intervalo sin notificaciones
                    self._wlog.warning("Falló la espera del monitor; se sondea por intervalo.", exc_info=True)
                    self._set_reason("wait", "la espera de notificaciones falló (se consulta por intervalo)")
                    stop = self._sleep(max(self._min_gap, min(self._interval, self._poll)))
                if stop:
                    break
        except BaseException:  # noqa: BLE001 - se registra y se marca como fallido
            log.exception("El monitor de manipulación terminó con un error.")
            with self._lock:
                self._failed = True
            raise
        finally:
            self._cleanup()

    def _wait(self) -> bool:
        """Espera el intervalo, una notificación del registro o la parada. ``True`` = parar."""
        try:
            self._watcher.refresh()
        except Exception:  # noqa: BLE001 - la vigilancia del registro es opcional
            self._wlog.warning("Falló el registro de notificaciones.", exc_info=True)
        self._clear_reason("wait")
        self._update_watch_reason()
        timeout = RETRY_PENDING_SECONDS if self._pending else self._interval
        # Se espera en tramos de ``_poll`` s; al final de cada tramo se consulta barato el estado de
        # los servicios (SEC-09). Es un número fijo de tramos (no depende del reloj).
        slice_s = min(timeout, self._poll)
        slices = max(1, int(timeout / slice_s + 0.999))
        handles = [self._stop_evt, *self._watcher.handles()]
        base = self._win.WAIT_OBJECT_0
        for _ in range(slices):
            result = self._win.WaitForMultipleObjects(handles, False, max(0, int(slice_s * 1000)))
            if result == base:
                return True
            position = result - base
            if 0 < position < len(handles):
                self.wakeups += 1
                try:
                    self._watcher.consume(position - 1)
                except Exception:  # noqa: BLE001
                    self._wlog.warning("Falló el rearme de una notificación.", exc_info=True)
                return self._sleep(self._min_gap)  # agrupa ráfagas de cambios
            if result != self._win.WAIT_TIMEOUT:
                return self._sleep(self._min_gap)  # espera fallida: evita girar en vacío
            if self._guard_poll():
                return False  # el sondeo vio algo que exige un ciclo completo ya
        return False

    def _guard_poll(self) -> bool:
        """Sondeo barato del estado de los servicios; ``True`` si hay que hacer un ciclo completo."""
        try:
            return self._quick_poll(self._mono())
        except Exception:  # noqa: BLE001 - el sondeo es un refuerzo; el ciclo completo sigue vigente
            self.check_errors += 1
            self._wlog.warning("Falló el sondeo rápido del estado de Sysmon.", exc_info=True)
            self._set_reason("check_poll", "el sondeo rápido del estado de Sysmon falló")
            return False

    def _quick_poll(self, now: float) -> bool:
        install = self._install
        if install is None:
            return False
        service_state, driver_state = self._quick_states(install)
        self._clear_reason("check_poll")
        if service_state is None or (install.driver_present and driver_state is None):
            return True  # desapareció una parte: lo resuelve el ciclo completo (id 1)
        updated = dataclasses.replace(install, service_state=service_state, driver_state=driver_state)
        self._install = updated
        self._evaluate_stopped(updated, now)
        self._flush()
        return False

    def _update_watch_reason(self) -> None:
        if self._watcher.failed:
            self._set_reason(
                "watch", "notificaciones del registro no disponibles (se consulta por intervalo)"
            )
        else:
            self._clear_reason("watch")

    # --- un ciclo ---------------------------------------------------------------------

    def check_once(self) -> None:
        """Un ciclo completo de comprobaciones (aisladas) y envío al destino."""
        now = self._mono()
        self.cycles += 1
        self._guard("install", self._check_install, now)
        self._guard("binary", self._check_binary, now)
        self._guard("config", self._check_config, now)
        self._guard("integrity", self._check_integrity, now)
        self._guard("heartbeat", self._beat)
        self._flush()

    def _guard(self, name: str, fn: Callable[..., None], *args: Any) -> None:
        key = f"check_{name}"
        try:
            fn(*args)
        except Exception:  # noqa: BLE001 - una comprobación fallida no debe afectar a las demás
            self.check_errors += 1
            count = self._check_errors_by.get(name, 0) + 1
            self._check_errors_by[name] = count
            self._wlog.warning("Falló la comprobación '%s' del monitor de manipulación.", name, exc_info=True)
            self._set_reason(key, f"la comprobación '{name}' falló ({count} veces)")
        else:
            self._clear_reason(key)

    def _beat(self) -> None:
        if self._heartbeat is not None:
            self._heartbeat(self._clock())

    # --- comprobaciones ---------------------------------------------------------------

    def _check_install(self, now: float) -> None:
        try:
            install = self._locate()
        except InvalidImagePathError as exc:
            self._clear_reason("locate")
            self._install = None
            self._invalid_image = True
            self._set_missing(frozenset())
            self._report_untrusted((f"ImagePath de Sysmon no válido: {exc.reason}",), "", None)
            return
        except LocateError as exc:
            self._set_reason("locate", f"no se pudo consultar Sysmon: {_clip(str(exc), 120)}")
            return
        self._clear_reason("locate")
        self._install = install
        self._invalid_image = False
        if install is None:
            try:
                driver = self._driver_state()
            except LocateError:
                driver = "unknown"
            parts = {"servicio"} | ({"controlador"} if driver is None else set())
            self._set_missing(frozenset(parts))
            self._stopped_key = None
            self._verify_sig = None
            return
        self._set_missing(frozenset() if install.driver_present else frozenset({"controlador"}))
        self._evaluate_stopped(install, now)

    def _evaluate_stopped(self, install: SysmonInstall, now: float) -> None:
        """id 3: una vez por transición y de nuevo cada hora mientras siga detenido.

        Se evalúa en el ciclo completo (30 s) y en el sondeo barato de estado (5 s). Si alguien
        detiene y reinicia Sysmon entre dos sondeos no se ve el estado; lo cubren las reglas por
        eventos: System 7036/7040 (colector de Event Log) y Sysmon 4 (TG-TMP-002).
        """
        bad: list[str] = []
        if install.service_state in _STOPPED_STATES:
            bad.append(f"servicio {install.service_state}")
        if install.driver_present and install.driver_state in _STOPPED_STATES:
            bad.append(f"controlador {install.driver_state}")
        if bad:
            key = tuple(bad)
            if key != self._stopped_key or now - self._stopped_at >= self._stopped_repeat:
                self._emit(
                    TAMPER_SYSMON_STOPPED,
                    {
                        "Detail": "Sysmon detenido: " + ", ".join(bad),
                        "Expected": "running",
                        "Actual": ", ".join(bad),
                        "Path": install.binary_path,
                    },
                )
                self._stopped_key = key
                self._stopped_at = now
        else:
            self._stopped_key = None

    def _set_missing(self, parts: frozenset[str]) -> None:
        if parts and parts != self._missing:
            names = {"servicio": "el servicio de Sysmon", "controlador": f"el controlador {SYSMON_DRIVER_NAME}"}
            text = " y ".join(names[p] for p in sorted(parts))
            self._emit(
                TAMPER_SYSMON_MISSING,
                {
                    "Detail": f"falta {text}",
                    "Expected": "servicio y controlador de Sysmon instalados",
                    "Actual": "falta: " + ", ".join(sorted(parts)),
                },
            )
        self._missing = parts

    def _stat_signature(self, path: str) -> tuple[int, int] | None:
        try:
            st = self._stat(path)
        except OSError:
            return None
        return (int(st.st_size), int(st.st_mtime_ns))

    def _check_binary(self, now: float) -> None:
        install = self._install
        if install is None:
            if not self._invalid_image:  # con un ImagePath inválido se conserva la deduplicación
                self._untrusted_key = None
            self._publisher_key = None
            self._clear_reason("sysmon_warn")
            return
        signature = (install.binary_path, self._stat_signature(install.binary_path))
        if self._verify_sig != signature or now >= self._next_verify:
            verdict = self._verify(install)
            self._verify_sig = signature
            self._next_verify = now + self._verify_every
            if verdict.warnings:
                self._set_reason("sysmon_warn", "; ".join(verdict.warnings))
            else:
                self._clear_reason("sysmon_warn")
            if verdict.trusted:
                self._untrusted_key = None
            else:
                self._report_untrusted(verdict.reasons, install.binary_path, verdict.sha256)
        try:
            mismatch = self._publisher(install.binary_path)
        except RegistryError as exc:
            self._set_reason("publisher", f"no se pudo leer el registro del proveedor ETW: {_clip(str(exc), 100)}")
            return
        self._clear_reason("publisher")
        if mismatch is None:
            self._publisher_key = None
        elif mismatch != self._publisher_key:
            self._emit(
                TAMPER_SYSMON_UNTRUSTED,
                {
                    "Detail": PUBLISHER_TAMPER_DETAIL,
                    "Expected": install.binary_path,
                    "Actual": _clip(mismatch, 300),
                    "Path": install.binary_path,
                },
            )
            self._publisher_key = mismatch

    def _report_untrusted(self, reasons: Sequence[str], path: str, sha256: str | None) -> None:
        key = "; ".join(reasons)
        if key == self._untrusted_key:
            return
        self._untrusted_key = key
        self._emit(
            TAMPER_SYSMON_UNTRUSTED,
            {
                "Detail": _clip("Sysmon no es de confianza: " + key),
                "Path": path,
                "Expected": "binario firmado por Microsoft en el directorio de Windows",
                "Actual": _short_hash(sha256),
            },
        )

    def _check_config(self, now: float) -> None:
        if self._install is None:
            self._drift_key = None
            return
        try:
            base = self._baseline()
        except BaselineError as exc:
            self._set_reason("baseline", "línea base de Sysmon inválida o insegura")
            key = _clip(str(exc), 200)
            if key != self._baseline_error_key:
                self._baseline_error_key = key
                self._emit(
                    TAMPER_FILE_CHANGED,
                    {
                        "Detail": "línea base de Sysmon inválida o insegura: " + key,
                        "Path": self._baseline_file,
                        "Expected": "archivo de solo administradores con formato válido",
                        "Actual": "inválido o inseguro",
                    },
                )
            if self._last_baseline is None:
                return
            base = self._last_baseline  # se sigue comparando con la última línea base buena
        else:
            self._baseline_error_key = None
            base = self._track_baseline(base)
            if base is None:
                self._set_reason(
                    "baseline", "sin línea base de Sysmon (se crea con 'python -I tools\\sysmon_cli.py apply')"
                )
                self._drift_key = None
                return
        self._clear_reason("baseline")
        try:
            current = self._fingerprint()
        except ConfigStateError as exc:
            self._set_reason("fingerprint", f"no se pudo leer la configuración activa de Sysmon: {_clip(str(exc), 100)}")
            return
        self._clear_reason("fingerprint")
        if current is not None and current.upper() == base.fingerprint:
            self._drift_key = None
            return
        key = current.upper() if current is not None else "(ausente)"
        if key != self._drift_key:
            self._drift_key = key
            self._emit(
                TAMPER_SYSMON_CONFIG_DRIFT,
                {
                    "Detail": "la configuración activa de Sysmon difiere de la línea base",
                    "Expected": _short_hash(base.fingerprint),
                    "Actual": _short_hash(current),
                },
            )

    def _track_baseline(self, base: Baseline | None) -> Baseline | None:
        """Detecta que la línea base desapareció o fue reemplazada (id 8: pista de auditoría).

        Devuelve la línea base contra la que comparar: la actual o, si se borró, la última
        conocida. Un reemplazo legítimo (otro ``apply``) también se notifica a propósito.
        """
        last = self._last_baseline
        if base is None:
            if last is None:
                return None
            if not self._baseline_deleted:
                self._baseline_deleted = True
                self._emit(
                    TAMPER_FILE_CHANGED,
                    {
                        "Detail": "línea base de Sysmon eliminada",
                        "Path": self._baseline_file,
                        "Expected": _short_hash(last.fingerprint),
                        "Actual": "(ausente)",
                    },
                )
            return last
        self._baseline_deleted = False
        if last is not None and base != last:
            self._emit(
                TAMPER_FILE_CHANGED,
                {
                    "Detail": "línea base de Sysmon reemplazada",
                    "Path": self._baseline_file,
                    "Expected": _short_hash(last.fingerprint),
                    "Actual": _short_hash(base.fingerprint),
                },
            )
        self._last_baseline = base
        return base

    def _check_integrity(self, now: float) -> None:
        integrity = self._integrity
        if integrity is None or now < self._next_integrity:
            return
        self._next_integrity = now + self._integrity_every
        try:
            if not self._integrity_started:
                self._integrity_started = True
                changes = integrity.start(self._stopping)
            else:
                changes = integrity.check(self._stopping)
        except IntegrityAborted:
            return  # se pidió parar durante el recorrido
        if integrity.unreadable:
            self._set_reason("integrity_io", f"{integrity.unreadable} archivos de la instalación no se pudieron leer")
        else:
            self._clear_reason("integrity_io")
        if integrity.truncated:
            self._set_reason("integrity_cap", "demasiados archivos en la instalación; integridad parcial")
        fresh = [
            c for c in changes if (c.key, c.kind, c.actual) not in self._integrity_seen
        ]
        for change in fresh[:MAX_CHANGES_PER_CYCLE]:
            self._integrity_seen.add((change.key, change.kind, change.actual))
            self._emit(
                TAMPER_FILE_CHANGED,
                {
                    "Detail": change.detail,
                    "Path": change.path,
                    "Expected": _fmt_hash(change.expected),
                    "Actual": _fmt_hash(change.actual),
                },
            )
        extra = fresh[MAX_CHANGES_PER_CYCLE:]
        if extra:
            for change in extra:
                self._integrity_seen.add((change.key, change.kind, change.actual))
            self._emit(
                TAMPER_FILE_CHANGED,
                {
                    "Detail": "más cambios en archivos de Tangie no detallados por límite",
                    "Count": str(len(extra)),
                },
            )

    # --- emisión ----------------------------------------------------------------------

    def _emit(self, event_id: int, fields: Mapping[str, str]) -> None:
        clean = {k: v for k, v in fields.items() if v != ""}
        self._rid += 1
        obs = make_observation(
            "tamper",
            event_id,
            clean,
            time_utc=self._clock(),
            channel=CHANNEL,
            provider=PROVIDER,
            record_id=self._rid,
        )
        if len(self._pending) >= MAX_PENDING:
            self._pending.popleft()
            with self._lock:
                self._synthetic_dropped += 1
            log.error("Cola de observaciones del monitor de manipulación desbordada.")
        self._pending.append(obs)

    def _flush(self) -> None:
        while self._pending:
            obs = self._pending[0]
            try:
                accepted = self._sink.submit_observation(obs)
            except Exception:  # noqa: BLE001 - el destino no debe matar al monitor
                self._wlog.warning("El destino rechazó una observación de manipulación.", exc_info=True)
                self._set_reason("sink", "el destino de observaciones falló (se reintenta)")
                return
            self._clear_reason("sink")
            if not accepted:
                with self._lock:
                    self._backpressure += 1
                return
            self._pending.popleft()
            with self._lock:
                self._events += 1
                self._last_event = obs.time_utc

    # --- estado -------------------------------------------------------------------------

    def _set_reason(self, key: str, text: str) -> None:
        with self._lock:
            self._reasons[key] = text

    def _clear_reason(self, key: str) -> None:
        with self._lock:
            self._reasons.pop(key, None)

    def _cleanup(self) -> None:
        """Cierra el vigilante del registro y el evento de parada (idempotente)."""
        with self._lock:
            if self._cleaned:
                return
            self._cleaned = True
            self._stopped = True
        try:
            self._watcher.close()
        except Exception:  # noqa: BLE001
            log.debug("No se pudo cerrar el vigilante del registro.", exc_info=True)
        try:
            self._stop_evt.Close()
        except (pywintypes.error, AttributeError):
            log.debug("No se pudo cerrar el evento de parada.", exc_info=True)
