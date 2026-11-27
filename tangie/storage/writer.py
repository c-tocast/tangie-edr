"""Escritor por lotes: un único hilo posee la conexión de escritura.

Garantías:
* Cola de eventos acotada en número y en bytes: ``submit`` nunca bloquea indefinidamente
  (devuelve False y cuenta). Los comandos usan una cola propia (64) para que el IPC no
  compita con los eventos y falle rápido si se llena.
* Orden FIFO de los registros: el ``BookmarkRecord`` enviado después de los eventos que
  cubre se confirma en la misma transacción o en una posterior, nunca antes.
* Si un evento de un canal se pierde por un fallo del entorno o por la cola (no por un
  dato defectuoso ni por presión de espacio), los marcadores de ese canal dejan de avanzar
  (``clear_channel_taint`` tras volver a leer) para que un reinicio relea lo perdido.
* La hora de recepción (``received_ms``) y todas las comparaciones de antigüedad usan el
  reloj del escritor; las horas que declara el origen se acotan y no gobiernan nada.
* Presión de almacenamiento: >=90 % (nivel 1) y >=95 % (nivel 2) rechazan eventos Info/Low; los
  Media+, las alertas, marcadores, dispositivos, persistencia y comandos se siguen aceptando
  (SQLITE_FULL real sí descarta eventos, ver más abajo). SQLITE_FULL nunca cuenta como fallo del escritor.
* Política de H1g: la presión (nivel 1 o 2) solo rechaza eventos Info/Low (el marcador avanza); los
  de severidad >= Media se aceptan siempre. Solo un SQLITE_FULL real descarta Media+ y entonces
  marca el canal (``tainted_channels``) para que sus marcadores no avancen (se cuentan en
  ``bookmarks_held``, no en ``dropped``) y el servicio lo relea. ``submit_result(..., will_retry=True)`` es para
  quien reintenta el mismo registro (la canalización): el rechazo se cuenta en ``rejected``
  y no descarta ni marca nada.
* Los registros de error solo contienen tipos de excepción, nunca contenido.
"""

from __future__ import annotations

import json
import logging
import queue
import sqlite3
import threading
import time
from collections.abc import Callable
from concurrent.futures import Future
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from tangie.common.config import RetentionConfig
from tangie.common.models import Event, Severity, sanitize_text
from tangie.storage.commands import (
    Heartbeat,
    RunRetention,
    SetAlertStatus,
    SetServiceState,
    execute_command,
)
from tangie.storage.db import OpenReport, write_clean_shutdown, write_transaction
from tangie.storage.errors import StorageError, is_disk_full
from tangie.storage.records import (
    AlertRecord,
    BookmarkRecord,
    DeviceRecord,
    EventRecord,
    PersistenceRecord,
    to_ms,
)
from tangie.storage.retention import (
    RetentionReport,
    combined_level,
    disk_blocks_important,
    important_ceiling,
    persist_pressure,
    pressure_thresholds,
    run_retention,
    storage_pressure_level,
    used_bytes,
)

_log = logging.getLogger("tangie.storage")

_POLL_SECONDS = 0.05
_MAX_ENV_FAILURES = 3
COMMAND_QUEUE_SIZE = 64
MAX_COMMANDS_PER_CYCLE = 8
COMMAND_TIME_BUDGET = 0.02  # segundos de comandos tras cada lote
MAX_QUEUE_BYTES = 256 * 1024 * 1024
_WRITE_TYPES = (EventRecord, AlertRecord, DeviceRecord, PersistenceRecord, BookmarkRecord)
_COMMAND_TYPES = (SetAlertStatus, Heartbeat, RunRetention, SetServiceState)

# Resultados de ``submit_result``.
SUBMIT_ACCEPTED = "accepted"
SUBMIT_PRESSURE = "pressure"  # evento rechazado por la presión de espacio
SUBMIT_REJECTED = "rejected"  # cola llena, límite de bytes o escritor detenido

# Ventanas de tiempo de ingesta (reloj del escritor).
MAX_MERGE_SPAN_MS = 24 * 3600 * 1000  # una alerta no absorbe golpes más de 24 h tras su inicio
MAX_BACKDATE_MS = 7 * 24 * 3600 * 1000  # cubre relecturas tras un reinicio
MAX_SKEW_MS = 5 * 60 * 1000

_INSERT_EVENT = (
    "INSERT INTO events (event_uid, source, channel, record_id, time_ms, "
    "received_ms, category, severity, title, details_json) "
    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(event_uid) DO NOTHING"
)
# Solo se fusiona en alertas 'nueva' (una 'revisada' ya la vio una persona), con ventanas
# ancladas a la hora de ingesta y no a la que declara el origen.
_FIND_OPEN_ALERT = (
    "SELECT id FROM alerts WHERE rule_id = ? AND group_key_hash = ? "
    "AND status = 'nueva' AND last_ingest_ms >= ? AND created_ms >= ? "
    "ORDER BY last_ingest_ms DESC, id DESC LIMIT 1"
)
_MERGE_ALERT = (
    "UPDATE alerts SET count = count + 1, version = version + 1, "
    "last_seen_ms = MAX(last_seen_ms, ?), last_ingest_ms = ?, "
    "evidence_last_json = ?, severity = MAX(severity, ?), is_tamper = MAX(is_tamper, ?), "
    "updated_ms = ? WHERE id = ?"
)
_INSERT_ALERT = (
    "INSERT INTO alerts (rule_id, title, category, severity, mitre_tactic, mitre_technique, "
    "recommendation, group_key_hash, event_uid, evidence_json, evidence_last_json, is_tamper, "
    "first_seen_ms, last_seen_ms, updated_ms, created_ms, last_ingest_ms) "
    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, "
    "(SELECT event_uid FROM events WHERE event_uid = ?), ?, ?, ?, ?, ?, ?, ?, ?)"
)
_UPSERT_DEVICE = (
    "INSERT INTO devices (ip, mac, hostname, first_seen_ms, last_seen_ms) VALUES (?, ?, ?, ?, ?) "
    "ON CONFLICT(ip) DO UPDATE SET mac = excluded.mac, "
    "hostname = COALESCE(excluded.hostname, devices.hostname), "
    "first_seen_ms = MIN(devices.first_seen_ms, excluded.first_seen_ms), "
    "last_seen_ms = MAX(devices.last_seen_ms, excluded.last_seen_ms)"
)
_UPSERT_PERSISTENCE = (
    "INSERT INTO persistence_items (kind, key, value_sha256, data, first_seen_ms, last_seen_ms) "
    "VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(kind, key) DO UPDATE SET "
    "value_sha256 = excluded.value_sha256, data = excluded.data, "
    "first_seen_ms = MIN(persistence_items.first_seen_ms, excluded.first_seen_ms), "
    "last_seen_ms = MAX(persistence_items.last_seen_ms, excluded.last_seen_ms)"
)
_FIND_RECORD_REUSE = (
    "SELECT 1 FROM events WHERE channel = ? AND record_id = ? AND time_ms <> ? LIMIT 1"
)
_UPSERT_STATE = (
    "INSERT INTO service_state (key, value, updated_ms) VALUES (?, ?, ?) "
    "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_ms = excluded.updated_ms"
)
REUSE_KEY_PREFIX = "tamper_record_id_reuse:"
_UPSERT_BOOKMARK = (
    "INSERT INTO bookmarks (channel, bookmark_xml, updated_ms) VALUES (?, ?, ?) "
    "ON CONFLICT(channel) DO UPDATE SET bookmark_xml = excluded.bookmark_xml, "
    "updated_ms = excluded.updated_ms"
)


def _json(mapping: Any) -> str:
    return json.dumps(dict(mapping), ensure_ascii=False, separators=(",", ":"))


def _clamp(ms: int, now_ms: int) -> int:
    """Acota una hora declarada por el origen a [ingesta - 7 d, ingesta + 5 min]."""
    return min(max(ms, now_ms - MAX_BACKDATE_MS), now_ms + MAX_SKEW_MS)


def _estimate_size(item: Any) -> int:
    """Estimación barata (en bytes) de la memoria que retiene un registro en cola.

    Un ``str`` de Python puede ocupar hasta 4 bytes por carácter: se multiplica por 4.
    """
    if isinstance(item, EventRecord):
        d = item.event.details
        chars = len(item.event.title) + len(item.channel or "") + sum(
            len(k) + len(v) for k, v in d.items()
        )
        return 512 + 4 * chars
    if isinstance(item, AlertRecord):
        chars = len(item.title) + len(item.recommendation) + sum(
            len(k) + len(v) for k, v in item.evidence.items()
        )
        return 512 + 4 * chars
    if isinstance(item, PersistenceRecord):
        return 256 + 4 * (len(item.key) + len(item.data))
    if isinstance(item, BookmarkRecord):
        return 256 + 4 * len(item.bookmark_xml)
    return 256


def _write_item(conn: sqlite3.Connection, item: Any, now_ms: int, dedup_ms: int) -> str:
    """Escribe un registro dentro de la transacción en curso. Devuelve su tipo de resultado."""
    if isinstance(item, EventRecord):
        ev = item.event
        time_ms = to_ms(ev.timestamp_utc)
        cur = conn.execute(
            _INSERT_EVENT,
            (
                ev.event_id,
                ev.source,
                item.channel,
                item.record_id,
                time_ms,
                now_ms,  # received_ms: lo fija el escritor, nunca el llamador
                ev.category.value,
                int(ev.severity),
                ev.title,
                _json(ev.details),
            ),
        )
        if cur.rowcount != 1:
            return "event_dup"  # misma identidad (event_uid): repetición legítima
        if item.channel is not None and item.record_id is not None:
            # EventRecordID reutilizado con otra hora: el registro fue borrado/recreado.
            # El evento nuevo se guarda igualmente y se deja constancia para el servicio.
            reuse = conn.execute(
                _FIND_RECORD_REUSE, (item.channel, item.record_id, time_ms)
            ).fetchone()
            if reuse is not None:
                conn.execute(
                    _UPSERT_STATE,
                    (REUSE_KEY_PREFIX + item.channel, ev.timestamp_utc.isoformat(), now_ms),
                )
                return "event_reuse"
        return "event"
    if isinstance(item, AlertRecord):
        reported_first, reported_last = to_ms(item.first_seen), to_ms(item.last_seen)
        first_ms, last_ms = _clamp(reported_first, now_ms), _clamp(reported_last, now_ms)
        last_ms = max(last_ms, first_ms)
        evidence = dict(item.evidence)
        if first_ms != reported_first:
            evidence["_reported_first_seen"] = item.first_seen.isoformat()
        if last_ms != reported_last:
            evidence["_reported_last_seen"] = item.last_seen.isoformat()
        evidence_json = _json(evidence)
        existing = None
        if dedup_ms > 0:
            existing = conn.execute(
                _FIND_OPEN_ALERT,
                (
                    item.rule_id,
                    item.group_key_hash,
                    now_ms - dedup_ms,
                    now_ms - MAX_MERGE_SPAN_MS,
                ),
            ).fetchone()
        if existing is not None:
            conn.execute(
                _MERGE_ALERT,
                (last_ms, now_ms, evidence_json, int(item.severity), int(item.is_tamper), now_ms, existing[0]),
            )
        else:
            conn.execute(
                _INSERT_ALERT,
                (
                    item.rule_id,
                    item.title,
                    item.category.value,
                    int(item.severity),
                    item.mitre_tactic,
                    item.mitre_technique,
                    item.recommendation,
                    item.group_key_hash,
                    item.event_id,
                    evidence_json,
                    evidence_json,
                    int(item.is_tamper),
                    first_ms,
                    last_ms,
                    now_ms,
                    now_ms,
                    now_ms,
                ),
            )
        return "alert"
    if isinstance(item, DeviceRecord):
        seen = _clamp(to_ms(item.seen_utc), now_ms)
        conn.execute(_UPSERT_DEVICE, (item.ip, item.mac, item.hostname, seen, seen))
        return "other"
    if isinstance(item, PersistenceRecord):
        seen = _clamp(to_ms(item.seen_utc), now_ms)
        conn.execute(
            _UPSERT_PERSISTENCE,
            (item.kind, item.key, item.value_sha256, item.data, seen, seen),
        )
        return "other"
    if isinstance(item, BookmarkRecord):
        conn.execute(_UPSERT_BOOKMARK, (item.channel, item.bookmark_xml, now_ms))
        return "bookmark"
    raise TypeError(f"Tipo de registro no soportado: {type(item).__name__}")


_is_disk_full = is_disk_full


def _is_data_error(exc: BaseException) -> bool:
    """Error determinista de un dato concreto (reintentar no ayuda)."""
    return isinstance(
        exc,
        (
            sqlite3.IntegrityError,
            sqlite3.DataError,
            sqlite3.ProgrammingError,
            sqlite3.InterfaceError,
            ValueError,
            TypeError,
            OverflowError,
        ),
    )


@dataclass(frozen=True)
class WriterHealth:
    """Estado del escritor (sin contenido de datos)."""

    queued: int
    written_events: int
    written_alerts: int
    dropped: int
    quarantined: int
    failed: bool
    last_error_type: str | None
    running: bool
    record_id_reuse: int = 0
    dropped_pressure: int = 0
    storage_pressure: bool = False
    poisoned: int = 0
    pressure_level: int = 0
    queued_bytes: int = 0
    disk_check_errors: int = 0
    rejected: int = 0  # rechazos de quien reintenta (no son descartes)
    bookmarks_held: int = 0  # marcadores no guardados porque su canal está marcado (no son descartes)
    important_dropped: int = 0  # eventos Media+ descartados por el tope de la reserva (incluidos en dropped_pressure)


class _CommandItem:
    __slots__ = ("command", "future", "internal")

    def __init__(self, command: Any, future: Future[Any], internal: bool = False) -> None:
        self.command = command
        self.future = future
        self.internal = internal


@dataclass(frozen=True)
class _Barrier:
    """Marca de sincronización: se resuelve cuando se procesaron ``target`` registros."""

    target: int


class _RateLimiter:
    def __init__(self, per_minute: int) -> None:
        self._per_minute = per_minute
        self._window_start = time.monotonic()
        self._count = 0
        self.suppressed = 0

    def allow(self) -> bool:
        now = time.monotonic()
        if now - self._window_start >= 60:
            self._window_start, self._count = now, 0
        if self._count < self._per_minute:
            self._count += 1
            return True
        self.suppressed += 1
        return False


ConnFactory = Callable[[], "sqlite3.Connection | tuple[sqlite3.Connection, OpenReport]"]


class BatchWriter:
    """Escritor por lotes con un único hilo propietario de la conexión."""

    def __init__(
        self,
        conn_factory: ConnFactory,
        *,
        retention: RetentionConfig,
        max_db_mb: int,
        batch_size: int = 100,
        batch_timeout_seconds: float = 2.0,
        queue_size: int = 10000,
        dedup_window_seconds: int = 300,
        retry_delays: tuple[float, ...] = (0.1, 0.5, 2.0),
        max_error_logs_per_minute: int = 10,
        max_queue_bytes: int = MAX_QUEUE_BYTES,
        pressure_check_seconds: float = 2.0,
        reserved_internal_slots: int = 8,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if batch_size < 1 or queue_size < 1 or batch_timeout_seconds <= 0:
            raise ValueError("Parámetros de lote no válidos.")
        if dedup_window_seconds < 0 or max_queue_bytes < 1:
            raise ValueError("Parámetros del escritor no válidos.")
        self._factory = conn_factory
        self._retention = retention
        self._max_db_mb = max_db_mb
        self._batch_size = batch_size
        self._batch_timeout = batch_timeout_seconds
        self._dedup_ms = dedup_window_seconds * 1000
        self._retry_delays = retry_delays
        self._max_queue_bytes = max_queue_bytes
        if not 0 <= reserved_internal_slots < COMMAND_QUEUE_SIZE:
            raise ValueError("reserved_internal_slots fuera de rango.")
        self._external_limit = COMMAND_QUEUE_SIZE - reserved_internal_slots
        self._external_queued = 0
        self._disk_check_errors = 0
        self._rejected = 0
        self._bookmarks_held = 0
        _soft, _hard, _clear = pressure_thresholds(max_db_mb * 1024 * 1024)
        self._soft, self._hard = _soft, _hard
        self._ceiling = important_ceiling(max_db_mb * 1024 * 1024)  # tope de los eventos Media+ (SEC-13)
        self._cap_bytes = max_db_mb * 1024 * 1024
        self._disk_blocks_important = False
        self._important_dropped = 0
        self._pressure_interval = pressure_check_seconds
        self._sleep = sleep
        self._clock = clock
        self._queue: queue.Queue[tuple[int, Any]] = queue.Queue(maxsize=queue_size)
        self._cmd_queue: queue.Queue[_CommandItem] = queue.Queue(maxsize=COMMAND_QUEUE_SIZE)
        self._limiter = _RateLimiter(max_error_logs_per_minute)
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._ready = threading.Event()
        self._thread: threading.Thread | None = None
        self._conn: sqlite3.Connection | None = None
        self._open_report: OpenReport | None = None
        self._start_error: BaseException | None = None
        self._accepting = False
        self._failed = False
        self._clean_exit = False
        self._consecutive_env_failures = 0
        self._tainted: set[str] = set()
        self._written_events = 0
        self._written_alerts = 0
        self._dropped = 0
        self._quarantined = 0
        self._poisoned = 0
        self._last_error: str | None = None
        self._record_id_reuse = 0
        self._dropped_pressure = 0
        self._pressure = 0
        self._pressure_dirty = False
        self._last_pressure_check = 0.0
        self._accepted = 0
        self._processed = 0
        self._queued_bytes = 0
        # Estado exclusivo del hilo escritor:
        self._in_command = False
        self._cmds_since_batch = 0
        self._pending: list[Any] = []
        self._pending_bytes = 0
        self._deadline = 0.0

    # ------------------------------------------------------------------ API
    @property
    def open_report(self) -> OpenReport | None:
        """Informe de apertura de la base (disponible tras ``start``)."""
        return self._open_report

    def start(self, timeout: float = 30.0) -> None:
        """Arranca el hilo y espera a que la conexión esté lista."""
        with self._lock:
            if self._thread is not None:
                raise StorageError("El escritor ya se inició.")
            self._thread = threading.Thread(
                target=self._run, name="tangie-storage-writer", daemon=False
            )
            thread = self._thread
        thread.start()
        if not self._ready.wait(timeout):
            self._stop.set()
            thread.join(5.0)  # no se deja un hilo vivo tras el error
            raise StorageError("El escritor no estuvo listo a tiempo.")
        if self._start_error is not None:
            raise StorageError(
                f"No se pudo abrir la base de datos ({type(self._start_error).__name__})."
            ) from self._start_error
        with self._lock:
            self._accepting = not self._failed and not self._stop.is_set()

    def submit(self, item: Any, timeout: float = 0.5) -> bool:
        """Encola un registro. Devuelve False (y cuenta) si no se aceptó."""
        return self.submit_result(item, timeout) == SUBMIT_ACCEPTED

    def submit_result(self, item: Any, timeout: float = 0.5, *, will_retry: bool = False) -> str:
        """Como ``submit`` pero distingue el motivo: ``accepted``, ``pressure`` o ``rejected``.

        ``will_retry=True`` es la promesa de quien llama de reintentar el MISMO registro y no
        avanzar su marcador mientras no se acepte: el rechazo solo se cuenta en ``rejected`` (ni
        descarte, ni marca del canal).
        """
        if isinstance(item, Event):
            item = EventRecord(item)
        if not isinstance(item, _WRITE_TYPES):
            raise TypeError(f"Tipo de registro no soportado: {type(item).__name__}")
        size = _estimate_size(item)
        with self._lock:
            accepting = self._accepting
            if accepting and isinstance(item, EventRecord):
                level = self._pressure
                if level >= 1 and item.event.severity <= Severity.LOW:
                    # Política de presión de espacio (H1g): solo Info/Low se rechazan; los Media+
                    # se aceptan siempre (son raros y pequeños: usan la reserva de las alertas).
                    if will_retry:
                        self._rejected += 1
                    else:
                        self._dropped_pressure += 1
                    return SUBMIT_PRESSURE
            if accepting and self._queued_bytes + size > self._max_queue_bytes:
                if will_retry:
                    self._rejected += 1
                else:
                    self._dropped += 1
                    self._taint_locked(item)
                return SUBMIT_REJECTED
            if accepting:
                self._queued_bytes += size
                self._accepted += 1  # se reserva ANTES del put: flush no puede adelantarse
        if not accepting:
            self._count_reject(item, will_retry)
            return SUBMIT_REJECTED
        try:
            self._queue.put((size, item), timeout=max(timeout, 0.0))
        except queue.Full:
            with self._lock:
                self._queued_bytes -= size
                self._accepted -= 1
            self._count_reject(item, will_retry)
            return SUBMIT_REJECTED
        return SUBMIT_ACCEPTED

    def submit_command(
        self, cmd: Any, timeout: float = 0.0, *, internal: bool = False
    ) -> Future[Any]:
        """Encola un comando (cola propia, 64) y devuelve un ``Future``; falla rápido si está llena.

        Los comandos externos (p. ej. ``SetAlertStatus`` desde el IPC) solo pueden ocupar
        ``64 - reserved_internal_slots`` huecos; los internos (``RunRetention``, ``Heartbeat``
        del servicio y la barrera de ``flush``) disponen siempre de los huecos reservados.
        """
        if not isinstance(cmd, _COMMAND_TYPES):
            raise TypeError(f"Comando no soportado: {type(cmd).__name__}")
        return self._enqueue_command(cmd, internal=internal)

    def flush(self, timeout: float = 5.0) -> bool:
        """Espera a que todo lo enviado antes esté confirmado."""
        with self._lock:
            target = self._accepted
        future = self._enqueue_command(_Barrier(target), internal=True)
        try:
            future.result(timeout=max(timeout, 0.0))
        except TimeoutError:
            return False
        except Exception:  # noqa: BLE001 - el motivo ya quedó registrado por el hilo
            return False
        return True

    def close(self, timeout: float = 10.0) -> bool:
        """Deja de aceptar, vacía las colas, detiene el hilo y cierra la conexión."""
        with self._lock:
            self._accepting = False
            thread = self._thread
        self._stop.set()
        if thread is None:
            return True
        thread.join(timeout)
        return not thread.is_alive()

    def health(self) -> WriterHealth:
        """Instantánea del estado."""
        with self._lock:
            thread = self._thread
            return WriterHealth(
                queued=self._queue.qsize(),
                written_events=self._written_events,
                written_alerts=self._written_alerts,
                dropped=self._dropped,
                quarantined=self._quarantined,
                failed=self._failed,
                last_error_type=self._last_error,
                running=bool(thread and thread.is_alive() and not self._failed),
                record_id_reuse=self._record_id_reuse,
                dropped_pressure=self._dropped_pressure,
                storage_pressure=self._pressure > 0,
                poisoned=self._poisoned,
                pressure_level=self._pressure,
                queued_bytes=self._queued_bytes,
                disk_check_errors=self._disk_check_errors,
                rejected=self._rejected,
                bookmarks_held=self._bookmarks_held,
                important_dropped=self._important_dropped,
            )

    def note_important_drop(self, channel: str | None) -> None:
        """La canalización descartó un evento Media+ por el cupo de bytes de su origen (SEC-13).

        Se cuenta como descarte por presión y se marca el canal: el marcador no avanza y el servicio lo
        relee cuando la presión baje. (Sin esperas: no hay bloqueo de cabeza de cola.)
        """
        with self._lock:
            self._dropped_pressure += 1
            self._important_dropped += 1
            if channel:
                self._tainted.add(sanitize_text(channel, 256))

    def tainted_channels(self) -> frozenset[str]:
        """Canales cuyos marcadores no avanzan (un evento se perdió o se descartó por presión dura)."""
        with self._lock:
            return frozenset(self._tainted)

    def clear_channel_taint(self, channel: str) -> None:
        """Permite de nuevo avanzar el marcador de ``channel`` (tras releer desde el último)."""
        name = sanitize_text(channel, 256) if isinstance(channel, str) else ""
        with self._lock:
            self._tainted.discard(name)

    # ------------------------------------------------------------ internals
    def _enqueue_command(self, cmd: Any, internal: bool = False) -> Future[Any]:
        future: Future[Any] = Future()
        with self._lock:
            accepting = self._accepting
            if accepting and not internal:
                if self._external_queued >= self._external_limit:
                    future.set_exception(StorageError("La cola de comandos externos está llena."))
                    return future
                self._external_queued += 1
        if not accepting:
            future.set_exception(StorageError("El escritor no acepta comandos."))
            return future
        try:
            self._cmd_queue.put_nowait(_CommandItem(cmd, future, internal))
        except queue.Full:
            if not internal:
                with self._lock:
                    self._external_queued -= 1
            future.set_exception(StorageError("La cola de comandos está llena."))
        return future

    def _command_taken(self, env: _CommandItem) -> None:
        if not env.internal:
            with self._lock:
                self._external_queued -= 1

    def _note_disk_error(self, exc: OSError) -> None:
        with self._lock:
            self._disk_check_errors += 1
            self._last_error = type(exc).__name__
        self._log_warning("No se pudo medir el espacio libre del volumen (%s).", type(exc).__name__)

    def _taint_locked(self, item: Any) -> None:
        if isinstance(item, EventRecord) and item.channel is not None:
            self._tainted.add(item.channel)

    def _count_drop(self, item: Any) -> None:
        with self._lock:
            self._dropped += 1
            self._taint_locked(item)

    def _count_reject(self, item: Any, will_retry: bool) -> None:
        if not will_retry:
            self._count_drop(item)
            return
        with self._lock:
            self._rejected += 1

    def _is_tainted(self, channel: str) -> bool:
        with self._lock:
            return channel in self._tainted

    def _note_error(self, exc: BaseException) -> None:
        with self._lock:
            self._last_error = type(exc).__name__

    def _log_at(self, level: int, message: str, *args: object) -> None:
        if self._limiter.allow():
            suppressed, self._limiter.suppressed = self._limiter.suppressed, 0
            _log.log(level, message, *args)
            if suppressed:
                _log.log(level, "Se suprimieron %d mensajes de almacenamiento similares.", suppressed)

    def _log_error(self, message: str, *args: object) -> None:
        self._log_at(logging.ERROR, message, *args)

    def _log_warning(self, message: str, *args: object) -> None:
        self._log_at(logging.WARNING, message, *args)

    def _now_ms(self) -> int:
        return int(self._clock() * 1000)

    def _now(self) -> datetime:
        return datetime.fromtimestamp(self._clock(), timezone.utc)

    # ------------------------------------------------------------- thread
    def _run(self) -> None:
        try:
            made = self._factory()
            if isinstance(made, tuple):
                self._conn, self._open_report = made
            else:
                self._conn = made
        except BaseException as exc:  # noqa: BLE001 - se notifica en start()
            self._start_error = exc
            self._note_error(exc)
            with self._lock:
                self._failed = True
            self._ready.set()
            return
        try:
            with self._lock:
                self._pressure = storage_pressure_level(self._conn)
        except sqlite3.Error as exc:
            self._note_error(exc)
        self._last_pressure_check = time.monotonic()
        self._ready.set()
        try:
            self._loop()
            self._clean_exit = not self._failed
        except Exception as exc:  # noqa: BLE001 - error interno: se marca fallo y se registra
            self._note_error(exc)
            _log.critical("El escritor de almacenamiento se detuvo (%s).", type(exc).__name__)
            with self._lock:
                self._failed = True
        finally:
            with self._lock:
                self._accepting = False
            self._drain_remaining()
            conn, self._conn = self._conn, None
            if conn is not None:
                if self._clean_exit:
                    try:
                        write_clean_shutdown(conn, True)
                    except sqlite3.Error as exc:
                        self._note_error(exc)
                        _log.error("No se pudo anotar el cierre limpio (%s).", type(exc).__name__)
                try:
                    conn.close()
                except sqlite3.Error as exc:
                    self._note_error(exc)
                    _log.error("Error al cerrar la base de datos (%s).", type(exc).__name__)

    def _loop(self) -> None:
        while not self._failed:
            stopping = self._stop.is_set()
            if stopping:
                timeout = 0.0
            elif self._pending:
                timeout = min(max(0.0, self._deadline - time.monotonic()), _POLL_SECONDS)
            else:
                timeout = _POLL_SECONDS
            try:
                entry = (
                    self._queue.get(timeout=timeout) if timeout > 0 else self._queue.get_nowait()
                )
            except queue.Empty:
                if self._pending and (stopping or time.monotonic() >= self._deadline):
                    self._flush_pending()
                # Sin trabajo de lote listo: se atienden comandos (acotados) y se mide el uso.
                if self._queue.empty():
                    self._run_commands()
                    self._maybe_check_pressure()
                if stopping and self._queue.empty() and self._cmd_queue.empty():
                    break
                continue
            self._take(entry)
        self._flush_pending()

    def _take(self, entry: tuple[int, Any]) -> None:
        size, item = entry
        with self._lock:
            self._processed += 1
        if not self._pending:
            self._deadline = time.monotonic() + self._batch_timeout
        self._pending.append(item)
        self._pending_bytes += size
        if len(self._pending) >= self._batch_size:
            self._flush_pending()

    def _flush_pending(self) -> None:
        if not self._pending or self._failed:
            return
        items, size = self._pending, self._pending_bytes
        self._pending, self._pending_bytes = [], 0
        try:
            self._write_batch(items)
        finally:
            with self._lock:
                self._queued_bytes -= size
        self._maybe_check_pressure(force=True)
        self._cmds_since_batch = 0
        self._run_commands()  # como mucho 8 comandos / 20 ms tras cada lote confirmado

    def _run_commands(self) -> None:
        if self._in_command:
            return  # no se anidan: el límite es por lote, no por comando
        started = time.perf_counter()
        # Con un lote a medias el tope de 8 es por lote confirmado; sin trabajo de lote,
        # cada vuelta ociosa puede atender hasta 8.
        allowed = MAX_COMMANDS_PER_CYCLE - (self._cmds_since_batch if self._pending else 0)
        for n in range(max(allowed, 0)):
            if n and time.perf_counter() - started >= COMMAND_TIME_BUDGET:
                return
            try:
                env = self._cmd_queue.get_nowait()
            except queue.Empty:
                return
            self._command_taken(env)
            self._in_command = True
            self._cmds_since_batch += 1
            try:
                self._run_command(env)
            finally:
                self._in_command = False

    def _drain_remaining(self) -> None:
        with self._lock:
            leftover = len(self._pending)
            self._dropped += leftover
            self._queued_bytes -= self._pending_bytes
        self._pending, self._pending_bytes = [], 0
        while True:
            try:
                size, item = self._queue.get_nowait()
            except queue.Empty:
                break
            with self._lock:
                self._queued_bytes -= size
            self._count_drop(item)
        while True:
            try:
                env = self._cmd_queue.get_nowait()
            except queue.Empty:
                return
            self._command_taken(env)
            if env.future.set_running_or_notify_cancel():
                env.future.set_exception(StorageError("El escritor se detuvo."))

    def _drain_to(self, target: int) -> None:
        """Procesa la cola de eventos hasta haber tomado ``target`` registros y confirma."""
        give_up = time.monotonic() + 2.0
        while True:
            with self._lock:
                done = self._processed >= min(target, self._accepted)
            if done:
                break
            try:
                # un envío puede haber reservado su hueco y no haber llegado aún a la cola
                entry = self._queue.get(timeout=0.005)
            except queue.Empty:
                if time.monotonic() >= give_up:
                    break
                continue
            self._take(entry)
        self._flush_pending()

    def _run_command(self, env: _CommandItem) -> None:
        future = env.future
        if not future.set_running_or_notify_cancel():
            return
        try:
            if isinstance(env.command, _Barrier):
                self._drain_to(env.command.target)
                result: Any = True
            else:
                assert self._conn is not None
                result = execute_command(
                    self._conn,
                    env.command,
                    retention=self._retention,
                    max_db_mb=self._max_db_mb,
                    now_ms=self._now_ms(),
                    log=self._log_warning,
                )
        except Exception as exc:  # noqa: BLE001 - se propaga al solicitante vía Future
            if not isinstance(exc, StorageError):
                self._note_error(exc)
                self._log_error("Falló un comando de almacenamiento (%s).", type(exc).__name__)
            future.set_exception(exc)
        else:
            if isinstance(result, RetentionReport):
                with self._lock:
                    self._pressure = result.size.pressure_level
                    self._pressure_dirty = not result.size.persisted
            future.set_result(result)

    # ---------------------------------------------------------- presión
    def _maybe_check_pressure(self, force: bool = False) -> None:
        """Mide el uso (O(1)) y el volumen; no borra nada, solo fija el nivel."""
        interval = self._pressure_interval
        conn = self._conn
        if conn is None or self._failed:
            return
        now = time.monotonic()
        if not force and not self._pressure_dirty and now - self._last_pressure_check < interval:
            return
        self._last_pressure_check = now
        try:
            used = used_bytes(conn)
            with self._lock:
                current = self._pressure
            level = combined_level(
                conn, self._max_db_mb * 1024 * 1024, used, current, self._note_disk_error
            )
            self._disk_blocks_important = level >= 1 and disk_blocks_important(conn, self._cap_bytes)
            if level != current or self._pressure_dirty:
                with self._lock:
                    self._pressure = level
                self._pressure_dirty = not persist_pressure(conn, level, self._now())
        except sqlite3.Error as exc:
            self._note_error(exc)

    # ------------------------------------------------------- batch writing
    def _apply(self, conn: sqlite3.Connection, item: Any, now_ms: int) -> str:
        if isinstance(item, EventRecord):
            with self._lock:
                level = self._pressure
            used = -1
            if level < 2:
                # Uso real dentro de la transacción en curso (O(1), incluye páginas sin confirmar):
                # solo se descarta lo que de verdad cruza la reserva de alertas.
                used = used_bytes(conn)
                measured = 2 if used >= self._hard else 1 if used >= self._soft else 0
                if measured > level:
                    level = measured
                    with self._lock:
                        if measured > self._pressure:
                            self._pressure = measured
                            self._pressure_dirty = True
            if level >= 1 and item.event.severity <= Severity.LOW:
                return "pressure_drop"  # Info/Low: el marcador avanza (descarte deliberado)
            if level >= 1 and item.event.severity >= Severity.MEDIUM:
                # SEC-13: los Media+ usan solo el 40 % de la reserva; el resto es de alertas/manipulación.
                if used < 0:
                    used = used_bytes(conn)
                if used >= self._ceiling or self._disk_blocks_important:
                    self._taint_important(item)  # el marcador no avanza; se relee cuando baje la presión
                    return "important_drop"
        if isinstance(item, BookmarkRecord) and self._is_tainted(item.channel):
            return "skipped"
        return _write_item(conn, item, now_ms, self._dedup_ms)

    def _try_once(self, items: list[Any]) -> None:
        conn = self._conn
        assert conn is not None
        now_ms = self._now_ms()
        results: list[str] = []
        with write_transaction(conn):
            for item in items:
                results.append(self._apply(conn, item, now_ms))
        self._account(results)

    def _account(self, results: list[str]) -> None:
        with self._lock:
            self._written_events += results.count("event") + results.count("event_reuse")
            self._record_id_reuse += results.count("event_reuse")
            self._written_alerts += results.count("alert")
            self._bookmarks_held += results.count("skipped")
            self._dropped_pressure += results.count("pressure_drop")
            important = results.count("important_drop")
            self._dropped_pressure += important
            self._important_dropped += important

    def _write_batch(self, items: list[Any]) -> None:
        try:
            self._try_once(items)
            self._consecutive_env_failures = 0
            return
        except Exception as exc:  # noqa: BLE001 - política de fallos explícita abajo
            error: Exception = exc
        self._note_error(error)
        self._log_error("Falló la escritura de un lote (%s).", type(error).__name__)
        if is_disk_full(error):
            items = self._on_disk_full(items)
            if not items:
                return
            try:
                self._try_once(items)
                self._consecutive_env_failures = 0
                return
            except Exception as exc:  # noqa: BLE001
                error = exc
                self._note_error(error)
        if not is_disk_full(error) and not _is_data_error(error):
            for delay in self._retry_delays:
                self._sleep(delay)
                try:
                    self._try_once(items)
                    self._consecutive_env_failures = 0
                    return
                except Exception as exc:  # noqa: BLE001
                    error = exc
                    self._note_error(error)
                    self._log_error("Reintento de lote fallido (%s).", type(error).__name__)
                    if _is_data_error(error) or is_disk_full(error):
                        break
        self._row_by_row(items)

    def _on_disk_full(self, items: list[Any]) -> list[Any]:
        """SQLITE_FULL: presión dura en memoria, retención de emergencia y sin eventos."""
        with self._lock:
            self._pressure = 2
            self._pressure_dirty = True
        try:
            self._emergency_retention()
        except Exception as exc:  # noqa: BLE001 - la retención de emergencia es de mejor esfuerzo
            self._note_error(exc)
            self._log_error("Falló la retención de emergencia (%s).", type(exc).__name__)
        kept = [i for i in items if not isinstance(i, EventRecord)]
        for item in items:
            self._taint_important(item)  # Media+ perdido por base llena: el canal se relee después
        with self._lock:
            self._dropped_pressure += len(items) - len(kept)
            self._pressure = 2
        return kept

    def _taint_important(self, item: Any) -> None:
        """Marca el canal si se pierde un evento de severidad >= Media (SQLITE_FULL real)."""
        if isinstance(item, EventRecord) and item.event.severity >= Severity.MEDIUM:
            self._taint(item)

    def _emergency_retention(self) -> None:
        conn = self._conn
        assert conn is not None
        report = run_retention(
            conn,
            self._retention,
            self._max_db_mb,
            self._now(),
            force_size=True,
            budget_seconds=2.0,
            log=self._log_warning,
        )
        self._log_warning(
            "Retención de emergencia: %d eventos Info y %d Low por tamaño.",
            report.size.deleted_info,
            report.size.deleted_other,
        )

    def _row_by_row(self, items: list[Any]) -> None:
        conn = self._conn
        assert conn is not None
        now_ms = self._now_ms()
        results: list[str] = []
        failed_rows: list[tuple[Any, Exception, str]] = []
        environmental = False
        try:
            with write_transaction(conn):
                for item in items:
                    conn.execute("SAVEPOINT tangie_row")
                    try:
                        results.append(self._apply(conn, item, now_ms))
                        conn.execute("RELEASE tangie_row")
                    except Exception as exc:  # noqa: BLE001 - la fila se aparta
                        conn.execute("ROLLBACK TO tangie_row")
                        conn.execute("RELEASE tangie_row")
                        if is_disk_full(exc):
                            kind = "full"
                        elif _is_data_error(exc):
                            kind = "poison"  # dato defectuoso: no congela los marcadores
                        else:
                            kind = "env"
                            environmental = True
                            self._taint(item)
                        failed_rows.append((item, exc, kind))
        except Exception as exc:  # noqa: BLE001 - fallo al confirmar: no se guardó nada
            self._note_error(exc)
            if is_disk_full(exc):
                for item in items:
                    self._taint_important(item)
                with self._lock:
                    self._dropped += len(items)
                self._log_error("Lote no confirmado por base llena; %d filas descartadas.", len(items))
                return
            for item in items:
                self._taint(item)
            with self._lock:
                self._quarantined += len(items)
            self._log_error(
                "Lote no confirmado; %d filas en cuarentena (%s).", len(items), type(exc).__name__
            )
            self._environmental_failure()
            return
        self._account(results)
        for item, exc, kind in failed_rows:
            self._note_error(exc)
            if kind == "full":
                self._taint_important(item)
            with self._lock:
                if kind == "full":
                    self._dropped += 1
                elif kind == "poison":
                    self._poisoned += 1
                else:
                    self._quarantined += 1
            self._log_error(
                "Fila apartada (%s): tipo_error=%s tipo_item=%s",
                kind,
                type(exc).__name__,
                type(item).__name__,
            )
        if environmental and not [r for r in results if r != "skipped"]:
            self._environmental_failure()
        else:
            self._consecutive_env_failures = 0

    def _taint(self, item: Any) -> None:
        with self._lock:
            self._taint_locked(item)

    def _environmental_failure(self) -> None:
        self._consecutive_env_failures += 1
        if self._consecutive_env_failures >= _MAX_ENV_FAILURES:
            with self._lock:
                self._failed = True
                self._accepting = False
            _log.critical(
                "Almacenamiento no disponible tras %d lotes fallidos; se detiene el escritor.",
                self._consecutive_env_failures,
            )
