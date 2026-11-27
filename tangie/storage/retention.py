"""Retención de datos y control del tamaño de la base.

Nunca se borran alertas abiertas, eventos referenciados por alertas abiertas o de
manipulación (``is_tamper``) ni filas de ``alert_audit``. Por tamaño solo se borran
eventos Info y Low sin alerta asociada; el resto genera presión de almacenamiento.
Cada trozo se borra en su propia transacción corta y el trabajo se acota por tiempo.

La antigüedad de los eventos se mide con ``received_ms`` (hora de recepción que fija
el escritor), nunca con la hora que declara el origen.
"""

from __future__ import annotations

import logging
import os
import shutil
import sqlite3
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone

from tangie.common.config import RetentionConfig
from tangie.storage.db import write_transaction
from tangie.storage.errors import StorageError, is_disk_full
from tangie.storage.records import to_ms

_log = logging.getLogger("tangie.storage")

PRESSURE_KEY = "storage_pressure"
MAX_DEVICES = 4096
VACUUM_PAGES = 2048
_MAX_CHUNK = 100_000
MIN_RESERVE = 2 * 1024 * 1024
MIN_FREE_FLOOR = 256 * 1024 * 1024

LogFn = Callable[..., None]

_PROTECTED = (
    "NOT EXISTS (SELECT 1 FROM alerts AS a WHERE a.event_uid = e.event_uid"
    " AND (a.status IN ('nueva', 'revisada') OR a.is_tamper = 1))"
)
_DEL_EVENTS_BY_AGE_INFO = (
    "DELETE FROM events WHERE id IN ("
    " SELECT e.id FROM events AS e WHERE e.severity = 0 AND e.received_ms < ? AND "
    + _PROTECTED
    + " ORDER BY e.received_ms LIMIT ?)"
)
_DEL_EVENTS_BY_AGE_OTHER = (
    "DELETE FROM events WHERE id IN ("
    " SELECT e.id FROM events AS e WHERE e.severity > 0 AND e.received_ms < ? AND "
    + _PROTECTED
    + " ORDER BY e.received_ms LIMIT ?)"
)
_DEL_CLOSED_ALERTS = (
    "DELETE FROM alerts WHERE id IN ("
    " SELECT id FROM alerts"
    " WHERE status IN ('resuelta', 'falso_positivo') AND updated_ms < ?"
    " ORDER BY updated_ms LIMIT ?)"
)
_DEL_OLD_DEVICES = (
    "DELETE FROM devices WHERE ip IN ("
    " SELECT ip FROM devices WHERE last_seen_ms < ? ORDER BY last_seen_ms LIMIT ?)"
)
_DEL_EXCESS_DEVICES = (
    "DELETE FROM devices WHERE ip IN ("
    " SELECT ip FROM devices ORDER BY last_seen_ms ASC, ip ASC LIMIT ?)"
)
_DEL_OLD_PERSISTENCE = (
    "DELETE FROM persistence_items WHERE rowid IN ("
    " SELECT rowid FROM persistence_items WHERE last_seen_ms < ?"
    " ORDER BY last_seen_ms LIMIT ?)"
)
# Control de tamaño: solo eventos Info/Low que ninguna alerta referencia.
_DEL_OLDEST_INFO = (
    "DELETE FROM events WHERE id IN ("
    " SELECT e.id FROM events AS e WHERE e.severity = 0"
    " AND NOT EXISTS (SELECT 1 FROM alerts AS a WHERE a.event_uid = e.event_uid)"
    " ORDER BY e.received_ms, e.id LIMIT ?)"
)
_DEL_OLDEST_LOW = (
    "DELETE FROM events WHERE id IN ("
    " SELECT e.id FROM events AS e WHERE e.severity = 1"
    " AND NOT EXISTS (SELECT 1 FROM alerts AS a WHERE a.event_uid = e.event_uid)"
    " ORDER BY e.received_ms, e.id LIMIT ?)"
)


@dataclass(frozen=True)
class PurgeReport:
    """Filas borradas por antigüedad (y límites de filas)."""

    info_events: int
    events: int
    alerts: int
    chunks: int
    pressure: bool = False
    more_pending: bool = False
    devices: int = 0
    persistence_items: int = 0


@dataclass(frozen=True)
class SizeReport:
    """Resultado del control de tamaño."""

    triggered: bool
    deleted_info: int
    deleted_other: int  # eventos Low (severidad 1) borrados
    used_bytes_before: int
    used_bytes_after: int
    cap_bytes: int
    pressure: bool = False
    pressure_level: int = 0  # 0 ninguna, 1 (>=90 %: sin Info/Low), 2 (>=95 %: sin eventos)
    more_pending: bool = False
    persisted: bool = True


@dataclass(frozen=True)
class RetentionReport:
    """Resultado combinado de una ejecución de retención."""

    purge: PurgeReport
    size: SizeReport

    @property
    def more_pending(self) -> bool:
        return self.purge.more_pending or self.size.more_pending


def _check_chunk(chunk: int) -> int:
    if type(chunk) is not int or not 1 <= chunk <= _MAX_CHUNK:
        raise StorageError(f"chunk debe ser un entero entre 1 y {_MAX_CHUNK}.")
    return chunk


def deadline_after(seconds: float) -> float:
    """Plazo absoluto (reloj de alta resolución; ``monotonic`` en Windows va a saltos de ~15 ms)."""
    return time.perf_counter() + seconds


def _expired(deadline: float | None) -> bool:
    return deadline is not None and time.perf_counter() >= deadline


def _emit(log: LogFn | None, message: str, *args: object) -> None:
    (log or _log.warning)(message, *args)


def _delete_in_chunks(
    conn: sqlite3.Connection,
    sql: str,
    cutoff: int | None,
    chunk: int,
    deadline: float | None,
) -> tuple[int, int, bool]:
    """Repite ``sql`` en transacciones cortas. Devuelve (filas, trozos, quedan_pendientes).

    Siempre se ejecuta al menos un trozo; después se respeta el plazo.
    """
    total = 0
    chunks = 0
    while True:
        params = (chunk,) if cutoff is None else (cutoff, chunk)
        with write_transaction(conn):
            deleted = conn.execute(sql, params).rowcount
        if deleted <= 0:
            return total, chunks, False
        total += deleted
        chunks += 1
        if deleted < chunk:
            return total, chunks, False
        if _expired(deadline):
            return total, chunks, True


def _delete_excess_devices(
    conn: sqlite3.Connection, chunk: int, deadline: float | None
) -> tuple[int, int, bool]:
    total = chunks = 0
    while True:
        excess = int(conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]) - MAX_DEVICES
        if excess <= 0:
            return total, chunks, False
        with write_transaction(conn):
            deleted = conn.execute(_DEL_EXCESS_DEVICES, (min(excess, chunk),)).rowcount
        total += max(deleted, 0)
        chunks += 1
        if deleted <= 0:
            return total, chunks, False
        if excess > chunk and _expired(deadline):
            return total, chunks, True


def purge(
    conn: sqlite3.Connection,
    retention: RetentionConfig,
    now: datetime,
    *,
    chunk: int = 5000,
    deadline: float | None = None,
) -> PurgeReport:
    """Borra por antigüedad: Info, resto de eventos, alertas cerradas, dispositivos y persistencia."""
    _check_chunk(chunk)
    if not isinstance(now, datetime) or now.tzinfo is None:
        raise StorageError("now debe ser un datetime con zona horaria.")
    info_cut = to_ms(now - timedelta(days=retention.info_days))
    event_cut = to_ms(now - timedelta(days=retention.days))
    alert_cut = to_ms(now - timedelta(days=retention.alerts_days))
    counts = {"info": 0, "events": 0, "alerts": 0, "devices": 0, "persistence": 0}
    steps: list[tuple[str, Callable[[], tuple[int, int, bool]]]] = [
        ("info", lambda: _delete_in_chunks(conn, _DEL_EVENTS_BY_AGE_INFO, info_cut, chunk, deadline)),
        ("events", lambda: _delete_in_chunks(conn, _DEL_EVENTS_BY_AGE_OTHER, event_cut, chunk, deadline)),
        ("alerts", lambda: _delete_in_chunks(conn, _DEL_CLOSED_ALERTS, alert_cut, chunk, deadline)),
        ("devices", lambda: _delete_in_chunks(conn, _DEL_OLD_DEVICES, event_cut, chunk, deadline)),
        ("devices", lambda: _delete_excess_devices(conn, chunk, deadline)),
        (
            "persistence",
            lambda: _delete_in_chunks(conn, _DEL_OLD_PERSISTENCE, alert_cut, chunk, deadline),
        ),
    ]
    chunks = 0
    more = False
    for index, (name, step) in enumerate(steps):
        if index and _expired(deadline):
            more = True  # el plazo venció: el resto queda para la próxima ejecución
            break
        deleted, n_chunks, pending = step()
        counts[name] += deleted
        chunks += n_chunks
        more = more or pending
    return PurgeReport(
        info_events=counts["info"],
        events=counts["events"],
        alerts=counts["alerts"],
        chunks=chunks,
        more_pending=more,
        devices=counts["devices"],
        persistence_items=counts["persistence"],
    )


def used_bytes(conn: sqlite3.Connection) -> int:
    """Bytes en uso (páginas totales menos libres) por la base principal."""
    page_size = int(conn.execute("PRAGMA page_size").fetchone()[0])
    pages = int(conn.execute("PRAGMA page_count").fetchone()[0])
    free = int(conn.execute("PRAGMA freelist_count").fetchone()[0])
    return max(pages - free, 0) * page_size


def reclaim_space(conn: sqlite3.Connection, *, checkpoint: bool = True) -> None:
    """Devuelve (como mucho) 2048 páginas libres; trunca el WAL solo si ``checkpoint``."""
    conn.execute("PRAGMA incremental_vacuum(2048)").fetchall()
    if checkpoint:
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()


def pressure_thresholds(cap: int) -> tuple[float, float, float]:
    """(suave, duro, levantar) en bytes. Los eventos nunca consumen la reserva de alertas.

    Reserva = max(5 % del tope, 2 MiB) (como mucho la mitad del tope); duro = tope - reserva
    (95 % en los topes normales), suave = duro - 5 % y levantar = duro - 15 %.
    """
    reserve = min(max(0.05 * cap, MIN_RESERVE), 0.5 * cap)
    hard = cap - reserve
    return hard - 0.05 * cap, hard, hard - 0.15 * cap


IMPORTANT_RESERVE_SHARE = 0.4  # parte de la reserva que pueden usar los eventos Media+ (SEC-13)


def important_ceiling(cap: int) -> float:
    """Tope (bytes usados) de los eventos Media+: ``duro + 40 %`` de la reserva.

    El 60 % restante de la reserva es solo para alertas, manipulación, marcadores y comandos: un
    atacante que genere muchos eventos Media+ no puede agotar el sitio de las alertas.
    """
    reserve = min(max(0.05 * cap, MIN_RESERVE), 0.5 * cap)
    return (cap - reserve) + IMPORTANT_RESERVE_SHARE * reserve


def disk_important_blocked(free: int, cap: int) -> bool:
    """¿El volumen está tan lleno que ya no caben eventos Media+? (libre < 60 % del umbral duro del volumen)."""
    floor = max(MIN_FREE_FLOOR, 0.05 * cap)
    return free < (1.0 - IMPORTANT_RESERVE_SHARE) * floor


def pressure_level_for(used: int, cap: int, current: int) -> int:
    """Nivel de presión para un uso dado, con histéresis (se levanta por debajo de ``levantar``)."""
    soft, hard, clear = pressure_thresholds(cap)
    if used >= hard:
        return 2
    if used >= soft:
        return 1
    if used < clear:
        return 0
    return min(current, 1)


def disk_free_level(free: int, cap: int) -> int:
    """Nivel por espacio libre del volumen: 2 bajo max(256 MiB, 5 % del tope); 1 bajo el doble."""
    floor = max(MIN_FREE_FLOOR, 0.05 * cap)
    if free < floor:
        return 2
    if free < 2 * floor:
        return 1
    return 0


def disk_level(
    conn: sqlite3.Connection, cap: int, on_error: Callable[[OSError], None] | None = None
) -> int:
    """Nivel por el espacio libre del volumen que contiene la base.

    Si no se puede medir devuelve 0 (falla abierto) y avisa a ``on_error`` para que el
    llamador lo cuente.
    """
    row = conn.execute("PRAGMA database_list").fetchone()
    path = row[2] if row else ""
    if not path:
        return 0
    try:
        free = shutil.disk_usage(os.path.dirname(path)).free
    except OSError as exc:
        if on_error is not None:
            on_error(exc)
        return 0
    return disk_free_level(free, cap)


def disk_blocks_important(conn: sqlite3.Connection, cap: int) -> bool:
    """¿El espacio libre del volumen impide guardar más eventos Media+? Si no se puede medir, ``False``."""
    row = conn.execute("PRAGMA database_list").fetchone()
    path = row[2] if row else ""
    if not path:
        return False
    try:
        free = shutil.disk_usage(os.path.dirname(path)).free
    except OSError:
        return False  # el error ya lo cuenta ``disk_level``
    return disk_important_blocked(free, cap)


def combined_level(
    conn: sqlite3.Connection,
    cap: int,
    used: int,
    current: int,
    on_disk_error: Callable[[OSError], None] | None = None,
) -> int:
    """Nivel final: el mayor entre el uso de la base (con histéresis) y el espacio del volumen."""
    return max(pressure_level_for(used, cap, current), disk_level(conn, cap, on_disk_error))


def storage_pressure_level(conn: sqlite3.Connection) -> int:
    """Nivel guardado en ``service_state['storage_pressure']`` (0, 1 o 2)."""
    row = conn.execute("SELECT value FROM service_state WHERE key = ?", (PRESSURE_KEY,)).fetchone()
    if row is None:
        return 0
    return 2 if str(row[0]).startswith("hard") else 1


def storage_pressure_active(conn: sqlite3.Connection) -> bool:
    """True si hay presión de almacenamiento de cualquier nivel."""
    return storage_pressure_level(conn) > 0


def persist_pressure(conn: sqlite3.Connection, level: int, now: datetime) -> bool:
    """Guarda el nivel en ``service_state``. Tolera SQLITE_FULL (devuelve False)."""
    try:
        with write_transaction(conn):
            if level > 0:
                label = "hard" if level >= 2 else "soft"
                stamp = now.astimezone(timezone.utc).isoformat()
                conn.execute(
                    "INSERT INTO service_state (key, value, updated_ms) VALUES (?, ?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value, "
                    "updated_ms = excluded.updated_ms",
                    (PRESSURE_KEY, f"{label}:{stamp}", to_ms(now)),
                )
            else:
                conn.execute("DELETE FROM service_state WHERE key = ?", (PRESSURE_KEY,))
    except sqlite3.OperationalError as exc:
        if is_disk_full(exc):
            return False
        raise
    return True


def enforce_size(
    conn: sqlite3.Connection,
    max_db_mb: int,
    *,
    force: bool = False,
    chunk: int = 5000,
    now: datetime | None = None,
    log: LogFn | None = None,
    deadline: float | None = None,
) -> SizeReport:
    """Si el uso supera el 90 % del tope (o con ``force``), borra hasta bajar del 80 %.

    Solo se borran eventos Info y luego Low (los más antiguos por ``received_ms``) que
    ninguna alerta referencia. Si tras ello el uso sigue alto se fija la presión
    (``>=90 %``: nivel 1; ``>=95 %``: nivel 2); se levanta por debajo del 80 %.
    El uso excluye las páginas libres (las libera ``reclaim_space``).
    """
    _check_chunk(chunk)
    if type(max_db_mb) is not int or max_db_mb < 1:
        raise StorageError("max_db_mb debe ser un entero positivo.")
    moment = now if now is not None else datetime.now(timezone.utc)
    cap = max_db_mb * 1024 * 1024
    before = used_bytes(conn)
    was = storage_pressure_level(conn)
    soft, _hard, clear = pressure_thresholds(cap)
    if not force and before <= soft:
        level = combined_level(conn, cap, before, was)
        persisted = persist_pressure(conn, level, moment) if level != was else True
        return SizeReport(False, 0, 0, before, before, cap, level > 0, level, False, persisted)
    target = clear
    deleted_info = deleted_other = 0
    more = False
    for sql, is_info in ((_DEL_OLDEST_INFO, True), (_DEL_OLDEST_LOW, False)):
        while used_bytes(conn) > target:
            if _expired(deadline):
                more = True
                break
            with write_transaction(conn):
                deleted = conn.execute(sql, (chunk,)).rowcount
            if deleted <= 0:
                break
            if is_info:
                deleted_info += deleted
            else:
                deleted_other += deleted
        if more:
            break
    reclaim_space(conn, checkpoint=not more)
    after = used_bytes(conn)
    level = combined_level(conn, cap, after, was)
    persisted = persist_pressure(conn, level, moment) if (level != was or level > 0) else True
    _emit(
        log,
        "Control de tamaño: %d eventos Info y %d Low borrados (uso %d -> %d bytes, presión %d).",
        deleted_info,
        deleted_other,
        before,
        after,
        level,
    )
    return SizeReport(
        True, deleted_info, deleted_other, before, after, cap, level > 0, level, more, persisted
    )


def run_retention(
    conn: sqlite3.Connection,
    retention: RetentionConfig,
    max_db_mb: int,
    now: datetime,
    *,
    force_size: bool = False,
    chunk: int = 5000,
    budget_seconds: float | None = None,
    log: LogFn | None = None,
) -> RetentionReport:
    """Purga por antigüedad y después controla el tamaño, dentro de ``budget_seconds``."""
    deadline = None if budget_seconds is None else deadline_after(budget_seconds)
    report = purge(conn, retention, now, chunk=chunk, deadline=deadline)
    size = enforce_size(
        conn, max_db_mb, force=force_size, chunk=chunk, now=now, log=log, deadline=deadline
    )
    if report.chunks and not size.triggered:
        reclaim_space(conn, checkpoint=not (report.more_pending or size.more_pending))
    return RetentionReport(purge=replace(report, pressure=size.pressure), size=size)
