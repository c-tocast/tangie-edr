"""Consultas de solo lectura (para el IPC). Todo parámetro va enlazado, nunca interpolado.

Cada función abre una transacción de lectura corta bajo un presupuesto de tiempo.
Los resultados son dataclasses inmutables con fechas ISO 8601 UTC.
"""

from __future__ import annotations

import base64
import json
import re
import sqlite3
from collections.abc import Collection, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from types import MappingProxyType
from typing import Any, Generic, Mapping, TypeVar

from tangie.common.models import Category, Severity, sanitize_text
from tangie.storage.db import DEFAULT_QUERY_SECONDS, query_budget
from tangie.storage.errors import InvalidQueryError
from tangie.storage.records import AlertStatus, to_ms

T = TypeVar("T")

MAX_LIMIT = 500
MAX_EVENT_LIMIT = 100
DETAILS_PREVIEW = 2048
MAX_TEXT = 128
AUDIT_CAP = 200
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_INT64_MAX = 2**63 - 1
_CURSOR_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")
_CURSOR_PAYLOAD_RE = re.compile(r"(-?[0-9]{1,19}):([0-9]{1,19})", re.ASCII)

_ALERT_COLUMNS = (
    "id, rule_id, title, category, severity, mitre_tactic, mitre_technique, status, version, "
    "count, first_seen_ms, last_seen_ms, updated_ms, is_tamper, event_uid, last_ingest_ms"
)
_EVENT_COLUMNS = (
    "id, event_uid, source, channel, record_id, time_ms, received_ms, category, severity, "
    "title, substr(details_json, 1, 2048), length(details_json) > 2048"
)
_EVENT_FULL_COLUMNS = (
    "id, event_uid, source, channel, record_id, time_ms, received_ms, category, severity, "
    "title, details_json"
)
_EVENT_UID_RE = re.compile(r"[0-9a-f]{32}", re.ASCII)


# ------------------------------------------------------------------ tipos
@dataclass(frozen=True)
class Page(Generic[T]):
    """Página de resultados con cursor opaco para la siguiente."""

    items: tuple[T, ...]
    next_cursor: str | None


@dataclass(frozen=True)
class AlertSummary:
    id: int
    rule_id: str
    title: str
    category: str
    severity: int
    severity_label: str
    mitre_tactic: str
    mitre_technique: str
    status: str
    version: int
    count: int
    first_seen: str
    last_seen: str
    updated: str
    is_tamper: bool
    event_uid: str | None
    last_ingest: str  # hora de ingesta (reloj del escritor): gobierna orden y filtros


@dataclass(frozen=True)
class AuditEntry:
    id: int
    time: str
    old_status: str
    new_status: str
    actor_sid: str | None
    actor_name: str | None
    actor_pid: int | None
    actor_image: str | None
    comment: str | None


@dataclass(frozen=True)
class AlertDetail:
    summary: AlertSummary
    recommendation: str
    group_key_hash: str
    evidence: Mapping[str, str]  # evidencia de la primera detección (nunca se sobrescribe)
    evidence_last: Mapping[str, str]  # evidencia de la última detección fusionada
    audit: tuple[AuditEntry, ...]


@dataclass(frozen=True)
class EventSummary:
    id: int
    event_uid: str
    source: str
    channel: str | None
    record_id: int | None
    time: str
    received: str
    category: str
    severity: int
    severity_label: str
    title: str
    details_preview: str  # primeros 2048 caracteres del JSON; el detalle completo: get_event
    details_truncated: bool


@dataclass(frozen=True)
class EventDetail:
    summary: EventSummary
    details: Mapping[str, str]


@dataclass(frozen=True)
class DeviceSummary:
    ip: str
    mac: str
    hostname: str | None
    first_seen: str
    last_seen: str


@dataclass(frozen=True)
class AlertCount:
    category: str
    severity: int
    count: int


@dataclass(frozen=True)
class Counts:
    open_alerts: tuple[AlertCount, ...]
    alerts_by_status: Mapping[str, int]
    events_24h: Mapping[str, int]


# ---------------------------------------------------------------- ayudas
def _iso(ms: int) -> str:
    try:
        return (_EPOCH + timedelta(milliseconds=int(ms))).isoformat()
    except (OverflowError, ValueError):
        return _EPOCH.isoformat()


def _severity_label(value: int) -> str:
    try:
        return Severity(int(value)).label_es
    except ValueError:
        return ""


def _limit(value: Any, maximum: int = MAX_LIMIT) -> int:
    if type(value) is not int or not 1 <= value <= maximum:
        raise InvalidQueryError(f"limit debe ser un entero entre 1 y {maximum}.")
    return value


def _enum_values(value: Any, enum_cls: type, name: str) -> list[str]:
    items: Collection[Any] = (value,) if isinstance(value, str) else value
    if not isinstance(items, (list, tuple, set, frozenset)) or not 1 <= len(items) <= 32:
        raise InvalidQueryError(f"{name} no es válido.")
    out: list[str] = []
    for item in items:
        if not isinstance(item, str):
            raise InvalidQueryError(f"{name} no es válido.")
        try:
            out.append(enum_cls(item).value)
        except ValueError as exc:
            raise InvalidQueryError(f"{name} contiene un valor desconocido.") from exc
    return out


def _min_severity(value: Any) -> int:
    if isinstance(value, Severity):
        return int(value)
    if type(value) is int and 0 <= value <= 4:
        return value
    raise InvalidQueryError("min_severity debe estar entre 0 y 4.")


def _to_ms(value: Any, name: str) -> int:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise InvalidQueryError(f"{name} debe ser un datetime con zona horaria.")
    try:
        return to_ms(value)
    except (OverflowError, ValueError) as exc:
        raise InvalidQueryError(f"{name} está fuera de rango.") from exc


def escape_like(text: str) -> str:
    """Escapa ``\\``, ``%`` y ``_`` para usar con ``LIKE ? ESCAPE '\\'``."""
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def encode_cursor(ms: int, row_id: int) -> str:
    raw = f"{int(ms)}:{int(row_id)}".encode("ascii")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def decode_cursor(cursor: Any) -> tuple[int, int]:
    """Decodifica y valida estrictamente un cursor; lanza ``InvalidQueryError``."""
    if not isinstance(cursor, str) or not _CURSOR_RE.fullmatch(cursor):
        raise InvalidQueryError("Cursor no válido.")
    try:
        raw = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)).decode("ascii")
    except (ValueError, UnicodeError) as exc:
        raise InvalidQueryError("Cursor no válido.") from exc
    match = _CURSOR_PAYLOAD_RE.fullmatch(raw)
    if match is None:
        raise InvalidQueryError("Cursor no válido.")
    ms, row_id = int(match.group(1)), int(match.group(2))
    if abs(ms) > _INT64_MAX or row_id > _INT64_MAX or encode_cursor(ms, row_id) != cursor:
        raise InvalidQueryError("Cursor no válido.")
    return ms, row_id


@contextmanager
def _read(conn: sqlite3.Connection, budget: float) -> Iterator[None]:
    """Transacción de lectura corta bajo presupuesto de tiempo."""
    with query_budget(conn, budget):
        conn.execute("BEGIN")
        try:
            yield
        finally:
            if conn.in_transaction:
                conn.execute("ROLLBACK")


def _placeholders(n: int) -> str:
    return ", ".join("?" * n)


def _alert_summary(row: tuple[Any, ...]) -> AlertSummary:
    return AlertSummary(
        id=int(row[0]),
        rule_id=row[1],
        title=row[2],
        category=row[3],
        severity=int(row[4]),
        severity_label=_severity_label(row[4]),
        mitre_tactic=row[5],
        mitre_technique=row[6],
        status=row[7],
        version=int(row[8]),
        count=int(row[9]),
        first_seen=_iso(row[10]),
        last_seen=_iso(row[11]),
        updated=_iso(row[12]),
        is_tamper=bool(row[13]),
        event_uid=row[14],
        last_ingest=_iso(row[15]),
    )


def _load_mapping(text: str) -> Mapping[str, str]:
    try:
        data = json.loads(text)
    except ValueError:
        return MappingProxyType({})
    if not isinstance(data, dict):
        return MappingProxyType({})
    return MappingProxyType({str(k): str(v) for k, v in data.items()})


def _page(rows: list[Any], limit: int, build: Any, ms_index: int) -> Page[Any]:
    more = len(rows) > limit
    rows = rows[:limit]
    items = tuple(build(r) for r in rows)
    cursor = encode_cursor(rows[-1][ms_index], rows[-1][0]) if more and rows else None
    return Page(items=items, next_cursor=cursor)


# -------------------------------------------------------------- consultas
def list_alerts(
    conn: sqlite3.Connection,
    *,
    status: AlertStatus | str | Collection[str] | None = None,
    categories: Collection[str] | str | None = None,
    min_severity: Severity | int | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    text: str | None = None,
    limit: int = 100,
    cursor: str | None = None,
    budget_seconds: float = DEFAULT_QUERY_SECONDS,
) -> Page[AlertSummary]:
    """Alertas ordenadas por (last_ingest DESC, id DESC) con paginación por cursor.

    Orden, cursor y filtros since/until usan la hora de ingesta que fija el escritor;
    ``first_seen``/``last_seen`` (horas declaradas, acotadas) son solo informativas.
    """
    limit = _limit(limit)
    clauses: list[str] = []
    params: list[Any] = []
    if status is not None:
        values = _enum_values(status, AlertStatus, "status")
        clauses.append("status IN (" + _placeholders(len(values)) + ")")
        params.extend(values)
    if categories is not None:
        values = _enum_values(categories, Category, "categories")
        clauses.append("category IN (" + _placeholders(len(values)) + ")")
        params.extend(values)
    if min_severity is not None:
        clauses.append("severity >= ?")
        params.append(_min_severity(min_severity))
    if since is not None:
        clauses.append("last_ingest_ms >= ?")
        params.append(_to_ms(since, "since"))
    if until is not None:
        clauses.append("last_ingest_ms <= ?")
        params.append(_to_ms(until, "until"))
    if text is not None:
        if not isinstance(text, str):
            raise InvalidQueryError("text debe ser texto.")
        clean = sanitize_text(text, MAX_TEXT)
        if clean:
            pattern = "%" + escape_like(clean) + "%"
            clauses.append("(title LIKE ? ESCAPE '\\' OR rule_id LIKE ? ESCAPE '\\')")
            params.extend((pattern, pattern))
    if cursor is not None:
        ms, row_id = decode_cursor(cursor)
        clauses.append("(last_ingest_ms, id) < (?, ?)")
        params.extend((ms, row_id))
    sql = "SELECT " + _ALERT_COLUMNS + " FROM alerts"
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    sql += " ORDER BY last_ingest_ms DESC, id DESC LIMIT ?"
    params.append(limit + 1)
    with _read(conn, budget_seconds):
        rows = conn.execute(sql, params).fetchall()
    return _page(rows, limit, _alert_summary, 15)


def get_alert(
    conn: sqlite3.Connection, alert_id: int, *, budget_seconds: float = DEFAULT_QUERY_SECONDS
) -> AlertDetail | None:
    """Detalle de una alerta con evidencia e historial (últimas 200 filas, en orden cronológico)."""
    if type(alert_id) is not int or not 1 <= alert_id <= _INT64_MAX:
        raise InvalidQueryError("alert_id no es válido.")
    with _read(conn, budget_seconds):
        row = conn.execute(
            "SELECT " + _ALERT_COLUMNS + ", recommendation, group_key_hash, evidence_json, evidence_last_json "
            "FROM alerts WHERE id = ?",
            (alert_id,),
        ).fetchone()
        if row is None:
            return None
        audit_rows = conn.execute(
            "SELECT id, time_ms, old_status, new_status, actor_sid, actor_name, actor_pid, "
            "actor_image, comment FROM alert_audit WHERE alert_id = ? ORDER BY id DESC LIMIT ?",
            (alert_id, AUDIT_CAP),
        ).fetchall()
    audit = tuple(
        AuditEntry(
            id=int(a[0]),
            time=_iso(a[1]),
            old_status=a[2],
            new_status=a[3],
            actor_sid=a[4],
            actor_name=a[5],
            actor_pid=a[6],
            actor_image=a[7],
            comment=a[8],
        )
        for a in reversed(audit_rows)
    )
    return AlertDetail(
        summary=_alert_summary(row[:16]),
        recommendation=row[16],
        group_key_hash=row[17],
        evidence=_load_mapping(row[18]),
        evidence_last=_load_mapping(row[19]),
        audit=audit,
    )


def _event_summary(row: tuple[Any, ...]) -> EventSummary:
    return EventSummary(
        id=int(row[0]),
        event_uid=row[1],
        source=row[2],
        channel=row[3],
        record_id=row[4],
        time=_iso(row[5]),
        received=_iso(row[6]),
        category=row[7],
        severity=int(row[8]),
        severity_label=_severity_label(row[8]),
        title=row[9],
        details_preview=row[10],
        details_truncated=bool(row[11]),
    )


def list_events(
    conn: sqlite3.Connection,
    *,
    categories: Collection[str] | str | None = None,
    min_severity: Severity | int | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    limit: int = 100,
    cursor: str | None = None,
    budget_seconds: float = DEFAULT_QUERY_SECONDS,
) -> Page[EventSummary]:
    """Eventos ordenados por (received DESC, id DESC) con paginación por cursor.

    Ordenación, cursor y filtros usan la hora de recepción (``received``), que fija el
    escritor; ``time`` (la que declara el origen) es solo informativa.
    """
    limit = _limit(limit, MAX_EVENT_LIMIT)
    clauses: list[str] = []
    params: list[Any] = []
    if categories is not None:
        values = _enum_values(categories, Category, "categories")
        clauses.append("category IN (" + _placeholders(len(values)) + ")")
        params.extend(values)
    if min_severity is not None:
        clauses.append("severity >= ?")
        params.append(_min_severity(min_severity))
    if since is not None:
        clauses.append("received_ms >= ?")
        params.append(_to_ms(since, "since"))
    if until is not None:
        clauses.append("received_ms <= ?")
        params.append(_to_ms(until, "until"))
    if cursor is not None:
        ms, row_id = decode_cursor(cursor)
        clauses.append("(received_ms, id) < (?, ?)")
        params.extend((ms, row_id))
    sql = "SELECT " + _EVENT_COLUMNS + " FROM events"
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    sql += " ORDER BY received_ms DESC, id DESC LIMIT ?"
    params.append(limit + 1)
    with _read(conn, budget_seconds):
        rows = conn.execute(sql, params).fetchall()
    return _page(rows, limit, _event_summary, 6)


def get_event(
    conn: sqlite3.Connection, event_uid: str, *, budget_seconds: float = DEFAULT_QUERY_SECONDS
) -> EventDetail | None:
    """Detalle completo de un evento (con todos sus ``details``)."""
    if not isinstance(event_uid, str) or not _EVENT_UID_RE.fullmatch(event_uid):
        raise InvalidQueryError("event_uid debe ser 32 caracteres hexadecimales en minúscula.")
    with _read(conn, budget_seconds):
        row = conn.execute(
            "SELECT " + _EVENT_FULL_COLUMNS + " FROM events WHERE event_uid = ?", (event_uid,)
        ).fetchone()
    if row is None:
        return None
    summary = _event_summary((*row[:10], "", False))
    return EventDetail(summary=summary, details=_load_mapping(row[10]))


def list_devices(
    conn: sqlite3.Connection, limit: int = 500, *, budget_seconds: float = DEFAULT_QUERY_SECONDS
) -> tuple[DeviceSummary, ...]:
    """Dispositivos vistos, los más recientes primero."""
    limit = _limit(limit)
    with _read(conn, budget_seconds):
        rows = conn.execute(
            "SELECT ip, mac, hostname, first_seen_ms, last_seen_ms FROM devices "
            "ORDER BY last_seen_ms DESC, ip LIMIT ?",
            (limit,),
        ).fetchall()
    return tuple(DeviceSummary(r[0], r[1], r[2], _iso(r[3]), _iso(r[4])) for r in rows)


def counts(
    conn: sqlite3.Connection,
    *,
    now: datetime | None = None,
    budget_seconds: float = DEFAULT_QUERY_SECONDS,
) -> Counts:
    """Alertas abiertas por categoría y severidad, por estado, y eventos de las últimas 24 h."""
    moment = now if now is not None else datetime.now(timezone.utc)
    since_ms = _to_ms(moment - timedelta(hours=24), "now")
    with _read(conn, budget_seconds):
        open_rows = conn.execute(
            "SELECT category, severity, COUNT(*) FROM alerts "
            "WHERE status IN ('nueva', 'revisada') GROUP BY category, severity "
            "ORDER BY category, severity"
        ).fetchall()
        status_rows = conn.execute("SELECT status, COUNT(*) FROM alerts GROUP BY status").fetchall()
        event_rows = conn.execute(
            "SELECT category, COUNT(*) FROM events WHERE received_ms >= ? GROUP BY category",
            (since_ms,),
        ).fetchall()
    return Counts(
        open_alerts=tuple(AlertCount(r[0], int(r[1]), int(r[2])) for r in open_rows),
        alerts_by_status=MappingProxyType({r[0]: int(r[1]) for r in status_rows}),
        events_24h=MappingProxyType({r[0]: int(r[1]) for r in event_rows}),
    )


# --- estado que el servicio lee al arrancar (H1g) ---------------------------------------
MAX_STATE_PERSISTENCE_ITEMS = 200_000
MAX_STATE_DEVICES = 8192


def list_persistence_items(
    conn: sqlite3.Connection,
    limit: int = MAX_STATE_PERSISTENCE_ITEMS,
    *,
    budget_seconds: float = DEFAULT_QUERY_SECONDS,
) -> dict[tuple[str, str], str]:
    """``{(kind, key): value_sha256}`` de la línea base de persistencia (acotado a ``limit`` filas)."""
    if type(limit) is not int or not 1 <= limit <= MAX_STATE_PERSISTENCE_ITEMS:
        raise InvalidQueryError(f"limit debe estar entre 1 y {MAX_STATE_PERSISTENCE_ITEMS}.")
    with _read(conn, budget_seconds):
        rows = conn.execute(
            "SELECT kind, key, value_sha256 FROM persistence_items ORDER BY kind, key LIMIT ?",
            (limit,),
        ).fetchall()
    return {(str(r[0]), str(r[1])): str(r[2]) for r in rows}


def device_map(
    conn: sqlite3.Connection,
    limit: int = MAX_STATE_DEVICES,
    *,
    budget_seconds: float = DEFAULT_QUERY_SECONDS,
) -> dict[str, tuple[str, str | None]]:
    """``{ip: (mac, hostname)}`` de los dispositivos conocidos (acotado a ``limit`` filas)."""
    if type(limit) is not int or not 1 <= limit <= MAX_STATE_DEVICES:
        raise InvalidQueryError(f"limit debe estar entre 1 y {MAX_STATE_DEVICES}.")
    with _read(conn, budget_seconds):
        rows = conn.execute(
            "SELECT ip, mac, hostname FROM devices ORDER BY last_seen_ms DESC, ip LIMIT ?",
            (limit,),
        ).fetchall()
    return {str(r[0]): (str(r[1]), None if r[2] is None else str(r[2])) for r in rows}


def get_service_state(
    conn: sqlite3.Connection, key: str, *, budget_seconds: float = DEFAULT_QUERY_SECONDS
) -> str | None:
    """Valor de una clave de ``service_state`` (``None`` si no existe)."""
    if not isinstance(key, str) or not 1 <= len(key) <= 128:
        raise InvalidQueryError("key no válida.")
    with _read(conn, budget_seconds):
        row = conn.execute("SELECT value FROM service_state WHERE key = ?", (key,)).fetchone()
    return None if row is None else str(row[0])
