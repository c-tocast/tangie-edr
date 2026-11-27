"""Ayudas compartidas por las pruebas de almacenamiento (sin elevación)."""

from __future__ import annotations

import os
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import pytest

from tangie.common import acl
from tangie.common.config import RetentionConfig
from tangie.common.models import Category, Event, Severity
from tangie.storage import db
from tangie.storage.records import AlertRecord, EventRecord, to_ms
from tangie.storage.writer import BatchWriter

NOW = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
HASH = "ab" * 32
NOW_MS = to_ms(NOW)


class FakeClock:
    """Reloj del escritor controlable por las pruebas (segundos desde la época)."""

    def __init__(self, start: datetime = NOW) -> None:
        self.t = start.timestamp()

    def __call__(self) -> float:
        return self.t

    def set(self, moment: datetime) -> None:
        self.t = moment.timestamp()


def ingest_ms(item) -> int:
    """Hora de ingesta que usan las pruebas al escribir directamente con ``_write_item``."""
    if isinstance(item, EventRecord):
        return to_ms(item.event.timestamp_utc)
    if isinstance(item, AlertRecord):
        return to_ms(item.last_seen)
    seen = getattr(item, "seen_utc", None)
    return to_ms(seen) if seen is not None else NOW_MS


def put(conn, item, dedup_ms: int = 0, now_ms: int | None = None) -> str:
    """Escribe un registro con ``_write_item`` (la ingesta coincide con la hora del evento)."""
    from tangie.storage.writer import _write_item

    return _write_item(conn, item, ingest_ms(item) if now_ms is None else now_ms, dedup_ms)


@dataclass(frozen=True)
class Env:
    root: str
    data_dir: str
    db_path: str


@pytest.fixture
def env(tmp_path, monkeypatch) -> Env:
    """Directorio temporal con la comprobación de propietario/DACL anulada."""
    monkeypatch.setattr(acl, "_check_sd", lambda sd, label: None)
    monkeypatch.setattr(acl, "_check_private_sd", lambda sd, label: None)
    data = tmp_path / "data"
    data.mkdir()
    return Env(str(tmp_path), str(data), str(data / "tangie.db"))


@pytest.fixture
def conn(env):
    connection, _report = db.open_write_connection(env.db_path, env.root, max_db_mb=50)
    yield connection
    connection.close()


def make_event(
    *,
    severity: Severity = Severity.INFO,
    category: Category = Category.PROCESOS,
    when: datetime = NOW,
    title: str = "evento",
    details: dict | None = None,
    channel: str | None = None,
    record_id: int | None = None,
    event_id: str | None = None,
) -> EventRecord:
    kwargs = {}
    if event_id:
        kwargs["event_id"] = event_id
    event = Event(
        source="test",
        category=category,
        severity=severity,
        title=title,
        details=details or {"k": "v"},
        timestamp_utc=when,
        **kwargs,
    )
    return EventRecord(event, channel=channel, record_id=record_id)


def make_alert(
    *,
    rule_id: str = "TG-PRO-001",
    group: str = HASH,
    first: datetime = NOW,
    last: datetime | None = None,
    severity: Severity = Severity.HIGH,
    category: Category = Category.PROCESOS,
    title: str = "alerta",
    event_id: str | None = None,
    is_tamper: bool = False,
    evidence: dict | None = None,
) -> AlertRecord:
    return AlertRecord(
        rule_id=rule_id,
        title=title,
        category=category,
        severity=severity,
        group_key_hash=group,
        first_seen=first,
        last_seen=last or first,
        event_id=event_id,
        is_tamper=is_tamper,
        evidence=evidence or {"e": "1"},
    )


def new_id() -> str:
    return uuid.uuid4().hex


def make_writer(env: Env, **kwargs) -> BatchWriter:
    defaults = dict(
        retention=RetentionConfig(),
        max_db_mb=50,
        batch_size=100,
        batch_timeout_seconds=0.1,
        queue_size=1000,
        dedup_window_seconds=300,
        retry_delays=(0.0, 0.0, 0.0),
        clock=FakeClock(NOW),
        pressure_check_seconds=3600.0,
    )
    defaults.update(kwargs)
    writer = BatchWriter(
        lambda: db.open_write_connection(env.db_path, env.root, max_db_mb=defaults["max_db_mb"]),
        **defaults,
    )
    writer.test_clock = defaults["clock"]
    return writer


def days_ago(n: float, base: datetime = NOW) -> datetime:
    return base - timedelta(days=n)


def count(conn, table: str) -> int:
    allowed = {"events", "alerts", "alert_audit", "devices", "persistence_items", "bookmarks"}
    assert table in allowed
    return conn.execute("SELECT COUNT(*) FROM " + table).fetchone()[0]  # nombre fijo de la lista


def file_names(path: str) -> list[str]:
    return sorted(os.listdir(path))
