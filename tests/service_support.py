"""Dobles de prueba del servicio (H1g): escritor, motor, colectores y dependencias del núcleo."""

from __future__ import annotations

import sqlite3
import threading
from concurrent.futures import Future
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from tangie.collectors.base import CollectorHealth
from tangie.common.config import TangieConfig
from tangie.common.models import Category, Severity
from tangie.common.paths import TangiePaths
from tangie.detection.engine import EngineHealth
from tangie.detection.loader import LoadResult, RuleSet
from tangie.detection.observation import Observation, make_observation
from tangie.service.core import CoreDeps
from tangie.storage.db import OpenReport
from tangie.storage.migrations import migrate
from tangie.storage.records import AlertRecord, EventRecord
from tangie.storage.writer import (
    SUBMIT_ACCEPTED,
    SUBMIT_PRESSURE,
    SUBMIT_REJECTED,
    WriterHealth,
)

T0 = datetime(2026, 3, 1, 12, 0, 0, tzinfo=timezone.utc)
SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
HASH = "ab" * 32


class Mono:
    """Reloj monotónico controlable."""

    def __init__(self, t: float = 1000.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += seconds


class Clock:
    def __init__(self, start: datetime = T0) -> None:
        self.now = start

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)


_RID = [100]


def obs(
    source: str = "sysmon",
    event_id: int = 1,
    fields: dict[str, str] | None = None,
    *,
    record_id: int | None = None,
    channel: str | None = None,
    when: datetime = T0,
) -> Observation:
    _RID[0] += 1
    rid = _RID[0] if record_id is None else record_id
    default_channel = {"sysmon": SYSMON_CHANNEL, "security": "Security"}.get(source, "Tangie-EDR")
    return make_observation(
        source,
        event_id,
        fields if fields is not None else {"Image": "C:\\x.exe"},
        time_utc=when,
        channel=default_channel if channel is None else channel,
        provider="p",
        record_id=rid,
    )


def alert(o: Observation, severity: Severity = Severity.HIGH, rule_id: str = "TG-PRC-001") -> AlertRecord:
    return AlertRecord(
        rule_id=rule_id,
        title="alerta",
        category=Category.PROCESOS,
        severity=severity,
        group_key_hash=HASH,
        first_seen=T0,
        last_seen=T0,
        event_id=o.event_uid(),
        evidence={"e": "1"},
    )


class FakeEngine:
    def __init__(self, alerts_for: Callable[[Observation], list[AlertRecord]] | None = None) -> None:
        self._alerts_for = alerts_for or (lambda o: [])
        self.evaluated: list[Observation] = []
        self.ticks = 0

    def evaluate(self, o: Observation) -> list[AlertRecord]:
        self.evaluated.append(o)
        return list(self._alerts_for(o))

    def tick(self) -> None:
        self.ticks += 1

    def health(self) -> EngineHealth:
        return EngineHealth(0, 0, (), (), {}, 0, 0)


class FakeWriter:
    """Escritor falso: acepta lo que se le diga y anota todo (también el orden de las operaciones)."""

    def __init__(self, **kwargs: Any) -> None:
        self.kwargs = kwargs
        self.items: list[Any] = []
        self.commands: list[Any] = []
        self.log: list[str] = []
        self.verdict: Callable[[Any], str] = lambda item: SUBMIT_ACCEPTED
        self.queued = 0
        self.pressure_level = 0
        self.dropped = 0
        self.dropped_pressure = 0
        self.disk_check_errors = 0
        self.failed = False
        self.running = True
        self.tainted: set[str] = set()
        self.important_drops: list[str | None] = []
        self.cleared: list[str] = []
        self.close_result = True
        self.flush_result = True
        self.open_report: OpenReport | None = OpenReport(False, None, None, 1)
        self.command_results: Callable[[Any], Any] = lambda cmd: True
        self.command_error: Exception | None = None

    def start(self, timeout: float = 30.0) -> None:
        self.log.append("writer.start")

    def submit_result(self, item: Any, timeout: float = 0.5, *, will_retry: bool = False) -> str:
        result = self.verdict(item)
        if result == SUBMIT_ACCEPTED:
            self.items.append(item)
        return result

    def submit(self, item: Any, timeout: float = 0.5) -> bool:
        return self.submit_result(item, timeout) == SUBMIT_ACCEPTED

    def submit_command(self, cmd: Any, timeout: float = 0.0, *, internal: bool = False) -> Future[Any]:
        self.commands.append(cmd)
        future: Future[Any] = Future()
        if self.command_error is not None:
            future.set_exception(self.command_error)
        else:
            future.set_result(self.command_results(cmd))
        return future

    def flush(self, timeout: float = 5.0) -> bool:
        self.log.append("writer.flush")
        return self.flush_result

    def close(self, timeout: float = 10.0) -> bool:
        self.log.append("writer.close")
        return self.close_result

    def tainted_channels(self) -> frozenset[str]:
        return frozenset(self.tainted)

    def note_important_drop(self, channel: str | None) -> None:
        self.important_drops.append(channel)
        if channel:
            self.tainted.add(channel)

    def clear_channel_taint(self, channel: str) -> None:
        self.cleared.append(channel)
        self.tainted.discard(channel)

    def health(self) -> WriterHealth:
        return WriterHealth(
            queued=self.queued,
            written_events=0,
            written_alerts=0,
            dropped=self.dropped,
            quarantined=0,
            failed=self.failed,
            last_error_type=None,
            running=self.running and not self.failed,
            dropped_pressure=self.dropped_pressure,
            storage_pressure=self.pressure_level > 0,
            pressure_level=self.pressure_level,
            disk_check_errors=self.disk_check_errors,
        )

    # ayudas de las pruebas
    def events(self) -> list[EventRecord]:
        return [i for i in self.items if isinstance(i, EventRecord)]

    def alerts(self) -> list[AlertRecord]:
        return [i for i in self.items if isinstance(i, AlertRecord)]

    def tamper_details(self) -> list[str]:
        return [e.event.details.get("Detail", "") for e in self.events() if e.event.source == "tamper"]


class FakeCollector:
    """Colector falso con estado controlable."""

    def __init__(self, name: str, log: list[str] | None = None) -> None:
        self.name = name
        self.state = "running"
        self.reason = ""
        self.started = 0
        self.stopped: list[float] = []
        self.log = log if log is not None else []
        self.stop_delay = 0.0
        self.learned_kinds: frozenset[str] = frozenset()
        self.learning = True
        self.codes: frozenset[str] = frozenset()
        self.synthetic_dropped = 0
        self.hung = False  # stop() no consigue detenerlo

    def start(self) -> None:
        self.started += 1
        self.log.append(f"start {self.name}")

    def stop(self, timeout: float = 5.0) -> None:
        self.stopped.append(timeout)
        self.log.append(f"stop {self.name}")
        if self.stop_delay:
            threading.Event().wait(self.stop_delay)
        if self.state == "running" and not self.hung:
            self.state = "stopped"

    def alive(self) -> bool:
        return self.hung or self.state in ("running", "degraded")

    def health(self) -> CollectorHealth:
        return CollectorHealth(
            name=self.name, state=self.state, reason=self.reason,  # type: ignore[arg-type]
            codes=self.codes, synthetic_dropped=self.synthetic_dropped,
        )  # fmt: skip

    def stats(self) -> dict[str, Any]:
        return {"learning": self.learning}


class CollectorFactory:
    """Maker que crea ``FakeCollector`` nuevos y recuerda todas las instancias."""

    def __init__(self, name: str, log: list[str] | None = None, *, dies: bool = False) -> None:
        self.name = name
        self.log = log if log is not None else []
        self.instances: list[FakeCollector] = []
        self.dies = dies
        self.contexts: list[Any] = []

    def __call__(self, ctx: Any) -> FakeCollector:
        c = FakeCollector(self.name, self.log)
        if self.dies and self.instances:
            c.state = "failed"
        self.contexts.append(ctx)
        self.instances.append(c)
        return c

    @property
    def last(self) -> FakeCollector:
        return self.instances[-1]


def paths_for(root: str) -> TangiePaths:
    return TangiePaths(
        install_dir=f"{root}\\install",
        resources_dir=f"{root}\\install\\resources",
        data_root=f"{root}\\Tangie-EDR",
        data_dir=f"{root}\\Tangie-EDR\\data",
        logs_dir=f"{root}\\Tangie-EDR\\logs",
        config_path=f"{root}\\Tangie-EDR\\config.json",
        db_path=f"{root}\\Tangie-EDR\\data\\tangie.db",
    )


def memory_db(rows: dict[str, str] | None = None, **tables: list[tuple[Any, ...]]) -> sqlite3.Connection:
    """Base en memoria con el esquema real; ``rows`` = service_state; ``tables``: bookmarks/devices/items."""
    conn = sqlite3.connect(":memory:", isolation_level=None)
    migrate(conn)
    for key, value in (rows or {}).items():
        conn.execute("INSERT INTO service_state VALUES (?, ?, 0)", (key, value))
    for channel, xml in tables.get("bookmarks", []):
        conn.execute("INSERT INTO bookmarks VALUES (?, ?, 0)", (channel, xml))
    for ip, mac, host in tables.get("devices", []):
        conn.execute("INSERT INTO devices VALUES (?, ?, ?, 0, 0)", (ip, mac, host))
    for kind, key, sha in tables.get("items", []):
        conn.execute("INSERT INTO persistence_items VALUES (?, ?, ?, '', 0, 0)", (kind, key, sha))
    return conn


@dataclass
class Env:
    """Dependencias falsas del núcleo y registro de lo que ocurrió."""

    root: str = "C:\\PD"
    calls: list[str] = field(default_factory=list)
    writer: FakeWriter = field(default_factory=FakeWriter)
    state_rows: dict[str, str] = field(default_factory=dict)
    tables: dict[str, list[tuple[Any, ...]]] = field(default_factory=dict)
    insecure: set[str] = field(default_factory=set)
    load_result: LoadResult | Exception | None = None
    config: TangieConfig | None = None
    secured: list[tuple[str, str]] = field(default_factory=list)
    rules_args: list[tuple[str, str, tuple[str, ...]]] = field(default_factory=list)
    staged: list[str] = field(default_factory=list)

    def deps(self) -> CoreDeps:
        from tangie.common.acl import InsecurePathError

        def secure(path: str, allow_users_read: bool = False, *, root: str) -> None:
            self.calls.append(f"secure {path}")
            self.secured.append((path, root))
            if path in self.insecure:
                raise InsecurePathError("inseguro")

        def verify_tree(path: str, root: str) -> None:
            self.calls.append(f"verify_tree {path}")

        def configure(logs_dir: str, name: str = "tangie", level: int = 20, *, root: str | None = None) -> Any:
            self.calls.append(f"logging {name}")

        def load_config(path: str, *, root: str | None) -> TangieConfig:
            self.calls.append("load_config")
            return self.config or TangieConfig()

        def make_writer(factory: Any, **kwargs: Any) -> FakeWriter:
            self.calls.append("make_writer")
            self.writer.kwargs = kwargs
            self.writer.factory = factory  # type: ignore[attr-defined]
            return self.writer

        def load_rules(rules_dir: str, root: str, *, disabled_ids: Any = ()) -> Any:
            self.calls.append("load_rules")
            self.rules_args.append((rules_dir, root, tuple(disabled_ids)))
            if isinstance(self.load_result, Exception):
                raise self.load_result
            if self.load_result is not None:
                return self.load_result
            return LoadResult(RuleSet(), ())

        def open_read(db_path: str, root: str) -> sqlite3.Connection:
            self.calls.append("open_read")
            return memory_db(self.state_rows, **self.tables)

        def stage(paths: TangiePaths, root: str) -> str:
            self.calls.append("stage_rules")
            self.staged.append(root)
            return "dev-rules"

        return CoreDeps(
            program_data_dir=lambda: self.root,
            secure_directory=secure,
            verify_secure_tree=verify_tree,
            configure_logging=configure,
            load_config=load_config,
            open_write=lambda *a, **k: None,
            open_read=open_read,
            make_writer=make_writer,
            load_rules=load_rules,
            stage_rules=stage,
        )
