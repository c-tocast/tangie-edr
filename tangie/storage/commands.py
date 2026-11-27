"""Comandos que se ejecutan en el hilo escritor y devuelven un resultado.

La autorización del solicitante NO se decide aquí (la hace el IPC, H1h): este
módulo solo valida la máquina de estados, la concurrencia optimista y deja la
auditoría en la misma transacción.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from tangie.common.config import RetentionConfig
from tangie.common.models import sanitize_text
from tangie.storage.db import write_transaction
from tangie.storage.errors import (
    AlertNotFoundError,
    InvalidTransitionError,
    StaleVersionError,
    StorageError,
)
from tangie.storage.records import AlertStatus
from tangie.storage.retention import RetentionReport, run_retention

_S = AlertStatus
ALLOWED_TRANSITIONS: dict[AlertStatus, frozenset[AlertStatus]] = {
    _S.NUEVA: frozenset({_S.REVISADA, _S.RESUELTA, _S.FALSO_POSITIVO}),
    _S.REVISADA: frozenset({_S.RESUELTA, _S.FALSO_POSITIVO, _S.NUEVA}),
    _S.RESUELTA: frozenset({_S.NUEVA}),
    _S.FALSO_POSITIVO: frozenset({_S.NUEVA}),
}

_MAX_ID = 2**63 - 1


@dataclass(frozen=True)
class Actor:
    """Quién solicita el cambio (identidad verificada por el IPC)."""

    sid: str
    name: str
    pid: int
    image: str

    def __post_init__(self) -> None:
        for field_name, limit in (("sid", 256), ("name", 256), ("image", 32767)):
            value = getattr(self, field_name)
            if not isinstance(value, str):
                raise ValueError(f"actor.{field_name} debe ser texto.")
            clean = sanitize_text(value, limit)
            if field_name == "sid" and not clean:
                raise ValueError("actor.sid no puede estar vacío.")
            object.__setattr__(self, field_name, clean)
        if type(self.pid) is not int or not 0 <= self.pid <= _MAX_ID:
            raise ValueError("actor.pid debe ser un entero >= 0.")


@dataclass(frozen=True)
class SetAlertStatus:
    """Cambia el estado de una alerta con control de versión."""

    alert_id: int
    new_status: AlertStatus
    expected_version: int
    actor: Actor
    comment: str | None = None

    def __post_init__(self) -> None:
        if type(self.alert_id) is not int or not 1 <= self.alert_id <= _MAX_ID:
            raise ValueError("alert_id debe ser un entero positivo.")
        if type(self.expected_version) is not int or not 1 <= self.expected_version <= _MAX_ID:
            raise ValueError("expected_version debe ser un entero positivo.")
        if not isinstance(self.new_status, str):
            raise ValueError("new_status debe ser un estado de alerta.")
        object.__setattr__(self, "new_status", AlertStatus(self.new_status))
        if not isinstance(self.actor, Actor):
            raise ValueError("actor debe ser un Actor.")
        if self.comment is not None:
            if not isinstance(self.comment, str):
                raise ValueError("comment debe ser texto o None.")
            object.__setattr__(self, "comment", sanitize_text(self.comment, 1024) or None)


@dataclass(frozen=True)
class RunRetention:
    """Ejecuta la retención y el control de tamaño dentro de un presupuesto de tiempo."""

    now: datetime
    budget_seconds: float = 0.5

    def __post_init__(self) -> None:
        if not isinstance(self.now, datetime) or self.now.tzinfo is None:
            raise ValueError("now debe ser un datetime con zona horaria.")
        if (
            isinstance(self.budget_seconds, bool)
            or not isinstance(self.budget_seconds, (int, float))
            or not 0 < self.budget_seconds <= 60
        ):
            raise ValueError("budget_seconds debe estar entre 0 y 60.")


@dataclass(frozen=True)
class Heartbeat:
    """Anota ``last_seen`` en ``service_state``."""

    now: datetime

    def __post_init__(self) -> None:
        if not isinstance(self.now, datetime) or self.now.tzinfo is None:
            raise ValueError("now debe ser un datetime con zona horaria.")


SERVICE_STATE_KEYS: frozenset[str] = frozenset({"persistence_learned_kinds", "network_learned"})
_MAX_STATE_VALUE = 1024


@dataclass(frozen=True)
class SetServiceState:
    """Guarda un valor del estado del servicio (solo claves de ``SERVICE_STATE_KEYS``).

    Lo usa el servicio para recordar entre ejecuciones qué líneas base ya se aprendieron
    (``persistence_learned_kinds``: tipos separados por comas; ``network_learned``: "1").
    """

    key: str
    value: str

    def __post_init__(self) -> None:
        if not isinstance(self.key, str) or self.key not in SERVICE_STATE_KEYS:
            raise ValueError("key no es una clave permitida del estado del servicio.")
        if not isinstance(self.value, str):
            raise ValueError("value debe ser texto.")
        clean = sanitize_text(self.value, _MAX_STATE_VALUE)
        object.__setattr__(self, "value", clean)


@dataclass(frozen=True)
class StatusChange:
    """Resultado de ``SetAlertStatus``."""

    alert_id: int
    old_status: AlertStatus
    new_status: AlertStatus
    version: int


def set_alert_status(conn: sqlite3.Connection, cmd: SetAlertStatus, now_ms: int) -> StatusChange:
    """Valida y aplica el cambio de estado más su fila de auditoría (una transacción)."""
    with write_transaction(conn):
        row = conn.execute(
            "SELECT status, version FROM alerts WHERE id = ?", (cmd.alert_id,)
        ).fetchone()
        if row is None:
            raise AlertNotFoundError("La alerta no existe.")
        old_status, version = AlertStatus(row[0]), int(row[1])
        if version != cmd.expected_version:
            raise StaleVersionError("La alerta cambió desde que se leyó; recargue.")
        if cmd.new_status not in ALLOWED_TRANSITIONS[old_status]:
            raise InvalidTransitionError(
                f"Transición no permitida: {old_status.value} -> {cmd.new_status.value}."
            )
        cur = conn.execute(
            "UPDATE alerts SET status = ?, version = version + 1, updated_ms = ? "
            "WHERE id = ? AND version = ?",
            (cmd.new_status.value, now_ms, cmd.alert_id, cmd.expected_version),
        )
        if cur.rowcount != 1:
            raise StaleVersionError("La alerta cambió desde que se leyó; recargue.")
        conn.execute(
            "INSERT INTO alert_audit (alert_id, time_ms, old_status, new_status, actor_sid, "
            "actor_name, actor_pid, actor_image, comment) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                cmd.alert_id,
                now_ms,
                old_status.value,
                cmd.new_status.value,
                cmd.actor.sid,
                cmd.actor.name,
                cmd.actor.pid,
                cmd.actor.image,
                cmd.comment,
            ),
        )
    return StatusChange(cmd.alert_id, old_status, cmd.new_status, version + 1)


def heartbeat(conn: sqlite3.Connection, cmd: Heartbeat, now_ms: int) -> str:
    """Upsert de ``service_state['last_seen']``."""
    value = cmd.now.astimezone(timezone.utc).isoformat()
    with write_transaction(conn):
        conn.execute(
            "INSERT INTO service_state (key, value, updated_ms) VALUES ('last_seen', ?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_ms = excluded.updated_ms",
            (value, now_ms),
        )
    return value


def set_service_state(conn: sqlite3.Connection, cmd: SetServiceState, now_ms: int) -> str:
    """Upsert de una clave permitida de ``service_state`` (parámetros enlazados)."""
    with write_transaction(conn):
        conn.execute(
            "INSERT INTO service_state (key, value, updated_ms) VALUES (?, ?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_ms = excluded.updated_ms",
            (cmd.key, cmd.value, now_ms),
        )
    return cmd.value


def execute_command(
    conn: sqlite3.Connection,
    cmd: Any,
    *,
    retention: RetentionConfig,
    max_db_mb: int,
    now_ms: int,
    log: Callable[..., None] | None = None,
) -> Any:
    """Despacha un comando conocido; cualquier otro tipo es un error de programación."""
    if isinstance(cmd, SetAlertStatus):
        return set_alert_status(conn, cmd, now_ms)
    if isinstance(cmd, Heartbeat):
        return heartbeat(conn, cmd, now_ms)
    if isinstance(cmd, RunRetention):
        report: RetentionReport = run_retention(
            conn, retention, max_db_mb, cmd.now, budget_seconds=cmd.budget_seconds, log=log
        )
        return report
    if isinstance(cmd, SetServiceState):
        return set_service_state(conn, cmd, now_ms)
    raise StorageError(f"Comando desconocido: {type(cmd).__name__}.")


__all__ = [
    "ALLOWED_TRANSITIONS",
    "SERVICE_STATE_KEYS",
    "Actor",
    "Heartbeat",
    "RunRetention",
    "SetAlertStatus",
    "SetServiceState",
    "StatusChange",
    "execute_command",
    "heartbeat",
    "set_alert_status",
    "set_service_state",
]
