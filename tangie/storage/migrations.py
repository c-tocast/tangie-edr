"""Migraciones del esquema SQLite (versionadas con ``PRAGMA user_version``)."""

from __future__ import annotations

import logging
import sqlite3

from tangie.storage.errors import StorageError

_log = logging.getLogger("tangie.storage")

MIN_SQLITE_VERSION = (3, 37, 0)  # tablas STRICT

_V1 = """
CREATE TABLE events (
    id INTEGER PRIMARY KEY,
    event_uid TEXT NOT NULL UNIQUE,
    source TEXT NOT NULL,
    channel TEXT,
    record_id INTEGER,
    time_ms INTEGER NOT NULL,
    received_ms INTEGER NOT NULL,
    category TEXT NOT NULL,
    severity INTEGER NOT NULL CHECK (severity BETWEEN 0 AND 4),
    title TEXT NOT NULL,
    details_json TEXT NOT NULL
) STRICT;
-- No unico: EventRecordID se reinicia al borrar/recrear un registro (la deduplicacion es
-- solo por event_uid); el indice permite detectar la reutilizacion.
CREATE INDEX ix_events_channel_record ON events (channel, record_id)
    WHERE record_id IS NOT NULL;
-- time_ms es la hora que declara el origen (solo para mostrar); ordenacion, retencion y
-- ventanas usan received_ms, que fija el escritor.
CREATE INDEX ix_events_received ON events (received_ms);
CREATE INDEX ix_events_sev_received ON events (severity, received_ms);
CREATE INDEX ix_events_cat_sev_received ON events (category, severity, received_ms);

CREATE TABLE alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    category TEXT NOT NULL,
    severity INTEGER NOT NULL CHECK (severity BETWEEN 0 AND 4),
    mitre_tactic TEXT NOT NULL DEFAULT '',
    mitre_technique TEXT NOT NULL DEFAULT '',
    recommendation TEXT NOT NULL DEFAULT '',
    group_key_hash TEXT NOT NULL,
    event_uid TEXT REFERENCES events (event_uid) ON DELETE SET NULL,
    evidence_json TEXT NOT NULL,
    evidence_last_json TEXT NOT NULL,
    is_tamper INTEGER NOT NULL DEFAULT 0 CHECK (is_tamper IN (0, 1)),
    status TEXT NOT NULL DEFAULT 'nueva'
        CHECK (status IN ('nueva', 'revisada', 'resuelta', 'falso_positivo')),
    version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
    count INTEGER NOT NULL DEFAULT 1 CHECK (count >= 1),
    first_seen_ms INTEGER NOT NULL,  -- hora declarada (acotada): solo para mostrar
    last_seen_ms INTEGER NOT NULL,   -- hora declarada (acotada): solo para mostrar
    updated_ms INTEGER NOT NULL,
    created_ms INTEGER NOT NULL,     -- hora de ingesta (reloj del escritor)
    last_ingest_ms INTEGER NOT NULL  -- hora de la ultima ingesta (reloj del escritor)
) STRICT;
CREATE INDEX ix_alerts_status_ingest ON alerts (status, last_ingest_ms);
CREATE INDEX ix_alerts_cat_sev_ingest ON alerts (category, severity, last_ingest_ms);
CREATE INDEX ix_alerts_rule_group_status ON alerts (rule_id, group_key_hash, status);
CREATE INDEX ix_alerts_last_ingest ON alerts (last_ingest_ms);
CREATE INDEX ix_alerts_event_uid ON alerts (event_uid) WHERE event_uid IS NOT NULL;

CREATE TABLE alert_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER NOT NULL,
    time_ms INTEGER NOT NULL,
    old_status TEXT NOT NULL
        CHECK (old_status IN ('nueva', 'revisada', 'resuelta', 'falso_positivo')),
    new_status TEXT NOT NULL
        CHECK (new_status IN ('nueva', 'revisada', 'resuelta', 'falso_positivo')),
    actor_sid TEXT,
    actor_name TEXT,
    actor_pid INTEGER,
    actor_image TEXT,
    comment TEXT
) STRICT;
CREATE INDEX ix_alert_audit_alert ON alert_audit (alert_id, id);
CREATE TRIGGER trg_alert_audit_no_update BEFORE UPDATE ON alert_audit
BEGIN
    SELECT RAISE(ABORT, 'alert_audit es de solo anexado: UPDATE no permitido');
END;
CREATE TRIGGER trg_alert_audit_no_delete BEFORE DELETE ON alert_audit
BEGIN
    SELECT RAISE(ABORT, 'alert_audit es de solo anexado: DELETE no permitido');
END;
CREATE TRIGGER trg_alert_audit_no_replace BEFORE INSERT ON alert_audit
WHEN NEW.id IS NOT NULL AND EXISTS (SELECT 1 FROM alert_audit WHERE id = NEW.id)
BEGIN
    SELECT RAISE(ABORT, 'alert_audit es de solo anexado: REPLACE no permitido');
END;

CREATE TABLE devices (
    ip TEXT PRIMARY KEY,
    mac TEXT NOT NULL,
    hostname TEXT,
    first_seen_ms INTEGER NOT NULL,
    last_seen_ms INTEGER NOT NULL
) STRICT;
CREATE INDEX ix_devices_last_seen ON devices (last_seen_ms);

CREATE TABLE persistence_items (
    kind TEXT NOT NULL
        CHECK (kind IN ('run_key', 'service', 'scheduled_task', 'startup_folder',
                        'wmi_subscription')),
    key TEXT NOT NULL,
    value_sha256 TEXT NOT NULL,
    data TEXT NOT NULL,
    first_seen_ms INTEGER NOT NULL,
    last_seen_ms INTEGER NOT NULL,
    PRIMARY KEY (kind, key)
) STRICT;
CREATE INDEX ix_persistence_last_seen ON persistence_items (last_seen_ms);

CREATE TABLE bookmarks (
    channel TEXT PRIMARY KEY,
    bookmark_xml TEXT NOT NULL,
    updated_ms INTEGER NOT NULL
) STRICT;

CREATE TABLE service_state (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_ms INTEGER NOT NULL
) STRICT;
"""

MIGRATIONS: tuple[tuple[int, str], ...] = ((1, _V1),)

LATEST_VERSION = MIGRATIONS[-1][0]


def _check_migration_table() -> None:
    expected = 1
    for version, _sql in MIGRATIONS:
        if version != expected:
            raise StorageError("La tabla de migraciones no es contigua.")
        expected += 1


_check_migration_table()


def split_statements(script: str) -> list[str]:
    """Divide un guion SQL en sentencias completas (respeta ``CREATE TRIGGER ... END``)."""
    out: list[str] = []
    buf = ""
    for piece in script.split(";"):
        buf += piece + ";"
        if sqlite3.complete_statement(buf):
            if buf.strip(" \n\r\t;"):
                out.append(buf.strip())
            buf = ""
    if buf.strip(" \n\r\t;"):
        raise StorageError("Guion de migración incompleto.")
    return out


def current_version(conn: sqlite3.Connection) -> int:
    """Versión de esquema (``PRAGMA user_version``) de la base."""
    row = conn.execute("PRAGMA user_version").fetchone()
    return int(row[0])


def migrate(conn: sqlite3.Connection) -> int:
    """Aplica las migraciones pendientes y devuelve la versión final.

    Cada migración se ejecuta en una sola transacción (``BEGIN IMMEDIATE``). Se
    rechaza una base cuya versión sea mayor que la conocida (se ha ejecutado una
    versión más nueva de la aplicación) sin tocarla.
    """
    if sqlite3.sqlite_version_info < MIN_SQLITE_VERSION:
        raise StorageError(
            f"Se requiere SQLite {'.'.join(map(str, MIN_SQLITE_VERSION))} o superior "
            f"(instalado {sqlite3.sqlite_version})."
        )
    if conn.in_transaction:
        raise StorageError("migrate requiere una conexión sin transacción abierta.")
    version = current_version(conn)
    if version > LATEST_VERSION:
        raise StorageError(
            f"La base de datos tiene el esquema v{version}, más nuevo que el soportado "
            f"(v{LATEST_VERSION}); actualice Tangie-EDR."
        )
    for target, script in MIGRATIONS:
        if target <= version:
            continue
        statements = split_statements(script)
        conn.execute("BEGIN IMMEDIATE")
        try:
            if current_version(conn) != target - 1:
                raise StorageError("La versión del esquema cambió durante la migración.")
            for statement in statements:
                conn.execute(statement)
            conn.execute(f"PRAGMA user_version = {int(target)}")  # constante del código
            conn.execute("COMMIT")
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        _log.info("Esquema migrado a v%d.", target)
        version = target
    return version
