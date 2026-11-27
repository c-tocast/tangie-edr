"""Apertura segura de la base SQLite (escritura y solo lectura).

La conexión de escritura la posee un único hilo (``check_same_thread=True``);
cada hilo lector abre su propia conexión de solo lectura.
"""

from __future__ import annotations

import logging
import os
import pathlib
import sqlite3
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone

from tangie.common import acl
from tangie.storage.errors import (  # noqa: F401  (reexportadas)
    InvalidQueryError,
    StorageError,
)
from tangie.storage.migrations import migrate

_log = logging.getLogger("tangie.storage")

_BUSY_TIMEOUT_MS = 5000
_JOURNAL_SIZE_LIMIT = 67108864
_PAGE_SIZE = 4096
DEFAULT_QUERY_SECONDS = 2.0
_PROGRESS_OPS = 1000
_LIKE_PATTERN_LIMIT = 512
_REASON_MAX = 300
MAX_CORRUPT_COPIES = 3
CLEAN_KEY = "clean_shutdown"
_AUDIT_TRIGGERS = frozenset(
    {"trg_alert_audit_no_update", "trg_alert_audit_no_delete", "trg_alert_audit_no_replace"}
)


@dataclass(frozen=True)
class OpenReport:
    """Resultado de abrir la base de escritura."""

    recreated: bool
    reason: str | None
    quarantine_path: str | None
    schema_version: int


def _connect(db_path: str, mode: str) -> sqlite3.Connection:
    if mode not in ("rwc", "ro"):
        raise StorageError("Modo de apertura no válido.")
    uri = pathlib.Path(db_path).as_uri() + "?mode=" + mode
    try:
        return sqlite3.connect(
            uri,
            uri=True,
            isolation_level=None,
            check_same_thread=True,
            detect_types=0,
            timeout=_BUSY_TIMEOUT_MS / 1000,
        )
    except sqlite3.Error as exc:
        raise StorageError(f"No se pudo abrir la base de datos ({type(exc).__name__}).") from exc


def _harden(conn: sqlite3.Connection) -> None:
    """Desactiva extensiones y activa el modo defensivo de SQLite."""
    toggle = getattr(conn, "enable_load_extension", None)
    if toggle is not None:
        toggle(False)
    setconfig = getattr(conn, "setconfig", None)
    defensive = getattr(sqlite3, "SQLITE_DBCONFIG_DEFENSIVE", None)
    if setconfig is None or defensive is None:
        raise StorageError("SQLite no ofrece el modo defensivo (SQLITE_DBCONFIG_DEFENSIVE).")
    setconfig(defensive, True)
    conn.execute("PRAGMA temp_store = MEMORY")


def verify_schema(conn: sqlite3.Connection) -> None:
    """Comprueba que los tres disparadores de solo anexado de ``alert_audit`` existen."""
    rows = conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'alert_audit'"
    ).fetchall()
    if not _AUDIT_TRIGGERS <= {r[0] for r in rows}:
        raise StorageError("Esquema alterado: faltan los disparadores de alert_audit.")


def _was_clean_shutdown(conn: sqlite3.Connection) -> bool:
    """True solo si la marca ``clean_shutdown`` existe y vale 1 (falta => no limpio)."""
    has_table = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'service_state'"
    ).fetchone()
    if has_table is None:
        return False
    row = conn.execute(
        "SELECT value FROM service_state WHERE key = ?", (CLEAN_KEY,)
    ).fetchone()
    return row is not None and row[0] == "1"


def write_clean_shutdown(conn: sqlite3.Connection, clean: bool) -> None:
    """Anota ``clean_shutdown`` (1 al cerrar bien, 0 nada más abrir)."""
    with write_transaction(conn):
        conn.execute(
            "INSERT INTO service_state (key, value, updated_ms) VALUES (?, ?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value, "
            "updated_ms = excluded.updated_ms",
            (CLEAN_KEY, "1" if clean else "0", int(time.time() * 1000)),
        )


def _pragma_value(conn: sqlite3.Connection, statement: str) -> object:
    row = conn.execute(statement).fetchone()
    return None if row is None else row[0]


def _configure_write(conn: sqlite3.Connection, max_db_mb: int) -> None:
    _harden(conn)
    # auto_vacuum y page_size solo surten efecto antes de crear la primera tabla.
    conn.execute("PRAGMA page_size = 4096")
    conn.execute("PRAGMA auto_vacuum = INCREMENTAL")
    mode = _pragma_value(conn, "PRAGMA journal_mode = WAL")
    if str(mode).lower() != "wal":
        raise StorageError("No se pudo activar el modo WAL.")
    conn.execute("PRAGMA synchronous = FULL")
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA trusted_schema = OFF")
    conn.execute("PRAGMA cell_size_check = ON")
    conn.execute(f"PRAGMA busy_timeout = {_BUSY_TIMEOUT_MS}")
    conn.execute(f"PRAGMA journal_size_limit = {_JOURNAL_SIZE_LIMIT}")
    page_size = int(_pragma_value(conn, "PRAGMA page_size") or _PAGE_SIZE)
    max_pages = max(1, (max_db_mb * 1024 * 1024) // page_size)
    conn.execute(f"PRAGMA max_page_count = {max_pages}")
    if _pragma_value(conn, "PRAGMA foreign_keys") != 1:
        raise StorageError("No se pudo activar foreign_keys.")
    if _pragma_value(conn, "PRAGMA trusted_schema") != 0:
        raise StorageError("No se pudo desactivar trusted_schema.")


def _integrity_problem(conn: sqlite3.Connection) -> str | None:
    """``None`` si ``PRAGMA quick_check`` pasa; si no, un resumen del problema."""
    rows = conn.execute("PRAGMA quick_check").fetchall()
    if len(rows) == 1 and rows[0][0] == "ok":
        return None
    return "; ".join(str(r[0]) for r in rows[:3])[:_REASON_MAX]


def _sidecars(db_path: str) -> tuple[str, str, str]:
    return db_path, db_path + "-wal", db_path + "-shm"


def _verify_existing_files(db_path: str) -> None:
    for path in _sidecars(db_path):
        if os.path.lexists(path):
            acl.verify_private_path(path)


def _count_corrupt_copies(db_path: str) -> int:
    prefix = os.path.basename(db_path) + ".corrupt-"
    try:
        return sum(1 for n in os.listdir(os.path.dirname(db_path)) if n.startswith(prefix))
    except OSError as exc:
        raise StorageError(f"No se pudo listar el directorio de datos ({type(exc).__name__}).") from exc


def _quarantine_files(db_path: str) -> str:
    """Renombra la base y sus ficheros auxiliares a ``*.corrupt-<UTC>``. Nunca borra."""
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    moved: list[tuple[str, str]] = []
    main_target = ""
    try:
        # -shm y -wal primero: un WAL antiguo junto a una base nueva se reproduciría sobre ella.
        for src in reversed(_sidecars(db_path)):
            if not os.path.lexists(src):
                continue
            n = 0
            while True:
                suffix = f".corrupt-{stamp}" + (f"-{n}" if n else "")
                dst = src + suffix
                if not os.path.lexists(dst):
                    break
                n += 1
            os.rename(src, dst)  # falla si el destino existe (no sobrescribe)
            moved.append((src, dst))
            if src == db_path:
                main_target = dst
    except OSError as exc:
        for src, dst in reversed(moved):
            try:
                os.rename(dst, src)
            except OSError:
                _log.error("No se pudo revertir el renombrado de %s.", dst)
        raise StorageError(
            f"No se pudo poner en cuarentena la base dañada ({type(exc).__name__})."
        ) from exc
    return main_target


def open_write_connection(
    db_path: str, root: str, *, max_db_mb: int
) -> tuple[sqlite3.Connection, OpenReport]:
    """Abre (o crea) la base de escritura verificando la ruta, y migra el esquema.

    Si la base está dañada se renombra (sin borrarla) a ``<db>.corrupt-<UTC>`` y
    se crea una nueva; ``OpenReport.recreated`` lo indica para que el servicio
    genere una alerta crítica.
    """
    if type(max_db_mb) is not int or max_db_mb < 1:
        raise StorageError("max_db_mb debe ser un entero positivo.")
    db_path = os.path.abspath(db_path)
    acl.verify_secure_chain(os.path.dirname(db_path), root)
    acl.verify_private_path(os.path.dirname(db_path))

    reason: str | None = None
    quarantined: str | None = None
    conn: sqlite3.Connection | None = None
    for attempt in (1, 2):
        _verify_existing_files(db_path)
        problem: str | None
        conn = _connect(db_path, "rwc")
        try:
            _configure_write(conn, max_db_mb)
            # quick_check puede tardar con bases grandes: solo si el cierre anterior no fue limpio.
            problem = None if _was_clean_shutdown(conn) else _integrity_problem(conn)
        except sqlite3.OperationalError as exc:
            conn.close()
            raise StorageError(
                f"No se pudo abrir la base de datos ({type(exc).__name__}: {exc})."
            ) from exc
        except sqlite3.DatabaseError as exc:
            problem = f"{type(exc).__name__}: {exc}"[:_REASON_MAX]
        except BaseException:
            conn.close()
            raise
        if problem is None:
            break
        conn.close()
        conn = None
        if attempt == 2:
            raise StorageError("La base de datos recreada tampoco supera la verificación.")
        if _count_corrupt_copies(db_path) >= MAX_CORRUPT_COPIES:
            raise StorageError(
                "Ya hay demasiadas copias dañadas de la base de datos; no se recrea (falla cerrado)."
            )
        _log.critical("Base de datos dañada (%s); se pone en cuarentena y se recrea.", problem)
        quarantined = _quarantine_files(db_path)
        reason = problem
    assert conn is not None
    try:
        version = migrate(conn)
        verify_schema(conn)
        write_clean_shutdown(conn, False)
        _verify_existing_files(db_path)
    except BaseException:
        conn.close()
        raise
    return conn, OpenReport(
        recreated=quarantined is not None,
        reason=reason,
        quarantine_path=quarantined,
        schema_version=version,
    )


@contextmanager
def write_transaction(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    """``BEGIN IMMEDIATE`` ... ``COMMIT`` (``ROLLBACK`` ante cualquier excepción)."""
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield conn
        conn.execute("COMMIT")
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise


def open_read_connection(db_path: str, root: str) -> sqlite3.Connection:
    """Abre una conexión de solo lectura (una por hilo lector)."""
    db_path = os.path.abspath(db_path)
    acl.verify_secure_chain(os.path.dirname(db_path), root)
    acl.verify_private_path(os.path.dirname(db_path))
    acl.verify_private_path(db_path)
    for sidecar in _sidecars(db_path)[1:]:
        if os.path.lexists(sidecar):
            acl.verify_private_path(sidecar)
    conn = _connect(db_path, "ro")
    try:
        _harden(conn)
        conn.execute("PRAGMA query_only = 1")
        conn.execute("PRAGMA trusted_schema = OFF")
        conn.execute("PRAGMA cell_size_check = ON")
        conn.execute(f"PRAGMA busy_timeout = {_BUSY_TIMEOUT_MS}")
        conn.setlimit(sqlite3.SQLITE_LIMIT_LIKE_PATTERN_LENGTH, _LIKE_PATTERN_LIMIT)
        if _pragma_value(conn, "PRAGMA query_only") != 1:
            raise StorageError("No se pudo activar query_only.")
        verify_schema(conn)
    except sqlite3.Error as exc:
        conn.close()
        raise StorageError(f"No se pudo configurar la conexión ({type(exc).__name__}).") from exc
    except BaseException:
        conn.close()
        raise
    return conn


class _Budget:
    __slots__ = ("deadline", "fired")

    def __init__(self, seconds: float) -> None:
        self.deadline = time.monotonic() + seconds
        self.fired = False

    def __call__(self) -> int:
        if not self.fired and time.monotonic() > self.deadline:
            self.fired = True
            return 1  # aborta la consulta en curso
        return 0


@contextmanager
def query_budget(
    conn: sqlite3.Connection, seconds: float = DEFAULT_QUERY_SECONDS
) -> Iterator[None]:
    """Limita el tiempo de las consultas del bloque; al excederlo lanza ``StorageError``."""
    if isinstance(seconds, bool) or not isinstance(seconds, (int, float)) or not 0 < seconds <= 600:
        raise InvalidQueryError("El presupuesto de tiempo debe estar entre 0 y 600 segundos.")
    budget = _Budget(float(seconds))
    conn.set_progress_handler(budget, _PROGRESS_OPS)
    try:
        yield
    except sqlite3.Error as exc:
        if budget.fired:
            raise StorageError("consulta excedió el tiempo") from exc
        raise
    finally:
        conn.set_progress_handler(None, 0)

