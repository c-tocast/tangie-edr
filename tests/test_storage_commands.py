"""Pruebas de tangie.storage.commands."""

import itertools
import sqlite3
from datetime import timedelta

import pytest

from storage_support import NOW, conn, count, env, make_alert  # noqa: F401
from tangie.common.config import RetentionConfig
from tangie.storage.commands import (
    ALLOWED_TRANSITIONS,
    Actor,
    Heartbeat,
    RunRetention,
    SetAlertStatus,
    execute_command,
    set_alert_status,
)
from tangie.storage.errors import (
    AlertNotFoundError,
    InvalidTransitionError,
    StaleVersionError,
    StorageError,
)
from tangie.storage.records import AlertStatus
from storage_support import put  # noqa: E402

ACTOR = Actor("S-1-5-21-1-2-3-1001", "usuario", 1234, "C:\\Windows\\x.exe")
ESTADOS = [s.value for s in AlertStatus]


def _alerta(conn, status: str = "nueva") -> int:
    put(conn, make_alert(), 0)
    aid = conn.execute("SELECT MAX(id) FROM alerts").fetchone()[0]
    conn.execute("UPDATE alerts SET status = ? WHERE id = ?", (status, aid))
    return aid


@pytest.mark.parametrize("viejo,nuevo", list(itertools.product(ESTADOS, ESTADOS)))
def test_matriz_de_transiciones(conn, viejo, nuevo) -> None:
    aid = _alerta(conn, viejo)
    cmd = SetAlertStatus(aid, nuevo, 1, ACTOR, "motivo")
    permitido = AlertStatus(nuevo) in ALLOWED_TRANSITIONS[AlertStatus(viejo)]
    if permitido:
        res = set_alert_status(conn, cmd, 5000)
        assert (res.old_status, res.new_status, res.version) == (viejo, nuevo, 2)
        assert conn.execute("SELECT status, version, updated_ms FROM alerts").fetchone() == (
            nuevo, 2, 5000,
        )
        assert conn.execute(
            "SELECT alert_id, time_ms, old_status, new_status, actor_sid, actor_name, "
            "actor_pid, actor_image, comment FROM alert_audit"
        ).fetchall() == [(aid, 5000, viejo, nuevo, ACTOR.sid, "usuario", 1234, ACTOR.image, "motivo")]
    else:
        with pytest.raises(InvalidTransitionError):
            set_alert_status(conn, cmd, 5000)
        assert conn.execute("SELECT status, version FROM alerts").fetchone() == (viejo, 1)
        assert count(conn, "alert_audit") == 0
    assert not conn.in_transaction


def test_tabla_de_transiciones_segun_especificacion() -> None:
    S = AlertStatus
    assert ALLOWED_TRANSITIONS == {
        S.NUEVA: {S.REVISADA, S.RESUELTA, S.FALSO_POSITIVO},
        S.REVISADA: {S.RESUELTA, S.FALSO_POSITIVO, S.NUEVA},
        S.RESUELTA: {S.NUEVA},
        S.FALSO_POSITIVO: {S.NUEVA},
    }


def test_version_desactualizada(conn) -> None:
    aid = _alerta(conn)
    set_alert_status(conn, SetAlertStatus(aid, "revisada", 1, ACTOR), 1)
    with pytest.raises(StaleVersionError):
        set_alert_status(conn, SetAlertStatus(aid, "resuelta", 1, ACTOR), 2)  # versión vieja
    assert conn.execute("SELECT status, version FROM alerts").fetchone() == ("revisada", 2)
    assert count(conn, "alert_audit") == 1
    set_alert_status(conn, SetAlertStatus(aid, "resuelta", 2, ACTOR), 3)
    assert count(conn, "alert_audit") == 2


def test_version_desactualizada_se_comprueba_antes_que_la_transicion(conn) -> None:
    aid = _alerta(conn)
    with pytest.raises(StaleVersionError):
        set_alert_status(conn, SetAlertStatus(aid, "nueva", 7, ACTOR), 1)


def test_alerta_inexistente(conn) -> None:
    with pytest.raises(AlertNotFoundError):
        set_alert_status(conn, SetAlertStatus(42, "revisada", 1, ACTOR), 1)


def test_fusion_de_alerta_incrementa_la_version(conn) -> None:
    put(conn, make_alert(first=NOW), 300_000)
    put(conn, make_alert(first=NOW + timedelta(seconds=5)), 300_000)
    assert conn.execute("SELECT count, version FROM alerts").fetchone() == (2, 2)
    with pytest.raises(StaleVersionError):  # la persona leyó la versión 1 antes de la fusión
        set_alert_status(conn, SetAlertStatus(1, "revisada", 1, ACTOR), 3)
    assert conn.execute("SELECT status FROM alerts").fetchone() == ("nueva",)
    set_alert_status(conn, SetAlertStatus(1, "revisada", 2, ACTOR), 3)


def test_auditoria_y_cambio_son_atomicos(conn) -> None:
    aid = _alerta(conn)
    conn.execute("DROP TRIGGER trg_alert_audit_no_update")  # no afecta a INSERT
    conn.execute("CREATE TRIGGER falla BEFORE INSERT ON alert_audit BEGIN SELECT RAISE(ABORT, 'x'); END")
    with pytest.raises(sqlite3.IntegrityError):
        set_alert_status(conn, SetAlertStatus(aid, "revisada", 1, ACTOR), 1)
    assert conn.execute("SELECT status, version FROM alerts").fetchone() == ("nueva", 1)
    assert not conn.in_transaction


def test_auditoria_bloquea_update_y_delete(conn) -> None:
    aid = _alerta(conn)
    set_alert_status(conn, SetAlertStatus(aid, "revisada", 1, ACTOR), 1)
    with pytest.raises(sqlite3.IntegrityError, match="solo anexado"):
        conn.execute("UPDATE alert_audit SET new_status = 'nueva'")
    with pytest.raises(sqlite3.IntegrityError, match="solo anexado"):
        conn.execute("DELETE FROM alert_audit WHERE alert_id = ?", (aid,))
    with pytest.raises(sqlite3.IntegrityError, match="solo anexado"):
        conn.execute("INSERT OR REPLACE INTO alert_audit (id, alert_id, time_ms, old_status, "
                     "new_status) VALUES (1, 1, 0, 'nueva', 'nueva')")
    assert count(conn, "alert_audit") == 1


def test_inyeccion_en_comentario_y_actor(conn) -> None:
    aid = _alerta(conn)
    sucio = "x'); DROP TABLE alerts;--\x00\x1b[31m\ud800 " + "A" * 5000
    actor = Actor("S-1-5-21", sucio, 7, sucio)
    set_alert_status(conn, SetAlertStatus(aid, "revisada", 1, actor, sucio), 1)
    comment, name, image = conn.execute(
        "SELECT comment, actor_name, actor_image FROM alert_audit"
    ).fetchone()
    assert len(comment) <= 1024 and "\x00" not in comment and "\x1b" not in comment
    assert comment.startswith("x'); DROP TABLE alerts;--")
    assert len(name) <= 256 and len(image) <= 32767
    assert count(conn, "alerts") == 1


# --------------------------------------------------------------- validación
def test_validacion_de_actor() -> None:
    for kwargs in (
        dict(sid="", name="n", pid=1, image="i"),
        dict(sid="s", name="n", pid=-1, image="i"),
        dict(sid="s", name="n", pid=True, image="i"),
        dict(sid="s", name="n", pid="1", image="i"),
        dict(sid=b"s", name="n", pid=1, image="i"),
        dict(sid="s", name=None, pid=1, image="i"),
    ):
        with pytest.raises(ValueError):
            Actor(**kwargs)
    a = Actor("s" * 1000, "n" * 1000, 0, "i" * 40000)
    assert len(a.sid) == 256 and len(a.name) == 256 and len(a.image) == 32767


def test_validacion_de_set_alert_status() -> None:
    for kwargs in (
        dict(alert_id=0, new_status="revisada", expected_version=1, actor=ACTOR),
        dict(alert_id=True, new_status="revisada", expected_version=1, actor=ACTOR),
        dict(alert_id=1, new_status="revisada", expected_version=0, actor=ACTOR),
        dict(alert_id=1, new_status="nope", expected_version=1, actor=ACTOR),
        dict(alert_id=1, new_status=3, expected_version=1, actor=ACTOR),
        dict(alert_id=1, new_status="revisada", expected_version=1, actor="yo"),
        dict(alert_id=1, new_status="revisada", expected_version=1, actor=ACTOR, comment=5),
    ):
        with pytest.raises(ValueError):
            SetAlertStatus(**kwargs)
    c = SetAlertStatus(1, "revisada", 1, ACTOR, "  ")
    assert c.comment is None and c.new_status is AlertStatus.REVISADA


def test_validacion_de_fechas_de_comandos() -> None:
    with pytest.raises(ValueError):
        Heartbeat(NOW.replace(tzinfo=None))
    with pytest.raises(ValueError):
        RunRetention("hoy")


# -------------------------------------------------------- despacho general
def test_execute_command_heartbeat_y_retencion(conn) -> None:
    cfg = RetentionConfig()
    r = execute_command(conn, Heartbeat(NOW), retention=cfg, max_db_mb=50, now_ms=99)
    assert r == NOW.isoformat()
    assert conn.execute(
        "SELECT key, value, updated_ms FROM service_state WHERE key = 'last_seen'"
    ).fetchall() == [
        ("last_seen", NOW.isoformat(), 99)
    ]
    rep = execute_command(conn, RunRetention(NOW), retention=cfg, max_db_mb=50, now_ms=1)
    assert rep.purge.events == 0 and not rep.size.triggered
    with pytest.raises(StorageError):
        execute_command(conn, object(), retention=cfg, max_db_mb=50, now_ms=1)
