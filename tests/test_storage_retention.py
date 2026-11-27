"""Pruebas de tangie.storage.retention."""

import math
import sqlite3
import time
from datetime import datetime, timedelta, timezone

import pytest

from storage_support import (  # noqa: F401
    NOW,
    conn,
    count,
    days_ago,
    env,
    make_alert,
    make_event,
)
from tangie.common.config import RetentionConfig
from tangie.common.models import Category, Severity
from tangie.storage import db, retention
from tangie.storage.commands import Actor, SetAlertStatus, set_alert_status
from tangie.storage.db import StorageError
from tangie.storage.records import DeviceRecord, PersistenceRecord, to_ms
from storage_support import put  # noqa: E402

CFG = RetentionConfig(days=30, info_days=7, alerts_days=365)
ACTOR = Actor("S-1", "n", 1, "i")


def _ev(conn, **kw) -> str:
    rec = make_event(**kw)
    put(conn, rec, 0)
    return rec.event.event_id


def _titulos(conn) -> set[str]:
    return {r[0] for r in conn.execute("SELECT title FROM events")}


def test_nivel_info_por_antiguedad(conn) -> None:
    _ev(conn, title="info-viejo", when=days_ago(8))
    _ev(conn, title="info-nuevo", when=days_ago(6))
    _ev(conn, title="alto-8d", when=days_ago(8), severity=Severity.HIGH)
    rep = retention.purge(conn, CFG, NOW)
    assert (rep.info_events, rep.events, rep.alerts) == (1, 0, 0)
    assert _titulos(conn) == {"info-nuevo", "alto-8d"}


def test_nivel_general_por_antiguedad(conn) -> None:
    _ev(conn, title="bajo-31d", when=days_ago(31), severity=Severity.LOW)
    _ev(conn, title="alto-29d", when=days_ago(29), severity=Severity.HIGH)
    _ev(conn, title="critico-40d", when=days_ago(40), severity=Severity.CRITICAL)
    rep = retention.purge(conn, CFG, NOW)
    assert rep.events == 2
    assert _titulos(conn) == {"alto-29d"}


def test_alertas_cerradas_por_antiguedad(conn) -> None:
    for i, estado in enumerate(("resuelta", "falso_positivo", "resuelta", "nueva", "revisada")):
        put(conn, make_alert(rule_id=f"TG-PRO-00{i}"), 0)
    ids = [r[0] for r in conn.execute("SELECT id FROM alerts ORDER BY id")]
    viejo, reciente = int(days_ago(366).timestamp() * 1000), int(days_ago(364).timestamp() * 1000)
    updates = [
        ("resuelta", viejo), ("falso_positivo", viejo), ("resuelta", reciente),
        ("nueva", viejo), ("revisada", viejo),
    ]
    for aid, (st, upd) in zip(ids, updates):
        conn.execute("UPDATE alerts SET status = ?, updated_ms = ? WHERE id = ?", (st, upd, aid))
    rep = retention.purge(conn, CFG, NOW)
    assert rep.alerts == 2
    assert [r[0] for r in conn.execute("SELECT id FROM alerts ORDER BY id")] == ids[2:]


def test_alertas_abiertas_y_sus_eventos_se_conservan(conn) -> None:
    abierto = _ev(conn, title="ref-abierta", when=days_ago(400), severity=Severity.HIGH)
    revisada = _ev(conn, title="ref-revisada", when=days_ago(400))
    cerrada = _ev(conn, title="ref-cerrada", when=days_ago(400), severity=Severity.HIGH)
    _ev(conn, title="sin-ref", when=days_ago(400))
    put(conn, make_alert(rule_id="TG-PRO-001", event_id=abierto), 0)
    put(conn, make_alert(rule_id="TG-PRO-002", event_id=revisada), 0)
    put(conn, make_alert(rule_id="TG-PRO-003", event_id=cerrada), 0)
    conn.execute("UPDATE alerts SET status = 'revisada' WHERE rule_id = 'TG-PRO-002'")
    conn.execute(
        "UPDATE alerts SET status = 'resuelta', updated_ms = ? WHERE rule_id = 'TG-PRO-003'",
        (int(days_ago(1).timestamp() * 1000),),
    )
    retention.purge(conn, CFG, NOW)
    assert _titulos(conn) == {"ref-abierta", "ref-revisada"}
    assert count(conn, "alerts") == 3
    # la alerta cerrada (reciente) conserva su fila y su enlace pasa a NULL al borrar el evento
    assert conn.execute(
        "SELECT event_uid FROM alerts WHERE rule_id = 'TG-PRO-003'"
    ).fetchone() == (None,)


def test_alertas_de_manipulacion_protegen_sus_eventos(conn) -> None:
    ev = _ev(conn, title="ref-tamper", when=days_ago(400), severity=Severity.HIGH)
    put(conn, make_alert(event_id=ev, is_tamper=True), 0)
    conn.execute("UPDATE alerts SET status = 'resuelta', updated_ms = ?",
                 (int(days_ago(10).timestamp() * 1000),))
    retention.purge(conn, CFG, NOW)
    assert _titulos(conn) == {"ref-tamper"} and count(conn, "alerts") == 1
    # cerrada Y más antigua que alerts_days: se borra la alerta; luego el evento ya no está protegido
    conn.execute("UPDATE alerts SET updated_ms = ?", (int(days_ago(400).timestamp() * 1000),))
    retention.purge(conn, CFG, NOW)
    assert count(conn, "alerts") == 0
    retention.purge(conn, CFG, NOW)
    assert count(conn, "events") == 0


def test_la_auditoria_nunca_se_borra(conn) -> None:
    put(conn, make_alert(), 0)
    set_alert_status(conn, SetAlertStatus(1, "resuelta", 1, ACTOR), 1)
    conn.execute("UPDATE alerts SET updated_ms = 0")
    rep = retention.purge(conn, CFG, NOW)
    assert rep.alerts == 1 and count(conn, "alerts") == 0
    assert count(conn, "alert_audit") == 1


def test_borrado_por_trozos(conn) -> None:
    for i in range(25):
        _ev(conn, title=f"v{i}", when=days_ago(9))
    _ev(conn, title="nuevo", when=days_ago(1))
    transacciones = []
    real = retention.write_transaction

    def contar(c):
        transacciones.append(1)
        return real(c)

    retention.write_transaction = contar
    try:
        rep = retention.purge(conn, CFG, NOW, chunk=10)
    finally:
        retention.write_transaction = real
    assert rep.info_events == 25 and rep.chunks >= 3
    assert len(transacciones) >= 3 + 2  # 3 trozos de Info + las pasadas vacías del resto
    assert _titulos(conn) == {"nuevo"}


def test_purge_valida_parametros(conn) -> None:
    for chunk in (0, -1, True, 10**7, "5"):
        with pytest.raises(StorageError):
            retention.purge(conn, CFG, NOW, chunk=chunk)
    with pytest.raises(StorageError):
        retention.purge(conn, CFG, NOW.replace(tzinfo=None))


# ------------------------------------------------------------- tamaño
def _llenar(conn, n: int, *, severity=Severity.INFO, prefijo="r", base_dias=5) -> list[str]:
    ids = []
    relleno = {f"k{j}": "x" * 3000 for j in range(4)}
    with db.write_transaction(conn):
        for i in range(n):
            ids.append(
                _ev(conn, title=f"{prefijo}{i}", details=relleno, severity=severity,
                    when=days_ago(base_dias) + timedelta(seconds=i))
            )
    return ids


def test_enforce_size_sin_superar_el_umbral_no_hace_nada(conn) -> None:
    _llenar(conn, 5)
    rep = retention.enforce_size(conn, 50)
    assert not rep.triggered and count(conn, "events") == 5


def test_enforce_size_borra_info_mas_antiguo_primero(conn) -> None:
    _llenar(conn, 60, prefijo="i")  # ~ 60 * 12 KB = 0.7 MB en un tope de 1 MB
    altos = _llenar(conn, 20, severity=Severity.HIGH, prefijo="h", base_dias=40)
    assert retention.used_bytes(conn) > 0.9 * 1024 * 1024
    rep = retention.enforce_size(conn, 1, chunk=7)
    assert rep.triggered and rep.deleted_info > 0
    assert rep.used_bytes_after <= 0.8 * 1024 * 1024 < rep.used_bytes_before
    assert rep.used_bytes_before > 0.9 * rep.cap_bytes
    restantes = _titulos(conn)
    assert "i0" not in restantes  # el más antiguo se fue primero
    assert {f"h{i}" for i in range(20)} <= restantes  # Medium+ jamás se borra por tamaño
    assert not rep.pressure
    # después de reclamar espacio no quedan páginas libres
    assert conn.execute("PRAGMA freelist_count").fetchone()[0] == 0


def test_enforce_size_respeta_eventos_con_alerta(conn) -> None:
    ids = _llenar(conn, 80)
    put(conn, make_alert(event_id=ids[0]), 0)  # el más antiguo está referenciado
    put(conn, make_alert(rule_id="TG-PRO-002", event_id=ids[1]), 0)
    conn.execute("UPDATE alerts SET status = 'resuelta' WHERE rule_id = 'TG-PRO-002'")
    rep = retention.enforce_size(conn, 1, force=True)
    assert rep.triggered
    restantes = _titulos(conn)
    assert "r0" in restantes and "r1" in restantes  # referenciados por cualquier alerta
    assert count(conn, "alerts") == 2


def test_enforce_size_borra_info_y_luego_low_pero_nunca_medium(conn) -> None:
    _llenar(conn, 20, severity=Severity.INFO, prefijo="i")
    _llenar(conn, 40, severity=Severity.LOW, prefijo="l")
    _llenar(conn, 25, severity=Severity.MEDIUM, prefijo="m")
    rep = retention.enforce_size(conn, 1, force=True, chunk=5)
    assert rep.deleted_info == 20 and rep.deleted_other > 0
    sev = {r[0] for r in conn.execute("SELECT DISTINCT severity FROM events")}
    assert 0 not in sev and 2 in sev
    assert conn.execute("SELECT COUNT(*) FROM events WHERE severity = 2").fetchone()[0] == 25


def _llenar_hasta(conn, umbral: str, *, severity=Severity.HIGH, tope_mb: int = 1) -> int:
    """Añade eventos grandes hasta alcanzar el umbral ``soft``/``hard`` del tope."""
    soft, hard, _clear = retention.pressure_thresholds(tope_mb * 1024 * 1024)
    objetivo = {"soft": soft, "hard": hard}[umbral]
    relleno = {f"k{j}": "x" * 3000 for j in range(4)}
    n = 0
    while retention.used_bytes(conn) < objetivo:
        put(conn, make_event(title=f"h{n}", details=relleno, severity=severity,
                             when=NOW + timedelta(seconds=n)))
        n += 1
    return n


def _nivel(conn, mb=1):
    return retention.enforce_size(conn, mb, now=NOW)


def test_presion_nivel_1_entre_90_y_95(conn) -> None:
    _llenar_hasta(conn, "soft")
    rep = _nivel(conn)
    assert rep.triggered and rep.pressure and rep.pressure_level == 1
    assert rep.deleted_info == rep.deleted_other == 0
    assert conn.execute(
        "SELECT value FROM service_state WHERE key = 'storage_pressure'"
    ).fetchone() == (f"soft:{NOW.isoformat()}",)
    assert retention.storage_pressure_level(conn) == 1


def test_presion_nivel_2_desde_el_95(conn) -> None:
    n = _llenar_hasta(conn, "hard")
    rep = _nivel(conn)
    assert rep.pressure_level == 2 and rep.persisted
    assert count(conn, "events") == n
    assert retention.storage_pressure_level(conn) == 2
    full = retention.run_retention(conn, CFG, 1, NOW)
    assert full.purge.pressure and full.size.pressure_level == 2


def test_la_presion_baja_de_nivel_y_se_levanta_por_debajo_del_80(conn) -> None:
    _llenar_hasta(conn, "hard")
    assert _nivel(conn).pressure_level == 2
    conn.execute("DELETE FROM events WHERE id % 14 <> 0")  # ~7 % se queda: muy por debajo
    retention.reclaim_space(conn)
    assert _nivel(conn).pressure_level == 0
    assert not retention.storage_pressure_active(conn)


def test_histeresis_entre_80_y_90(conn) -> None:
    _llenar_hasta(conn, "hard")
    assert _nivel(conn).pressure_level == 2
    while retention.used_bytes(conn) > 0.40 * 1024 * 1024:
        conn.execute("DELETE FROM events WHERE id = (SELECT MIN(id) FROM events)")
        retention.reclaim_space(conn)
    rep = _nivel(conn)
    assert rep.pressure_level == 1  # baja a 1 pero no se levanta hasta el 80 %
    assert retention.storage_pressure_level(conn) == 1


def test_persistir_la_presion_tolera_disco_lleno(conn, monkeypatch) -> None:
    from contextlib import contextmanager

    @contextmanager
    def llena(c):
        raise sqlite3.OperationalError("database or disk is full")
        yield  # pragma: no cover

    monkeypatch.setattr(retention, "write_transaction", llena)
    assert retention.persist_pressure(conn, 2, NOW) is False
    monkeypatch.undo()
    assert retention.persist_pressure(conn, 2, NOW) is True


def test_enforce_size_registra_con_el_limitador(conn) -> None:
    _llenar(conn, 80, severity=Severity.INFO, prefijo="i")
    mensajes = []
    retention.enforce_size(conn, 1, force=True, log=lambda m, *a: mensajes.append(m % a))
    assert len(mensajes) == 1 and "Control de tamaño" in mensajes[0]


def test_la_presion_nunca_borra_alertas_ni_auditoria(conn) -> None:
    ids = _llenar(conn, 90, severity=Severity.HIGH, prefijo="h")
    put(conn, make_alert(event_id=ids[0]), 0)
    set_alert_status(conn, SetAlertStatus(1, "resuelta", 1, ACTOR), 1)
    retention.enforce_size(conn, 1, force=True)
    assert count(conn, "alerts") == 1 and count(conn, "alert_audit") == 1
    assert count(conn, "events") == 90


def test_enforce_size_termina_si_no_hay_nada_que_borrar(conn) -> None:
    ids = _llenar(conn, 10, severity=Severity.HIGH)
    for i, ev in enumerate(ids):
        put(conn, make_alert(rule_id=f"TG-PRO-00{i}", event_id=ev), 0)
    rep = retention.enforce_size(conn, 1, force=True)
    assert rep.triggered and rep.deleted_info == rep.deleted_other == 0
    assert count(conn, "events") == 10


def test_enforce_size_valida(conn) -> None:
    for bad in (0, True, 1.5):
        with pytest.raises(StorageError):
            retention.enforce_size(conn, bad)


def test_enforce_size_con_tope_de_paginas_pequeno(env) -> None:
    c, _ = db.open_write_connection(env.db_path, env.root, max_db_mb=1)
    with c:
        assert c.execute("PRAGMA max_page_count").fetchone()[0] == 256
        relleno = {f"k{j}": "x" * 3000 for j in range(4)}
        with pytest.raises(sqlite3.OperationalError) as info:
            for i in range(10_000):
                put(c, make_event(title=f"e{i}", details=relleno), 0)
        assert "full" in str(info.value)
        rep = retention.run_retention(c, CFG, 1, NOW, force_size=True)
        assert rep.size.triggered
        put(c, make_event(title="cabe"), 0)  # vuelve a haber espacio


def test_run_retention_combina_y_reclama(conn) -> None:
    for i in range(30):
        _ev(conn, title=f"v{i}", when=days_ago(9))
    rep = retention.run_retention(conn, CFG, 50, NOW)
    assert rep.purge.info_events == 30 and not rep.size.triggered
    assert conn.execute("PRAGMA freelist_count").fetchone()[0] == 0


# ----------------------------------------------- hora de recepción (SEC-02)
def _evento_recibido(conn, titulo: str, *, declarado, recibido, severity=Severity.INFO) -> None:
    """Escribe un evento cuya hora declarada y cuya hora de ingesta difieren."""
    put(conn, make_event(title=titulo, when=declarado, severity=severity), 0, to_ms(recibido))


def test_evento_con_fecha_antigua_declarada_no_se_purga_antes_de_tiempo(conn) -> None:
    antiguo = datetime(1970, 1, 2, tzinfo=timezone.utc)
    _evento_recibido(conn, "retro", declarado=antiguo, recibido=NOW)
    _evento_recibido(conn, "retro-high", declarado=antiguo, recibido=NOW, severity=Severity.HIGH)
    retention.purge(conn, CFG, NOW + timedelta(days=1))
    assert _titulos(conn) == {"retro", "retro-high"}
    retention.purge(conn, CFG, NOW + timedelta(days=9))  # ya pasó info_days desde la recepción
    assert _titulos(conn) == {"retro-high"}


def test_evento_con_fecha_futura_declarada_no_se_conserva_para_siempre(conn) -> None:
    futuro = datetime(9999, 1, 1, tzinfo=timezone.utc)
    _evento_recibido(conn, "futuro", declarado=futuro, recibido=days_ago(40), severity=Severity.HIGH)
    _evento_recibido(conn, "futuro-info", declarado=futuro, recibido=days_ago(8))
    retention.purge(conn, CFG, NOW)
    assert _titulos(conn) == set()


def test_el_tamano_usa_la_hora_de_recepcion(conn) -> None:
    futuro = datetime(9999, 1, 1, tzinfo=timezone.utc)
    relleno = {f"k{j}": "x" * 3000 for j in range(4)}
    with db.write_transaction(conn):
        # el más reciente por hora declarada es en realidad el más antiguo recibido
        put(conn, make_event(title="recibido-primero", when=futuro, details=relleno), 0,
            to_ms(days_ago(5)))
        for i in range(80):
            put(conn, make_event(title=f"r{i}", when=days_ago(30), details=relleno), 0,
                to_ms(days_ago(4) + timedelta(seconds=i)))
    retention.enforce_size(conn, 1, force=True)
    assert "recibido-primero" not in _titulos(conn)


# ------------------------------------------------- presupuesto de tiempo (SEC-05)
def test_purga_acotada_por_tiempo_devuelve_pendientes(conn) -> None:
    with db.write_transaction(conn):
        for i in range(40):
            put(conn, make_event(title=f"v{i}", when=days_ago(9)))
    deadline = retention.deadline_after(-1)  # el plazo ya venció: solo se hace un trozo
    rep = retention.purge(conn, CFG, NOW, chunk=5, deadline=deadline)
    assert rep.more_pending and rep.info_events == 5
    assert count(conn, "events") == 35
    for _ in range(10):  # ejecuciones sucesivas (acotadas) avanzan el trabajo
        rep = retention.purge(conn, CFG, NOW, chunk=5, deadline=retention.deadline_after(-1))
    assert count(conn, "events") == 0
    assert not retention.purge(conn, CFG, NOW).more_pending  # sin plazo termina todo


def test_run_retention_con_presupuesto_minimo(conn) -> None:
    with db.write_transaction(conn):
        for i in range(60):
            put(conn, make_event(title=f"v{i}", when=days_ago(9)))
    rep = retention.run_retention(conn, CFG, 50, NOW, chunk=10, budget_seconds=1e-9)
    assert rep.more_pending and 0 < rep.purge.info_events < 60
    rep = retention.run_retention(conn, CFG, 50, NOW, chunk=10, budget_seconds=60)
    assert not rep.more_pending and count(conn, "events") == 0


def test_checkpoint_solo_sin_pendientes_y_vacuum_acotado(conn, monkeypatch) -> None:
    sentencias: list[str] = []

    class Espia:
        def __init__(self, c):
            self._c = c

        def execute(self, sql, *a):
            sentencias.append(sql)
            return self._c.execute(sql, *a)

    retention.reclaim_space(Espia(conn), checkpoint=False)
    assert sentencias == ["PRAGMA incremental_vacuum(2048)"]
    sentencias.clear()
    retention.reclaim_space(Espia(conn))
    assert sentencias == ["PRAGMA incremental_vacuum(2048)", "PRAGMA wal_checkpoint(TRUNCATE)"]


def test_run_retention_pendiente_no_trunca_el_wal(conn, monkeypatch) -> None:
    visto = []
    real = retention.reclaim_space
    monkeypatch.setattr(
        retention, "reclaim_space", lambda c, checkpoint=True: (visto.append(checkpoint), real(c, checkpoint=checkpoint))
    )
    with db.write_transaction(conn):
        for i in range(30):
            put(conn, make_event(title=f"v{i}", when=days_ago(9)))
    retention.run_retention(conn, CFG, 50, NOW, chunk=5, budget_seconds=1e-9)
    assert visto == [False]
    retention.run_retention(conn, CFG, 50, NOW, chunk=5, budget_seconds=60)
    assert visto[-1] is True


def test_run_retention_valida_el_presupuesto_del_comando() -> None:
    from tangie.storage.commands import RunRetention

    for bad in (0, -1, True, "1", 61):
        with pytest.raises(ValueError):
            RunRetention(NOW, budget_seconds=bad)
    assert RunRetention(NOW).budget_seconds == 0.5


# ------------------------------------------------- dispositivos y persistencia (SEC-01)
def test_dispositivos_antiguos_se_purgan_por_dias(conn) -> None:
    with db.write_transaction(conn):
        put(conn, DeviceRecord("10.0.0.1", "aa:bb:cc:dd:ee:01", "viejo", days_ago(31)))
        put(conn, DeviceRecord("10.0.0.2", "aa:bb:cc:dd:ee:02", "nuevo", days_ago(29)))
    rep = retention.purge(conn, CFG, NOW)
    assert rep.devices == 1
    assert [r[0] for r in conn.execute("SELECT ip FROM devices")] == ["10.0.0.2"]


def test_tope_duro_de_dispositivos(conn) -> None:
    total = retention.MAX_DEVICES + 50
    with db.write_transaction(conn):
        for i in range(total):
            ip = f"10.{i // 65536 % 256}.{i // 256 % 256}.{i % 256}"
            put(conn, DeviceRecord(ip, f"aa:bb:cc:{i // 65536:02x}:{i // 256 % 256:02x}:{i % 256:02x}",
                                   None, NOW - timedelta(seconds=total - i)))
    assert count(conn, "devices") == total
    rep = retention.purge(conn, CFG, NOW, chunk=20)
    assert rep.devices == 50 and count(conn, "devices") == retention.MAX_DEVICES
    # se borraron los 50 con last_seen más antiguo
    assert conn.execute("SELECT MIN(last_seen_ms) FROM devices").fetchone()[0] == to_ms(
        NOW - timedelta(seconds=total - 50)
    )


def test_persistencia_no_vista_se_purga_por_alerts_days(conn) -> None:
    with db.write_transaction(conn):
        put(conn, PersistenceRecord("run_key", "viejo", "a" * 64, "", days_ago(366)))
        put(conn, PersistenceRecord("service", "nuevo", "b" * 64, "", days_ago(364)))
    rep = retention.purge(conn, CFG, NOW)
    assert rep.persistence_items == 1
    assert [r[0] for r in conn.execute("SELECT key FROM persistence_items")] == ["nuevo"]


# ------------------------------------------------- identificadores no reutilizados (SEC-09)
def test_los_ids_de_alerta_y_auditoria_no_se_reutilizan(conn) -> None:
    put(conn, make_alert())
    set_alert_status(conn, SetAlertStatus(1, "resuelta", 1, ACTOR), 1)
    conn.execute("UPDATE alerts SET updated_ms = 0")
    assert retention.purge(conn, CFG, NOW).alerts == 1
    put(conn, make_alert(rule_id="TG-PRO-002"))
    assert conn.execute("SELECT id FROM alerts").fetchone() == (2,)
    assert conn.execute("SELECT id FROM alert_audit").fetchone() == (1,)
    set_alert_status(conn, SetAlertStatus(2, "resuelta", 1, ACTOR), 2)
    assert [r[0] for r in conn.execute("SELECT id FROM alert_audit ORDER BY id")] == [1, 2]
    seq = dict(conn.execute("SELECT name, seq FROM sqlite_sequence").fetchall())
    assert seq["alerts"] == 2 and seq["alert_audit"] == 2


# ------------------------------------------------- umbrales y reserva de alertas (B1)
def test_umbrales_normales_son_90_95_y_80() -> None:
    cap = 2048 * 1024 * 1024
    soft, hard, clear = retention.pressure_thresholds(cap)
    assert (soft / cap, hard / cap, clear / cap) == pytest.approx((0.90, 0.95, 0.80))


@pytest.mark.parametrize("cap_mb", [1, 2, 3, 50, 100, 2048])
def test_los_eventos_nunca_consumen_la_reserva_de_alertas(cap_mb) -> None:
    cap = cap_mb * 1024 * 1024
    soft, hard, clear = retention.pressure_thresholds(cap)
    reserva = cap - hard
    assert 0 < clear < soft < hard < cap
    assert reserva >= min(max(0.05 * cap, 2 * 1024 * 1024), 0.5 * cap) - 1
    if cap_mb >= 50:
        assert reserva >= 2 * 1024 * 1024 and reserva >= 0.05 * cap - 1
    assert retention.pressure_level_for(math.ceil(hard), cap, 0) == 2
    assert retention.pressure_level_for(math.ceil(soft), cap, 0) == 1
    assert retention.pressure_level_for(math.floor(clear) - 1, cap, 2) == 0


def test_nivel_por_espacio_del_volumen() -> None:
    cap = 50 * 1024 * 1024
    mib = 1024 * 1024
    assert retention.disk_free_level(100 * mib, cap) == 2
    assert retention.disk_free_level(255 * mib, cap) == 2
    assert retention.disk_free_level(300 * mib, cap) == 1
    assert retention.disk_free_level(600 * mib, cap) == 0
    grande = 10 * 1024 * mib  # 5 % de 10 GiB = 512 MiB sustituye al suelo de 256 MiB
    assert retention.disk_free_level(600 * mib, grande) == 1
