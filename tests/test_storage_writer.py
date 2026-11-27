"""Pruebas de tangie.storage.writer (BatchWriter)."""

import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone

import pytest

from storage_support import (  # noqa: F401
    HASH,
    NOW,
    conn,
    count,
    env,
    make_alert,
    make_event,
    make_writer,
    new_id,
    put,
)
from tangie.common.config import RetentionConfig
from tangie.common.models import Category, Event, Severity
from tangie.storage import db, writer as writer_mod
from tangie.storage.commands import Actor, Heartbeat, RunRetention, SetAlertStatus
from tangie.storage.db import StorageError, open_read_connection
from tangie.storage.records import to_ms
from tangie.storage.records import (
    BookmarkRecord,
    DeviceRecord,
    EventRecord,
    PersistenceRecord,
)


@pytest.fixture
def start(env):
    """Crea y arranca escritores; los cierra al terminar."""
    creados = []

    def _start(**kw):
        w = make_writer(env, **kw)
        creados.append(w)
        w.start()
        return w

    yield _start
    for w in creados:
        assert w.close(10)


def _leer(env, sql: str, params=()):
    r = open_read_connection(env.db_path, env.root)
    try:
        return r.execute(sql, params).fetchall()
    finally:
        r.close()


# ------------------------------------------------------------ ciclo de vida
def test_lote_se_confirma_y_flush(env, start) -> None:
    w = start()
    for i in range(10):
        assert w.submit(make_event(title=f"e{i}"))
    assert w.flush(5)
    assert _leer(env, "SELECT COUNT(*) FROM events")[0][0] == 10
    h = w.health()
    assert h.written_events == 10 and h.dropped == 0 and h.quarantined == 0
    assert h.running and not h.failed and h.last_error_type is None
    assert w.open_report is not None and not w.open_report.recreated


def test_lote_por_tamano_y_por_tiempo(env, start) -> None:
    w = start(batch_size=3, batch_timeout_seconds=0.2)
    for i in range(3):
        w.submit(make_event(title=f"e{i}"))
    deadline = time.monotonic() + 3
    while w.health().written_events < 3 and time.monotonic() < deadline:
        time.sleep(0.02)
    assert w.health().written_events == 3
    w.submit(make_event(title="solo"))  # menos que batch_size: sale por tiempo
    deadline = time.monotonic() + 3
    while w.health().written_events < 4 and time.monotonic() < deadline:
        time.sleep(0.02)
    assert w.health().written_events == 4


def test_close_vacia_y_detiene(env) -> None:
    w = make_writer(env, batch_timeout_seconds=30)
    w.start()
    for i in range(20):
        w.submit(make_event(title=f"e{i}"))
    assert w.close(10)
    assert not w.health().running
    assert w.health().written_events == 20
    assert w.submit(make_event()) is False
    assert w.health().dropped == 1
    fut = w.submit_command(Heartbeat(NOW))
    with pytest.raises(StorageError):
        fut.result(1)
    assert w.close(1)  # idempotente
    assert [t for t in threading.enumerate() if t.name == "tangie-storage-writer"] == []


def test_hilo_no_demonio(env, start) -> None:
    w = start()
    t = [t for t in threading.enumerate() if t.name == "tangie-storage-writer"][0]
    assert t.daemon is False


def test_submit_antes_de_start_devuelve_false(env) -> None:
    w = make_writer(env)
    assert w.submit(make_event()) is False
    assert w.health().dropped == 1 and not w.health().running
    assert w.close(1)


def test_start_dos_veces_y_tipo_invalido(env, start) -> None:
    w = start()
    with pytest.raises(StorageError):
        w.start()
    with pytest.raises(TypeError):
        w.submit("no es un registro")
    with pytest.raises(TypeError):
        w.submit_command("no es un comando")


def test_fallo_al_abrir_la_base(env) -> None:
    def mala():
        raise RuntimeError("no abre")

    w = writer_mod.BatchWriter(mala, retention=RetentionConfig(), max_db_mb=50)
    with pytest.raises(StorageError):
        w.start()
    assert w.health().failed and w.health().last_error_type == "RuntimeError"
    assert w.close(2)


def test_acepta_event_directamente(env, start) -> None:
    w = start()
    ev = Event("s", Category.RED, Severity.LOW, "t", {"a": "b"})
    assert w.submit(ev) and w.flush(5)
    assert _leer(env, "SELECT event_uid, channel FROM events") == [(ev.event_id, None)]


# ------------------------------------------------------------- cola acotada
def test_cola_llena_cuenta_descartes(env, monkeypatch) -> None:
    w = make_writer(env, queue_size=2, batch_size=1)
    liberar = threading.Event()
    entro = threading.Event()
    real = w._write_batch

    def lento(items):
        entro.set()
        liberar.wait(10)
        real(items)

    monkeypatch.setattr(w, "_write_batch", lento)
    w.start()
    try:
        assert w.submit(make_event(title="a"))
        assert entro.wait(5)  # el hilo está bloqueado escribiendo el primero
        assert w.submit(make_event(title="b")) and w.submit(make_event(title="c"))
        inicio = time.monotonic()
        assert w.submit(make_event(title="d"), timeout=0.05) is False
        assert time.monotonic() - inicio < 2
        assert w.health().dropped == 1 and w.health().queued == 2
    finally:
        liberar.set()
        assert w.close(10)
    assert w.health().written_events == 3


def test_descarte_de_evento_con_canal_frena_marcadores(env, monkeypatch, start) -> None:
    w = start(queue_size=1, batch_size=1)
    w._tainted.add("Sec")  # equivalente a un evento del canal descartado/en cuarentena
    assert w.submit(make_event(channel="Sec", record_id=1))
    assert w.submit(BookmarkRecord("Sec", "<b/>"))
    assert w.submit(BookmarkRecord("Otro", "<o/>"))
    assert w.flush(5)
    assert _leer(env, "SELECT channel FROM bookmarks") == [("Otro",)]
    assert w.health().dropped == 0 and w.health().bookmarks_held == 1  # SEC-07: no es un descarte
    w.clear_channel_taint("Sec")
    assert w.submit(BookmarkRecord("Sec", "<b2/>")) and w.flush(5)
    assert dict(_leer(env, "SELECT channel, bookmark_xml FROM bookmarks"))["Sec"] == "<b2/>"


def test_cola_llena_marca_el_canal(env, monkeypatch) -> None:
    w = make_writer(env, queue_size=1, batch_size=1)
    liberar, entro = threading.Event(), threading.Event()
    real = w._write_batch
    monkeypatch.setattr(w, "_write_batch", lambda i: (entro.set(), liberar.wait(10), real(i)))
    w.start()
    try:
        w.submit(make_event(title="a"))
        assert entro.wait(5)
        assert w.submit(make_event(title="b"))
        assert w.submit(make_event(channel="Sec", record_id=9), timeout=0.01) is False
        assert "Sec" in w._tainted
    finally:
        liberar.set()
        assert w.close(10)


# ------------------------------------------------------------- deduplicación
def test_dedup_solo_por_uid(env, start) -> None:
    w = start()
    e1 = make_event(channel="Sec", record_id=5)
    assert w.submit(e1) and w.submit(e1)  # repetición exacta: mismo event_uid
    assert w.submit(make_event(channel="Sec", record_id=6))
    assert w.submit(make_event(channel="Sys", record_id=5))
    assert w.flush(5)
    assert _leer(env, "SELECT COUNT(*) FROM events")[0][0] == 3
    h = w.health()
    assert h.written_events == 3 and h.record_id_reuse == 0
    assert _leer(env, "SELECT COUNT(*) FROM service_state WHERE key LIKE 'tamper_%'")[0][0] == 0


def test_reutilizacion_de_record_id_se_guarda_y_se_senala(env, start) -> None:
    w = start()
    antes = make_event(channel="Sec", record_id=5, title="antes")
    despues = make_event(
        channel="Sec", record_id=5, title="despues", when=NOW + timedelta(hours=1)
    )
    assert w.submit(antes) and w.submit(despues) and w.submit(despues)  # la última es réplica
    assert w.flush(5)
    assert {r[0] for r in _leer(env, "SELECT title FROM events")} == {"antes", "despues"}
    h = w.health()
    assert h.record_id_reuse == 1 and h.written_events == 2
    ((clave, valor),) = _leer(env, "SELECT key, value FROM service_state WHERE key LIKE 'tamper_%'")
    assert clave == "tamper_record_id_reuse:Sec"
    assert valor == (NOW + timedelta(hours=1)).isoformat()


def test_record_id_igual_en_otro_canal_no_es_reutilizacion(env, start) -> None:
    w = start()
    w.submit(make_event(channel="Sec", record_id=5))
    w.submit(make_event(channel="Sys", record_id=5, when=NOW + timedelta(hours=1)))
    assert w.flush(5) and w.health().record_id_reuse == 0


# --------------------------------------------------------------- marcadores
def test_marcador_y_eventos_en_la_misma_transaccion(env, start, monkeypatch) -> None:
    instantaneas = []

    def dormir(_s):
        # Se ejecuta tras el ROLLBACK del intento fallido: nada debe estar confirmado.
        instantaneas.append(
            (
                _leer(env, "SELECT COUNT(*) FROM events")[0][0],
                _leer(env, "SELECT COUNT(*) FROM bookmarks")[0][0],
            )
        )

    w = start(sleep=dormir, batch_timeout_seconds=0.5)
    fallos = {"n": 0}
    real = writer_mod._write_item

    def inestable(conn_, item, now_ms, dedup_ms):
        r = real(conn_, item, now_ms, dedup_ms)
        if isinstance(item, BookmarkRecord) and fallos["n"] == 0:
            fallos["n"] += 1
            raise sqlite3.OperationalError("fallo simulado a mitad de lote")
        return r

    monkeypatch.setattr(writer_mod, "_write_item", inestable)
    for i in range(5):
        w.submit(make_event(channel="Sec", record_id=i))
    w.submit(BookmarkRecord("Sec", "<marca/>"))
    assert w.flush(10)
    assert instantaneas == [(0, 0)]  # ni eventos ni marcador visibles tras el fallo
    assert _leer(env, "SELECT COUNT(*) FROM events")[0][0] == 5
    assert _leer(env, "SELECT bookmark_xml FROM bookmarks") == [("<marca/>",)]
    assert w.health().quarantined == 0 and w.health().last_error_type == "OperationalError"


def test_marcador_no_avanza_si_un_evento_del_canal_se_pierde(env, start, monkeypatch) -> None:
    w = start(batch_timeout_seconds=0.5)
    real = writer_mod._write_item

    def selectivo(conn_, item, now_ms, dedup_ms):
        if isinstance(item, EventRecord) and item.event.title == "malo":
            raise sqlite3.OperationalError("fallo del entorno simulado")
        return real(conn_, item, now_ms, dedup_ms)

    monkeypatch.setattr(writer_mod, "_write_item", selectivo)
    w.submit(make_event(channel="Sec", record_id=1))
    w.submit(make_event(channel="Sec", record_id=2, title="malo"))
    w.submit(BookmarkRecord("Sec", "<avanza/>"))
    assert w.flush(10)
    assert _leer(env, "SELECT COUNT(*) FROM events")[0][0] == 1
    assert _leer(env, "SELECT COUNT(*) FROM bookmarks")[0][0] == 0
    h = w.health()
    assert h.quarantined == 1 and h.dropped == 0 and h.bookmarks_held == 1 and h.poisoned == 0


@pytest.mark.parametrize(
    "error",
    [sqlite3.IntegrityError("x"), sqlite3.DataError("x"), ValueError("x"), TypeError("x")],
)
def test_fila_venenosa_no_congela_los_marcadores(env, start, monkeypatch, error) -> None:
    w = start(batch_timeout_seconds=0.5)
    real = writer_mod._write_item

    def selectivo(conn_, item, now_ms, dedup_ms):
        if isinstance(item, EventRecord) and item.event.title == "malo":
            raise error
        return real(conn_, item, now_ms, dedup_ms)

    monkeypatch.setattr(writer_mod, "_write_item", selectivo)
    w.submit(make_event(channel="Sec", record_id=1))
    w.submit(make_event(channel="Sec", record_id=2, title="malo"))
    w.submit(BookmarkRecord("Sec", "<avanza/>"))
    assert w.flush(10)
    assert _leer(env, "SELECT bookmark_xml FROM bookmarks") == [("<avanza/>",)]
    h = w.health()
    assert h.poisoned == 1 and h.quarantined == 0 and h.dropped == 0 and not h.failed
    assert "Sec" not in w._tainted


def test_clear_channel_taint_sanea_el_nombre(env, start) -> None:
    w = start()
    w._tainted.add("Canal")
    w.clear_channel_taint("Canal\x00\x1b")
    assert "Canal" not in w._tainted
    w.clear_channel_taint(5)  # tipo inválido: se ignora sin romper


# ------------------------------------------------ reintentos y cuarentena
def test_reintento_y_cuarentena_por_fila(env, start, monkeypatch) -> None:
    esperas = []
    w = start(sleep=esperas.append, batch_timeout_seconds=0.5, retry_delays=(0.1, 0.5, 2.0))
    real = writer_mod._write_item

    def selectivo(conn_, item, now_ms, dedup_ms):
        if isinstance(item, EventRecord) and item.event.title == "malo":
            raise sqlite3.OperationalError("fallo persistente simulado")
        return real(conn_, item, now_ms, dedup_ms)

    monkeypatch.setattr(writer_mod, "_write_item", selectivo)
    for t in ("a", "malo", "b"):
        w.submit(make_event(title=t))
    assert w.flush(10)
    assert esperas == [0.1, 0.5, 2.0]
    titulos = {r[0] for r in _leer(env, "SELECT title FROM events")}
    assert titulos == {"a", "b"}
    h = w.health()
    assert h.quarantined == 1 and h.written_events == 2 and not h.failed
    assert h.last_error_type == "OperationalError"
    assert w.submit(make_event(title="sigue")) and w.flush(5)


def test_error_de_datos_no_reintenta(env, start, monkeypatch) -> None:
    esperas = []
    w = start(sleep=esperas.append, batch_timeout_seconds=0.5)
    real = writer_mod._write_item

    def selectivo(conn_, item, now_ms, dedup_ms):
        if isinstance(item, EventRecord) and item.event.title == "malo":
            raise ValueError("dato inválido")
        return real(conn_, item, now_ms, dedup_ms)

    monkeypatch.setattr(writer_mod, "_write_item", selectivo)
    w.submit(make_event(title="malo"))
    w.submit(make_event(title="bueno"))
    assert w.flush(10)
    assert esperas == []
    h = w.health()
    assert h.poisoned == 1 and h.quarantined == 0 and h.written_events == 1


def test_fallo_persistente_detiene_el_escritor(env, start, monkeypatch) -> None:
    w = start(batch_timeout_seconds=0.05)

    def siempre(conn_, item, now_ms, dedup_ms):
        raise sqlite3.OperationalError("disco roto simulado")

    monkeypatch.setattr(writer_mod, "_write_item", siempre)
    for i in range(3):
        if not w.submit(make_event(title=f"e{i}")):
            break
        deadline = time.monotonic() + 5
        while w.health().quarantined < i + 1 and time.monotonic() < deadline:
            time.sleep(0.02)
    deadline = time.monotonic() + 5
    while not w.health().failed and time.monotonic() < deadline:
        time.sleep(0.02)
    h = w.health()
    assert h.failed and not h.running and h.quarantined == 3
    assert w.submit(make_event()) is False
    assert w.flush(1) is False


def test_los_registros_no_contienen_contenido_del_atacante(env, start, monkeypatch, caplog) -> None:
    w = start(batch_timeout_seconds=0.05)
    secreto = "SECRETO-DEL-ATACANTE"

    def mala(conn_, item, now_ms, dedup_ms):
        raise sqlite3.OperationalError(f"fallo con {item.event.title}")

    monkeypatch.setattr(writer_mod, "_write_item", mala)
    with caplog.at_level("DEBUG", logger="tangie.storage"):
        w.submit(make_event(title=secreto))
        w.flush(5)
    assert caplog.records
    assert secreto not in caplog.text
    assert w.health().last_error_type == "OperationalError"


def test_registro_con_limite_de_frecuencia(env, start, monkeypatch, caplog) -> None:
    w = start(batch_timeout_seconds=0.05, max_error_logs_per_minute=3)

    def mala(conn_, item, now_ms, dedup_ms):
        raise ValueError("x")

    monkeypatch.setattr(writer_mod, "_write_item", mala)
    with caplog.at_level("ERROR", logger="tangie.storage"):
        for i in range(2):
            w.submit(make_event(title=f"e{i}"))
            w.flush(5)
    errores = [r for r in caplog.records if r.levelname == "ERROR"]
    assert 0 < len(errores) <= 4  # 3 permitidos más, como mucho, un aviso de supresión


# ------------------------------------------------------------------ alertas
def _alertas(env):
    return _leer(
        env,
        "SELECT status, count, first_seen_ms, last_seen_ms, evidence_json, event_uid, severity "
        "FROM alerts ORDER BY id",
    )


def _a(w, momento, **kw) -> None:
    """Envía una alerta con el reloj del escritor en ``momento`` y espera a que se escriba."""
    w.test_clock.set(momento)
    assert w.submit(make_alert(**kw))
    assert w.flush(5)


def test_alerta_dedup_dentro_de_ventana(env, start) -> None:
    w = start(dedup_window_seconds=300)
    _a(w, NOW, first=NOW, evidence={"v": "1"})
    _a(w, NOW + timedelta(seconds=100), first=NOW + timedelta(seconds=100), evidence={"v": "2"},
       severity=Severity.CRITICAL, is_tamper=True)
    (fila,) = _alertas(env)
    assert fila[1] == 2 and fila[2] == int(NOW.timestamp() * 1000)
    assert fila[3] == int((NOW + timedelta(seconds=100)).timestamp() * 1000)
    assert fila[4] == '{"v":"1"}' and fila[6] == 4  # la primera evidencia nunca se pisa
    assert _leer(env, "SELECT is_tamper, version, evidence_last_json FROM alerts") == [
        (1, 2, '{"v":"2"}')  # la fusión incrementa la versión
    ]
    assert w.health().written_alerts == 2


def test_alerta_fuera_de_ventana_o_distinto_grupo(env, start) -> None:
    w = start(dedup_window_seconds=300)
    _a(w, NOW, first=NOW)
    t = NOW + timedelta(seconds=301)
    _a(w, t, first=t)
    _a(w, t, first=t, group="cd" * 32)
    _a(w, t, first=t, rule_id="TG-PRO-002")
    assert len(_alertas(env)) == 4


def test_alerta_ventana_cero_no_deduplica(env, start) -> None:
    w = start(dedup_window_seconds=0)
    w.submit(make_alert())
    w.submit(make_alert())
    assert w.flush(5)
    assert len(_alertas(env)) == 2


def test_alerta_no_se_fusiona_con_cerrada(env, start) -> None:
    w = start()
    w.submit(make_alert(first=NOW))
    assert w.flush(5)
    actor = Actor("S-1-5-21-1", "admin", 4, "C:\\x.exe")
    w.submit_command(SetAlertStatus(1, "resuelta", 1, actor)).result(5)
    w.submit(make_alert(first=NOW + timedelta(seconds=10)))
    assert w.flush(5)
    filas = _alertas(env)
    assert [f[0] for f in filas] == ["resuelta", "nueva"] and [f[1] for f in filas] == [1, 1]
    # tampoco con una 'revisada': una persona ya la vio y lo nuevo debe verse aparte
    w.submit_command(SetAlertStatus(2, "revisada", 1, actor)).result(5)
    w.submit(make_alert(first=NOW + timedelta(seconds=20)))
    assert w.flush(5)
    assert [(f[0], f[1]) for f in _alertas(env)] == [
        ("resuelta", 1), ("revisada", 1), ("nueva", 1),
    ]


def test_alerta_no_se_fusiona_pasado_el_lapso_maximo(env, start) -> None:
    w = start(dedup_window_seconds=7200)
    paso = timedelta(hours=1)
    # un flujo constante: cada golpe cae dentro de la ventana del anterior
    for i in range(0, 27):
        _a(w, NOW + i * paso, first=NOW + i * paso)
    filas = _alertas(env)
    assert len(filas) == 2  # tras 24 h desde el first_seen se abre otra alerta
    assert filas[0][1] == 25 and filas[1][1] == 2
    assert filas[0][3] - filas[0][2] == 24 * 3600 * 1000


def test_alerta_enlaza_evento_existente_o_nulo(env, start) -> None:
    w = start()
    ev = make_event()
    w.submit(ev)
    w.submit(make_alert(event_id=ev.event.event_id))
    w.submit(make_alert(rule_id="TG-PRO-002", event_id=new_id()))  # evento inexistente
    assert w.flush(5)
    f = _alertas(env)
    assert f[0][5] == ev.event.event_id and f[1][5] is None
    assert w.health().quarantined == 0


# ------------------------------------------------------------------ upserts
def test_upserts_conservan_first_seen(env, start) -> None:
    w = start()
    t0, t1 = NOW, NOW + timedelta(hours=1)
    w.submit(DeviceRecord("192.168.1.5", "AA-BB-CC-DD-EE-FF", "host", t0))
    w.submit(PersistenceRecord("run_key", "HKLM\\x", "a" * 64, "uno", t0))
    assert w.flush(5)
    w.test_clock.set(t1)
    w.submit(DeviceRecord("192.168.1.5", "aa:bb:cc:dd:ee:00", None, t1))
    w.submit(PersistenceRecord("run_key", "HKLM\\x", "b" * 64, "dos", t1))
    w.submit(PersistenceRecord("service", "HKLM\\x", "c" * 64, "otro", t1))
    w.submit(BookmarkRecord("Sec", "<1/>"))
    w.submit(BookmarkRecord("Sec", "<2/>"))
    assert w.flush(5)
    ms = lambda d: int(d.timestamp() * 1000)  # noqa: E731
    assert _leer(env, "SELECT * FROM devices") == [
        ("192.168.1.5", "aa:bb:cc:dd:ee:00", "host", ms(t0), ms(t1))
    ]
    filas = _leer(env, "SELECT kind, value_sha256, data, first_seen_ms, last_seen_ms "
                       "FROM persistence_items ORDER BY kind")
    assert filas == [
        ("run_key", "b" * 64, "dos", ms(t0), ms(t1)),
        ("service", "c" * 64, "otro", ms(t1), ms(t1)),
    ]
    assert _leer(env, "SELECT channel, bookmark_xml FROM bookmarks") == [("Sec", "<2/>")]


# ----------------------------------------------------------------- comandos
def test_heartbeat_y_comando_con_resultado(env, start) -> None:
    w = start()
    fut = w.submit_command(Heartbeat(NOW))
    assert fut.result(5) == NOW.isoformat()
    q = "SELECT key, value FROM service_state WHERE key = 'last_seen'"
    assert _leer(env, q) == [("last_seen", NOW.isoformat())]
    fut = w.submit_command(Heartbeat(NOW + timedelta(seconds=5)))
    fut.result(5)
    assert len(_leer(env, q)) == 1


def test_flush_confirma_todo_lo_anterior_aunque_haya_comandos(env, start) -> None:
    w = start(batch_timeout_seconds=30)
    for i in range(5):
        w.submit(make_event(title=f"e{i}"))
    w.submit_command(Heartbeat(NOW)).result(5)  # los comandos no obligan a confirmar el lote
    assert w.flush(5)
    assert _leer(env, "SELECT COUNT(*) FROM events")[0][0] == 5


def test_error_de_comando_llega_al_future(env, start) -> None:
    w = start()
    actor = Actor("S-1", "n", 1, "i")
    fut = w.submit_command(SetAlertStatus(999, "revisada", 1, actor))
    with pytest.raises(StorageError):
        fut.result(5)
    assert w.health().last_error_type is None  # errores esperados no cuentan como fallos
    assert w.submit_command(Heartbeat(NOW)).result(5)


# ---------------------------------------------------------------- presión
def _sembrar_presion(env, valor: str) -> None:
    pre, _ = db.open_write_connection(env.db_path, env.root, max_db_mb=50)
    pre.execute(
        "INSERT INTO service_state VALUES ('storage_pressure', ?, 0)", (valor,)
    )
    pre.close()


def test_presion_1_rechaza_info_y_low_pero_acepta_el_resto(env, start) -> None:
    _sembrar_presion(env, "soft:ya")
    w = start(batch_timeout_seconds=5)
    assert w.health().storage_pressure and w.health().pressure_level == 1
    assert w.submit(make_event(severity=Severity.INFO, channel="Sec", record_id=1)) is False
    assert w.submit(make_event(severity=Severity.LOW)) is False
    assert w.submit(make_event(severity=Severity.MEDIUM, title="m"))
    assert w.submit(make_event(severity=Severity.CRITICAL, title="c"))
    assert w.submit(make_alert())
    assert w.submit(DeviceRecord("10.0.0.2", "aa:bb:cc:dd:ee:ff"))
    assert w.flush(5)
    h = w.health()
    assert h.dropped_pressure == 2 and h.dropped == 0 and h.written_events == 2
    assert "Sec" not in w._tainted  # descarte deliberado: no frena los marcadores
    assert {r[0] for r in _leer(env, "SELECT title FROM events")} == {"m", "c"}


def test_presion_2_rechaza_info_low_pero_acepta_media_y_lo_demas(env, start) -> None:
    _sembrar_presion(env, "hard:ya")
    w = start(batch_timeout_seconds=5)
    assert w.health().pressure_level == 2
    assert w.submit(make_event(severity=Severity.CRITICAL, title="c"))  # SEC-01: Media+ siempre entra
    assert w.submit(make_event(severity=Severity.INFO)) is False
    assert w.submit(make_alert())
    assert w.submit(BookmarkRecord("Sec", "<b/>"))
    assert w.submit(DeviceRecord("10.0.0.2", "aa:bb:cc:dd:ee:ff"))
    assert w.submit(PersistenceRecord("run_key", "k", "a" * 64))
    assert w.submit_command(Heartbeat(NOW)).result(5)
    assert w.flush(5)
    h = w.health()
    assert h.dropped_pressure == 1 and h.written_alerts == 1 and h.written_events == 1
    assert _leer(env, "SELECT COUNT(*) FROM alerts")[0][0] == 1
    assert _leer(env, "SELECT COUNT(*) FROM bookmarks")[0][0] == 1
    assert _leer(env, "SELECT COUNT(*) FROM devices")[0][0] == 1


def test_la_presion_se_levanta_tras_retencion(env, start) -> None:
    _sembrar_presion(env, "hard:ya")
    w = start()
    assert w.submit(make_event(severity=Severity.INFO)) is False
    from tangie.storage.commands import RunRetention

    rep = w.submit_command(RunRetention(NOW)).result(10)
    assert not rep.size.pressure and not w.health().storage_pressure
    assert w.submit(make_event(severity=Severity.INFO)) and w.flush(5)
    q = "SELECT COUNT(*) FROM service_state WHERE key = 'storage_pressure'"
    assert _leer(env, q) == [(0,)]


def _bytes_usados(env) -> int:
    ((paginas,),) = _leer(env, "PRAGMA page_count")
    ((tam,),) = _leer(env, "PRAGMA page_size")
    return paginas * tam


def test_el_escritor_acota_el_uso_antes_de_llenar_la_base(env, start) -> None:
    w = start(max_db_mb=1, batch_size=1, batch_timeout_seconds=0.05)
    relleno = {f"k{j}": "x" * 3000 for j in range(4)}
    for i in range(60):
        w.submit(
            make_event(title=f"h{i}", severity=Severity.LOW, details={**relleno, "i": str(i)}),
            timeout=5,
        )
        assert w.flush(10)
    h = w.health()
    assert h.dropped_pressure > 0 and not h.failed and h.quarantined == 0
    assert h.last_error_type is None  # nunca se llegó a SQLITE_FULL
    assert _bytes_usados(env) <= 1024 * 1024  # y los eventos no tocaron la reserva
    assert _bytes_usados(env) < 0.75 * 1024 * 1024
    # las alertas siguen aceptándose y escribiéndose
    for n in range(10):
        assert w.submit(make_alert(rule_id=f"TG-PRO-{n:03d}", group=f"{n:064x}"))
    assert w.flush(10)
    assert _leer(env, "SELECT COUNT(*) FROM alerts")[0][0] == 10
    assert w.health().quarantined == 0 and w.health().written_alerts == 10


@pytest.mark.parametrize("batch_size", [1, 100])
def test_rafaga_encolada_antes_del_umbral_no_pierde_alertas(env, monkeypatch, batch_size) -> None:
    w = make_writer(env, max_db_mb=1, batch_size=batch_size, queue_size=1000,
                    batch_timeout_seconds=0.05)
    liberar, entro = _bloquear(w, monkeypatch)
    w.start()
    relleno = {f"k{j}": "x" * 3000 for j in range(4)}
    alertas = 0
    try:
        assert w.submit(make_event(title="primero"))
        assert entro.wait(5)
        for i in range(150):  # ~2 MB de eventos ya en cola cuando se levanta el bloqueo
            assert w.submit(
                make_event(title=f"h{i}", severity=Severity.LOW, details={**relleno, "i": str(i)}),
                timeout=5,
            )
            if i % 7 == 0:
                assert w.submit(make_alert(rule_id=f"TG-PRO-{alertas:03d}", group=f"{alertas:064x}"))
                alertas += 1
    finally:
        liberar.set()
    assert w.flush(60)
    h = w.health()
    assert h.written_alerts == alertas and h.quarantined == 0 and h.dropped == 0
    assert not h.failed and h.last_error_type is None
    assert _leer(env, "SELECT COUNT(*) FROM alerts")[0][0] == alertas
    assert _bytes_usados(env) <= 1024 * 1024
    assert h.dropped_pressure > 0  # parte de los eventos ya encolados se descartó al escribir
    assert w.close(30)


@pytest.mark.parametrize(
    "nivel,escritos",
    [(1, {"alto", "critico"}), (2, {"alto", "critico"})],
)
def test_al_escribir_con_presion_solo_se_descartan_info_y_low_sin_marcar_el_canal(
    env, monkeypatch, nivel, escritos
) -> None:
    w = make_writer(env, batch_size=100, batch_timeout_seconds=0.05)
    liberar, entro = _bloquear(w, monkeypatch)
    monkeypatch.setattr(w, "_maybe_check_pressure", lambda force=False: None)
    w.start()
    try:
        assert w.submit(make_event(title="primero", severity=Severity.CRITICAL))
        assert entro.wait(5)
        # aceptados con el nivel en 0; la presión sube mientras esperan en la cola
        for titulo, sev in (("info", Severity.INFO), ("low", Severity.LOW),
                            ("alto", Severity.HIGH), ("critico", Severity.CRITICAL)):
            assert w.submit(make_event(title=titulo, severity=sev, channel="Sec", record_id=hash(titulo) % 10**6))
        assert w.submit(make_alert())
        with w._lock:
            w._pressure = nivel
    finally:
        liberar.set()
    assert w.flush(10)
    assert {r[0] for r in _leer(env, "SELECT title FROM events")} - {"primero"} == escritos
    h = w.health()
    # SEC-01: la presión (blanda o dura) solo descarta Info/Low y el canal sigue avanzando
    assert h.dropped_pressure == 2 and h.written_alerts == 1
    assert "Sec" not in w._tainted and h.dropped == 0 and h.quarantined == 0
    assert w.close(10)


def test_la_estimacion_de_bytes_cuenta_4_por_caracter() -> None:
    from tangie.storage.writer import _estimate_size

    grande = make_event(details={"k": "x" * 1000})
    assert _estimate_size(grande) >= 4 * 1000
    assert _estimate_size(make_alert(evidence={"k": "x" * 1000})) >= 4 * 1000


# ---------------------------------------------------- volumen lleno y comprobación en cada lote
class _Uso:
    def __init__(self, libre: int) -> None:
        self.total, self.used, self.free = 10**12, 10**12 - libre, libre


def test_el_volumen_casi_lleno_fija_el_nivel_y_no_oscila(env, start, monkeypatch) -> None:
    import shutil

    monkeypatch.setattr(shutil, "disk_usage", lambda p: _Uso(100 * 1024 * 1024))
    w = start(max_db_mb=50, batch_timeout_seconds=0.05)
    assert w.submit(make_alert()) and w.flush(5)
    assert w.health().pressure_level == 2  # menos de 256 MiB libres
    assert w.submit(make_event(severity=Severity.INFO)) is False
    assert w.submit(make_alert(rule_id="TG-PRO-002")) and w.flush(5)
    assert w.health().pressure_level == 2  # sigue igual tras más lotes
    monkeypatch.setattr(shutil, "disk_usage", lambda p: _Uso(400 * 1024 * 1024))
    assert w.submit(make_alert(rule_id="TG-PRO-003")) and w.flush(5)
    assert w.health().pressure_level == 1
    assert w.submit(make_event(severity=Severity.INFO)) is False
    assert w.submit(make_event(severity=Severity.HIGH, title="h")) and w.flush(5)
    monkeypatch.setattr(shutil, "disk_usage", lambda p: _Uso(10 * 1024**3))
    assert w.submit(make_alert(rule_id="TG-PRO-004")) and w.flush(5)
    assert w.health().pressure_level == 0


def test_sqlite_full_con_volumen_lleno_mantiene_la_presion_dura(env, start, monkeypatch) -> None:
    import shutil

    w = start(batch_size=2, batch_timeout_seconds=0.3)
    monkeypatch.setattr(shutil, "disk_usage", lambda p: _Uso(50 * 1024 * 1024))
    real = writer_mod._write_item

    def llena(conn_, item, now_ms, dedup_ms):
        if isinstance(item, EventRecord):
            raise sqlite3.OperationalError("database or disk is full")
        return real(conn_, item, now_ms, dedup_ms)

    monkeypatch.setattr(writer_mod, "_write_item", llena)
    assert w.submit(make_event(title="e", severity=Severity.HIGH))
    assert w.submit(make_alert())
    assert w.flush(10)
    h = w.health()
    assert h.pressure_level == 2 and not h.failed and h.dropped_pressure == 1
    assert _leer(env, "SELECT COUNT(*) FROM alerts")[0][0] == 1


# ------------------------------------------------------------- condición de carrera de flush
def test_flush_espera_a_un_envio_que_ya_reservo_su_hueco(env, start) -> None:
    w = start(batch_timeout_seconds=30)
    reservado, seguir = threading.Event(), threading.Event()
    real_put = w._queue.put

    def put_lento(entry, timeout=None):
        reservado.set()
        seguir.wait(5)
        return real_put(entry, timeout=timeout)

    w._queue.put = put_lento
    resultado = []
    t = threading.Thread(target=lambda: resultado.append(w.submit(make_event(title="tardio"))))
    t.start()
    try:
        assert reservado.wait(5)
        threading.Timer(0.3, seguir.set).start()
        assert w.flush(10)  # no puede devolver True antes de que el evento esté confirmado
        assert _leer(env, "SELECT COUNT(*) FROM events")[0][0] == 1
    finally:
        seguir.set()
        t.join(30)
    assert resultado == [True]


def test_un_put_fallido_deshace_la_reserva(env, monkeypatch) -> None:
    w = make_writer(env, queue_size=1, batch_size=1)
    liberar, entro = _bloquear(w, monkeypatch)
    w.start()
    try:
        w.submit(make_event(title="a"))
        assert entro.wait(5)
        assert w.submit(make_event(title="b"))
        antes = w._accepted
        assert w.submit(make_event(title="c"), timeout=0.01) is False
        assert w._accepted == antes
    finally:
        liberar.set()
        assert w.close(30)


# ------------------------------------------------------------------ comandos por lote (B2)
def test_comandos_acotados_por_lote_sin_dejar_sin_servicio_a_los_eventos(env, monkeypatch) -> None:
    w = make_writer(env, batch_size=100, queue_size=5000, batch_timeout_seconds=0.05)
    liberar, entro = _bloquear(w, monkeypatch)
    secuencia: list[str] = []
    real_cmd, real_batch = w._run_command, w._write_batch

    def cmd(env_):
        secuencia.append("C")
        real_cmd(env_)

    def lote(items):
        secuencia.append("B")
        real_batch(items)

    monkeypatch.setattr(w, "_run_command", cmd)
    monkeypatch.setattr(w, "_write_batch", lote)
    w.start()
    futuros = []
    try:
        w.submit(make_event(title="primero"))
        assert entro.wait(5)
        for i in range(1500):
            assert w.submit(make_event(title=f"e{i}"), timeout=5)
        futuros = [w.submit_command(Heartbeat(NOW), internal=True) for _ in range(64)]  # cola llena
        assert all(not f.done() for f in futuros)
        inicio = time.monotonic()
        liberar.set()
        for f in futuros:
            f.result(60)  # todos los comandos se atienden mientras fluyen los lotes
        assert w.flush(60)
        assert time.monotonic() - inicio < 40
        h = w.health()
        assert h.written_events == 1501 and h.dropped == 0
        resumen = "".join(secuencia)
        ultimo = resumen.rindex("B")
        tramos = resumen[: ultimo + 1].replace("B", " ").split()
        assert tramos and max(len(t) for t in tramos) <= 8, resumen[:200]  # a lo sumo 8 comandos entre lotes
        assert resumen.count("B") >= 16  # 1501 eventos en lotes de 100
    finally:
        liberar.set()
        assert w.close(30)


def test_el_limite_de_20_ms_corta_la_tanda_de_comandos(env, start, monkeypatch) -> None:
    w = start(batch_timeout_seconds=0.05)
    real = w._run_command

    def lento(env_):
        time.sleep(0.03)
        real(env_)

    monkeypatch.setattr(w, "_run_command", lento)
    futuros = [w.submit_command(Heartbeat(NOW)) for _ in range(6)]
    for f in futuros:
        f.result(30)  # todos se atienden, en tandas de pocos por vuelta
    assert len(futuros) == 6


def test_sqlite_full_en_un_lote_descarta_eventos_conserva_alertas_y_no_falla(
    env, start, monkeypatch
) -> None:
    w = start(batch_size=2, batch_timeout_seconds=0.5)
    monkeypatch.setattr(w, "_maybe_check_pressure", lambda force=False: None)  # solo importa el nivel forzado
    real = writer_mod._write_item

    def llena(conn_, item, now_ms, dedup_ms):
        if isinstance(item, EventRecord):
            raise sqlite3.OperationalError("database or disk is full")
        return real(conn_, item, now_ms, dedup_ms)

    monkeypatch.setattr(writer_mod, "_write_item", llena)
    for ronda in range(5):  # nunca debe acabar contando como fallo del entorno
        w._pressure = 0
        assert w.submit(make_event(title=f"e{ronda}", severity=Severity.HIGH))
        assert w.submit(make_alert(rule_id=f"TG-PRO-00{ronda}"))
        assert w.flush(10)
    h = w.health()
    assert not h.failed and h.running and h.quarantined == 0
    assert h.pressure_level == 2 and h.dropped_pressure == 5
    assert _leer(env, "SELECT COUNT(*) FROM alerts")[0][0] == 5
    assert _leer(env, "SELECT COUNT(*) FROM events")[0][0] == 0
    assert w.submit(make_event(severity=Severity.INFO)) is False  # ya hay presión dura
    assert w.submit(make_alert(rule_id="TG-PRO-009")) and w.flush(10)


def test_sqlite_full_tambien_en_las_alertas_no_cuenta_como_fallo(env, start, monkeypatch) -> None:
    w = start(batch_size=1, batch_timeout_seconds=0.05)

    def llena(conn_, item, now_ms, dedup_ms):
        raise sqlite3.OperationalError("database or disk is full")

    monkeypatch.setattr(writer_mod, "_write_item", llena)
    for i in range(6):
        assert w.submit(make_alert(rule_id=f"TG-PRO-00{i}"))
        assert w.flush(10)
    h = w.health()
    assert not h.failed and h.running and h.dropped == 6


def test_los_avisos_de_emergencia_pasan_por_el_limitador(env, start, monkeypatch, caplog) -> None:
    w = start(batch_size=1, batch_timeout_seconds=0.05, max_error_logs_per_minute=2)
    real = writer_mod._write_item

    def llena(conn_, item, now_ms, dedup_ms):
        if isinstance(item, EventRecord):
            raise sqlite3.OperationalError("database or disk is full")
        return real(conn_, item, now_ms, dedup_ms)

    monkeypatch.setattr(writer_mod, "_write_item", llena)
    with caplog.at_level("DEBUG", logger="tangie.storage"):
        for i in range(8):
            w._pressure = 0
            w.submit(make_event(title=f"e{i}"))
            w.flush(10)
    avisos = [r for r in caplog.records if r.name == "tangie.storage"]
    assert len(avisos) <= 6  # 2 permitidos por minuto + algún aviso de supresión


# ---------------------------------------------------------- comandos (SEC-03)
def _bloquear(w, monkeypatch):
    """Detiene al hilo escritor dentro de la primera escritura de lote."""
    liberar, entro = threading.Event(), threading.Event()
    real = w._write_batch

    def lento(items):
        entro.set()
        liberar.wait(20)
        real(items)

    monkeypatch.setattr(w, "_write_batch", lento)
    return liberar, entro


def test_mas_de_64_comandos_fallan_rapido_sin_bloquear_ni_perder_eventos(env, monkeypatch) -> None:
    w = make_writer(env, batch_size=1, queue_size=500)
    liberar, entro = _bloquear(w, monkeypatch)
    w.start()
    try:
        assert w.submit(make_event(title="primero"))
        assert entro.wait(5)
        inicio = time.monotonic()
        futuros = [w.submit_command(Heartbeat(NOW)) for _ in range(70)]
        assert time.monotonic() - inicio < 2  # ningún comando bloquea al llamador
        rechazados = [f for f in futuros if f.done() and f.exception() is not None]
        assert len(rechazados) == 70 - 56  # 64 huecos menos 8 reservados a lo interno
        assert all(isinstance(f.exception(), StorageError) for f in rechazados)
        for i in range(100):  # los eventos siguen aceptándose
            assert w.submit(make_event(title=f"e{i}"), timeout=1)
        assert w.health().dropped == 0
    finally:
        liberar.set()
        assert w.close(30)
    assert all(f.result(5) for f in futuros if f not in rechazados)
    assert w.health().written_events == 101 and w.health().dropped == 0


def test_a_lo_sumo_8_comandos_entre_lotes(env, monkeypatch) -> None:
    w = make_writer(env, batch_size=1, queue_size=500)
    liberar, entro = _bloquear(w, monkeypatch)
    secuencia: list[str] = []
    real_cmd = w._run_command
    real_batch = w._write_batch  # ya envuelto por _bloquear

    def cmd(env_):
        secuencia.append("C")
        real_cmd(env_)

    def lote(items):
        secuencia.append("B")
        real_batch(items)

    monkeypatch.setattr(w, "_run_command", cmd)
    monkeypatch.setattr(w, "_write_batch", lote)
    w.start()
    try:
        w.submit(make_event(title="primero"))
        assert entro.wait(5)
        for i in range(20):
            w.submit(make_event(title=f"e{i}"))
        futuros = [w.submit_command(Heartbeat(NOW)) for _ in range(20)]
    finally:
        liberar.set()
    for f in futuros:
        f.result(30)
    assert w.close(30)
    seguidos = max(len(t) for t in "".join(secuencia).replace("B", " ").split())
    assert seguidos <= 8
    assert secuencia.count("C") == 20 and secuencia.count("B") >= 21


# ------------------------------------------------- memoria en cola (SEC-04)
def test_presupuesto_de_bytes_de_la_cola(env, monkeypatch) -> None:
    w = make_writer(env, queue_size=500, batch_size=1, max_queue_bytes=80_000)
    liberar, entro = _bloquear(w, monkeypatch)
    w.start()
    grande = {"k": "x" * 3000}
    try:
        assert w.submit(make_event(title="primero", details=grande))
        assert entro.wait(5)
        resultados = [
            w.submit(make_event(title=f"g{i}", details=grande, channel="Sec", record_id=i))
            for i in range(30)
        ]
        assert not all(resultados) and any(resultados)
        h = w.health()
        assert h.dropped == resultados.count(False) > 0
        assert h.queued_bytes <= 80_000 + 15_000
        assert "Sec" in w._tainted  # perder un evento frena los marcadores del canal
    finally:
        liberar.set()
        assert w.flush(30)
        assert w.close(30)
    assert w.health().queued_bytes == 0  # se devuelve tras escribir


# ---------------------------------------------------------- arranque (SEC-08)
def test_cierre_limpio_se_anota_y_evita_quick_check(env, start, monkeypatch) -> None:
    w = start()
    assert _leer(env, "SELECT value FROM service_state WHERE key = 'clean_shutdown'") == [("0",)]
    assert w.close(10)
    assert _leer(env, "SELECT value FROM service_state WHERE key = 'clean_shutdown'") == [("1",)]
    llamadas = []
    real = db._integrity_problem
    monkeypatch.setattr(db, "_integrity_problem", lambda c: (llamadas.append(1), real(c))[1])
    c, _ = db.open_write_connection(env.db_path, env.root, max_db_mb=50)
    assert llamadas == []  # el cierre anterior fue limpio: no hay quick_check
    c.close()  # sin marcar cierre limpio
    c, _ = db.open_write_connection(env.db_path, env.root, max_db_mb=50)
    assert llamadas == [1]  # el anterior no fue limpio: se comprueba
    c.close()


def test_un_escritor_fallido_no_marca_cierre_limpio(env, start, monkeypatch) -> None:
    w = start(batch_timeout_seconds=0.05)

    def siempre(conn_, item, now_ms, dedup_ms):
        raise sqlite3.OperationalError("roto")

    monkeypatch.setattr(writer_mod, "_write_item", siempre)
    for i in range(3):
        w.submit(make_event(title=f"e{i}"))
        deadline = time.monotonic() + 5
        while w.health().quarantined < i + 1 and time.monotonic() < deadline:
            time.sleep(0.02)
    deadline = time.monotonic() + 5
    while not w.health().failed and time.monotonic() < deadline:
        time.sleep(0.02)
    assert w.health().failed
    assert w.close(10)
    assert _leer(env, "SELECT value FROM service_state WHERE key = 'clean_shutdown'") == [("0",)]


def test_start_con_tiempo_agotado_detiene_y_une_el_hilo(env) -> None:
    puerta = threading.Event()

    def lenta():
        puerta.wait(10)
        return db.open_write_connection(env.db_path, env.root, max_db_mb=50)

    w = writer_mod.BatchWriter(lenta, retention=RetentionConfig(), max_db_mb=50)
    temporizador = threading.Timer(0.4, puerta.set)
    temporizador.start()
    try:
        with pytest.raises(StorageError, match="a tiempo"):
            w.start(timeout=0.1)
    finally:
        temporizador.join(10)
    assert [t for t in threading.enumerate() if t.name == "tangie-storage-writer"] == []
    assert w.submit(make_event()) is False


# ---------------------------------------------------------- alertas (SEC-02)
def test_marcas_de_tiempo_extremas_se_acotan(env, start) -> None:
    w = start(dedup_window_seconds=3600)
    lejano = datetime(9999, 1, 1, tzinfo=timezone.utc)
    remoto = datetime(1970, 1, 2, tzinfo=timezone.utc)
    ahora = to_ms(NOW)
    assert w.submit(make_alert(first=lejano, last=lejano))
    assert w.submit(make_alert(rule_id="TG-PRO-002", first=remoto, last=remoto))
    assert w.submit(make_alert(rule_id="TG-PRO-003", first=NOW, last=NOW))
    assert w.flush(5)
    filas = _leer(env, "SELECT first_seen_ms, last_seen_ms, evidence_json FROM alerts ORDER BY id")
    assert filas[0][0] == filas[0][1] == ahora + 5 * 60 * 1000
    assert filas[1][0] == filas[1][1] == ahora - 7 * 24 * 3600 * 1000
    assert filas[2][0] == ahora and "_reported" not in filas[2][2]
    assert f'"_reported_first_seen":"{lejano.isoformat()}"' in filas[0][2]
    assert f'"_reported_last_seen":"{lejano.isoformat()}"' in filas[0][2]
    assert f'"_reported_first_seen":"{remoto.isoformat()}"' in filas[1][2]


def test_alerta_con_fecha_lejana_no_es_un_sumidero_de_fusion(env, start) -> None:
    w = start(dedup_window_seconds=3600)
    lejano = datetime(9999, 1, 1, tzinfo=timezone.utc)
    _a(w, NOW, first=lejano, last=lejano)  # first/last se acotan a ahora + 5 min
    # un día después, el mismo grupo ya no puede fusionarse con la alerta "futura"
    _a(w, NOW + timedelta(days=1), first=NOW + timedelta(days=1))
    filas = _leer(env, "SELECT status, count FROM alerts ORDER BY id")
    assert filas == [("nueva", 1), ("nueva", 1)]


def test_alerta_con_fecha_remota_no_se_esconde_en_una_vieja(env, start) -> None:
    w = start(dedup_window_seconds=3600)
    remoto = datetime(1970, 1, 2, tzinfo=timezone.utc)
    _a(w, NOW, first=NOW)
    _a(w, NOW + timedelta(seconds=30), first=remoto, last=remoto)  # mismo grupo, dentro de ventana
    ((count, last, evidence),) = _leer(env, "SELECT count, last_seen_ms, evidence_last_json FROM alerts")
    assert count == 2 and last == to_ms(NOW)  # el "pasado" declarado no mueve last_seen atrás
    assert "_reported_first_seen" in evidence


def test_la_fusion_ya_no_se_ancla_a_la_hora_declarada(env, start) -> None:
    w = start(dedup_window_seconds=60)
    _a(w, NOW, first=NOW)
    # el origen declara una hora "cercana" pero el escritor ingiere 1 h después: no se fusiona
    _a(w, NOW + timedelta(hours=1), first=NOW + timedelta(seconds=30))
    assert len(_alertas(env)) == 2


# ---------------------------------------------------------- concurrencia
def test_submit_desde_varios_hilos(env, start) -> None:
    w = start(queue_size=5000, batch_size=50)
    ok = []

    def productor(n: int) -> None:
        for i in range(60):
            ok.append(
                w.submit(make_event(title=f"h{n}-{i}", channel=f"C{n}", record_id=i), timeout=5)
            )

    hilos = [threading.Thread(target=productor, args=(n,)) for n in range(8)]
    for t in hilos:
        t.start()
    for t in hilos:
        t.join(30)
    assert all(ok) and len(ok) == 480
    assert w.flush(20)
    assert _leer(env, "SELECT COUNT(*) FROM events")[0][0] == 480
    assert w.health().written_events == 480 and w.health().dropped == 0


def test_close_concurrente_con_submit(env) -> None:
    w = make_writer(env, queue_size=2000)
    w.start()
    parar = threading.Event()
    envios = []

    def productor() -> None:
        while not parar.is_set():
            envios.append(w.submit(make_event(), timeout=0.01))
            time.sleep(0.001)

    hilos = [threading.Thread(target=productor) for _ in range(4)]
    for t in hilos:
        t.start()
    try:
        time.sleep(0.3)
        assert w.close(10)
    finally:
        parar.set()
        for t in hilos:
            t.join(30)
    h = w.health()
    assert not h.running and not h.failed
    # cada envío termina escrito o contado como descartado (nunca se pierde en silencio)
    assert h.written_events + h.dropped == len(envios)
    assert _leer(env, "SELECT COUNT(*) FROM events")[0][0] == h.written_events


# ------------------------------------------------------------ alertas por ingesta (B3)
def test_alertas_con_fecha_declarada_antigua_se_deduplican_por_ingesta(env, start) -> None:
    w = start(dedup_window_seconds=300)
    vieja = NOW - timedelta(days=3)  # dentro de los 7 días: no se acota, pero es "antigua"
    _a(w, NOW, first=vieja)
    _a(w, NOW + timedelta(seconds=30), first=vieja)
    _a(w, NOW + timedelta(seconds=60), first=NOW - timedelta(days=30))  # se acota a -7 d
    ((count, ingest, created),) = _leer(env, "SELECT count, last_ingest_ms, created_ms FROM alerts")
    assert count == 3
    assert created == to_ms(NOW) and ingest == to_ms(NOW + timedelta(seconds=60))
    assert w.health().written_alerts == 3


def test_la_ingesta_marca_orden_y_ventana_aunque_lo_declarado_diga_otra_cosa(env, start) -> None:
    w = start(dedup_window_seconds=60)
    _a(w, NOW, first=NOW)
    # lo declarado parece reciente, pero la ingesta ocurre 2 h después: alerta aparte
    _a(w, NOW + timedelta(hours=2), first=NOW + timedelta(hours=2) - timedelta(seconds=1))
    assert _leer(env, "SELECT COUNT(*) FROM alerts")[0][0] == 2
    filas = _leer(env, "SELECT created_ms, last_ingest_ms FROM alerts ORDER BY id")
    assert filas[0] == (to_ms(NOW), to_ms(NOW))
    assert filas[1] == (to_ms(NOW + timedelta(hours=2)),) * 2


def test_la_evidencia_acotada_llega_a_ambas_columnas(env, start) -> None:
    w = start()
    assert w.submit(make_alert(evidence={f"k{i}": "v" * 4000 for i in range(30)}))
    assert w.flush(5)
    ((a, b),) = _leer(env, "SELECT evidence_json, evidence_last_json FROM alerts")
    assert a == b and len(a) < 4 * 65536 and '"_truncated":"1"' in a


# ------------------------------------------------------- presión por uso real (B4)
def test_un_lote_grande_no_descarta_eventos_lejos_del_umbral(env) -> None:
    pre, _ = db.open_write_connection(env.db_path, env.root, max_db_mb=50)
    relleno = {f"k{j}": "x" * 3000 for j in range(4)}
    with db.write_transaction(pre):
        n = 0
        while pre.execute("PRAGMA page_count").fetchone()[0] * 4096 < 15 * 1024 * 1024:
            put(pre, make_event(title=f"base{n}", details=relleno, severity=Severity.INFO))
            n += 1
    pre.close()
    w = make_writer(env, max_db_mb=50, batch_size=200, batch_timeout_seconds=30)
    w.start()
    try:
        grande = {f"k{j}": "y" * 4000 for j in range(16)}  # ~64 KiB por evento
        for i in range(100):
            assert w.submit(make_event(title=f"g{i}", details=grande, severity=Severity.INFO), timeout=5)
        assert w.submit(make_event(title="importante", severity=Severity.HIGH, channel="Sec", record_id=1))
        assert w.flush(30)
        h = w.health()
        assert h.dropped_pressure == 0 and h.pressure_level == 0 and not h.failed
        assert h.written_events == 101 and h.quarantined == 0
        assert _leer(env, "SELECT COUNT(*) FROM events WHERE title = 'importante'")[0][0] == 1
        assert _leer(env, "SELECT COUNT(*) FROM events WHERE title LIKE 'g%'")[0][0] == 100
    finally:
        assert w.close(30)


def test_solo_se_descartan_los_eventos_que_cruzan_la_reserva(env, monkeypatch) -> None:
    w = make_writer(env, max_db_mb=1, batch_size=200, batch_timeout_seconds=30)
    w.start()
    try:
        relleno = {f"k{j}": "x" * 3000 for j in range(4)}
        for i in range(80):  # ~1 MB en un solo lote: el tope duro (0,5 MB) llega a mitad del lote
            assert w.submit(make_event(title=f"e{i}", severity=Severity.LOW, details=relleno))
        assert w.flush(30)
        h = w.health()
        assert 0 < h.written_events < 80 and h.written_events + h.dropped_pressure == 80
        assert h.quarantined == 0 and not h.failed and h.last_error_type is None
        escritos = _leer(env, "SELECT title FROM events ORDER BY id")
        assert [r[0] for r in escritos] == [f"e{i}" for i in range(h.written_events)]  # los primeros
        assert w.submit(make_alert()) and w.flush(10)
    finally:
        assert w.close(30)


# ----------------------------------------------- comandos internos reservados
def test_comandos_externos_no_agotan_los_huecos_internos(env, monkeypatch) -> None:
    w = make_writer(env, batch_size=1)
    liberar, entro = _bloquear(w, monkeypatch)
    w.start()
    try:
        w.submit(make_event(title="primero"))
        assert entro.wait(5)
        externos = [w.submit_command(Heartbeat(NOW)) for _ in range(80)]
        rechazados = [f for f in externos if f.done() and f.exception() is not None]
        assert len(rechazados) == 80 - 56  # 64 - 8 reservados
        assert all("externos" in str(f.exception()) for f in rechazados)
        interno = w.submit_command(RunRetention(NOW), internal=True)
        latido = w.submit_command(Heartbeat(NOW), internal=True)
        assert not interno.done() and not latido.done()  # entran aunque lo externo esté saturado
        assert w.submit(make_event(title="otro"))
        liberar.set()
        assert w.flush(30)  # la barrera interna tampoco falla rápido
        assert interno.result(30).purge.events == 0
        assert latido.result(30)
        for f in externos:
            if f not in rechazados:
                f.result(30)
        # liberados los externos, vuelven a caber
        assert w.submit_command(Heartbeat(NOW)).result(30)
    finally:
        liberar.set()
        assert w.close(30)


def test_reserved_internal_slots_valida() -> None:
    from tangie.storage.writer import BatchWriter

    for bad in (-1, 64, 100):
        with pytest.raises(ValueError):
            BatchWriter(lambda: None, retention=RetentionConfig(), max_db_mb=50,
                        reserved_internal_slots=bad)


# ------------------------------------------------------------ errores al medir el disco
def test_los_fallos_al_medir_el_disco_se_cuentan(env, start, monkeypatch) -> None:
    import shutil

    def falla(path):
        raise OSError("no se puede medir")

    monkeypatch.setattr(shutil, "disk_usage", falla)
    w = start(batch_timeout_seconds=0.05)
    assert w.health().disk_check_errors == 0
    assert w.submit(make_alert()) and w.flush(5)
    h = w.health()
    assert h.disk_check_errors >= 1 and h.pressure_level == 0 and not h.failed  # falla abierto
    assert h.last_error_type == "OSError"
