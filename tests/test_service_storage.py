"""Cambios de almacenamiento de H1g: ``submit_result``, marca de canal por presión, comando de estado y ayudas de lectura."""

from __future__ import annotations

import sqlite3

import pytest

from storage_support import (  # noqa: F401
    NOW,
    Env,
    count,
    env,
    make_alert,
    make_event,
    make_writer,
)
from tangie.common.models import Severity
from tangie.storage import db, repository
from tangie.storage.commands import (
    SERVICE_STATE_KEYS,
    Heartbeat,
    SetServiceState,
    set_service_state,
)
from tangie.storage.errors import InvalidQueryError, StorageError
from tangie.storage.records import BookmarkRecord, DeviceRecord, PersistenceRecord
from tangie.storage.writer import SUBMIT_ACCEPTED, SUBMIT_PRESSURE, SUBMIT_REJECTED


def _read(env_, sql: str):
    conn = db.open_read_connection(env_.db_path, env_.root)
    try:
        return conn.execute(sql).fetchall()
    finally:
        conn.close()


def _seed_pressure(env_, value: str) -> None:
    pre, _ = db.open_write_connection(env_.db_path, env_.root, max_db_mb=50)
    pre.execute("INSERT INTO service_state VALUES ('storage_pressure', ?, 0)", (value,))
    pre.close()


# --------------------------------------------------------------- submit_result
def test_submit_result_acepta_y_submit_sigue_devolviendo_bool(env) -> None:
    w = make_writer(env)
    w.start()
    try:
        assert w.submit_result(make_event(severity=Severity.MEDIUM)) == SUBMIT_ACCEPTED
        assert w.submit(make_event(severity=Severity.MEDIUM, title="b")) is True
        assert w.flush(5) and w.health().written_events == 2
    finally:
        assert w.close(10)


def test_rechazo_de_quien_reintenta_no_descarta_ni_marca_el_canal(env) -> None:
    w = make_writer(env)  # sin arrancar: no acepta nada
    ev = make_event(severity=Severity.HIGH, channel="Sec", record_id=1)
    assert w.submit_result(ev, will_retry=True) == SUBMIT_REJECTED
    h = w.health()
    assert h.rejected == 1 and h.dropped == 0 and not w.tainted_channels()
    # quien no reintenta sigue marcando el canal (política anterior)
    assert w.submit_result(ev) == SUBMIT_REJECTED
    assert w.health().dropped == 1 and w.tainted_channels() == frozenset({"Sec"})
    w.clear_channel_taint("Sec")
    assert not w.tainted_channels()


def test_presion_dura_con_reintento_cuenta_rechazados_no_descartes(env) -> None:
    _seed_pressure(env, "hard:ya")
    w = make_writer(env)
    w.start()
    try:
        assert w.health().pressure_level == 2
        info = make_event(severity=Severity.INFO, channel="Sec", record_id=1)
        assert w.submit_result(info, will_retry=True) == SUBMIT_PRESSURE
        h = w.health()
        assert h.rejected == 1 and h.dropped_pressure == 0 and not w.tainted_channels()
        assert w.submit_result(info) == SUBMIT_PRESSURE  # sin reintento: es un descarte
        assert w.health().dropped_pressure == 1
        # SEC-01: un evento Media+ se acepta aunque haya presión dura
        crit = make_event(severity=Severity.CRITICAL, channel="Sec", record_id=2)
        assert w.submit_result(crit, will_retry=True) == SUBMIT_ACCEPTED
        assert w.submit_result(make_alert(), will_retry=True) == SUBMIT_ACCEPTED
        assert w.flush(5) and w.health().written_events == 1 and not w.tainted_channels()
    finally:
        assert w.close(10)


def test_inundacion_con_presion_dura_no_bloquea_el_canal(env) -> None:
    _seed_pressure(env, "hard:ya")
    w = make_writer(env)
    w.start()
    try:
        for i in range(300):  # un no administrador llena el disco: el canal debe seguir viéndose
            assert w.submit_result(make_event(severity=Severity.INFO, channel="Sec", record_id=i), will_retry=True) == SUBMIT_PRESSURE
        later = make_event(severity=Severity.HIGH, title="importante", channel="Sec", record_id=10_000)
        assert w.submit(later) and w.submit(BookmarkRecord("Sec", "<b/>")) and w.flush(5)
        assert _read(env, "SELECT title FROM events") == [("importante",)]
        assert _read(env, "SELECT COUNT(*) FROM bookmarks") == [(1,)] and not w.tainted_channels()
    finally:
        assert w.close(10)


def test_sec13_el_tope_de_los_eventos_media_deja_el_60_por_ciento_de_la_reserva_a_las_alertas(env) -> None:
    from tangie.storage.retention import important_ceiling, pressure_thresholds

    cap = 1024 * 1024
    soft, hard, _ = pressure_thresholds(cap)
    reserve = cap - hard
    assert important_ceiling(cap) == pytest.approx(hard + 0.4 * reserve)
    assert hard < important_ceiling(cap) < cap

    w = make_writer(env, max_db_mb=1, batch_size=1, batch_timeout_seconds=0.05, queue_size=2000)
    w.start()
    relleno = {f"k{j}": "x" * 3000 for j in range(4)}
    try:
        n = 0
        while w.health().important_dropped == 0 and n < 300:  # inunda con eventos Alta hasta el tope
            assert w.submit(
                make_event(title=f"h{n}", severity=Severity.HIGH, details={**relleno, "i": str(n)}, channel="Sec", record_id=n + 1),
                timeout=5,
            )
            if n % 5 == 0:
                assert w.flush(10)
            n += 1
        assert w.flush(10)
        h = w.health()
        assert h.important_dropped > 0, "no se llegó al tope"
        assert w.tainted_channels() == frozenset({"Sec"})  # el canal se marca: se releerá
        # a partir de aquí las alertas, la manipulación y el resto siguen entrando en el 60 % reservado
        for i in range(20):
            assert w.submit(make_alert(rule_id=f"TG-PRO-{i:03d}", group=f"{i:064x}", is_tamper=(i % 2 == 0)))
        assert w.submit(DeviceRecord("10.0.0.2", "aa:bb:cc:dd:ee:ff"))
        assert w.submit(BookmarkRecord("Otro", "<o/>"))
        assert not w.submit(make_event(title="info", severity=Severity.INFO))  # rechazados al enviar: avanzan
        assert not w.submit(make_event(title="low", severity=Severity.LOW))
        assert w.flush(10)
        h = w.health()
        assert h.written_alerts == 20 and h.quarantined == 0 and not h.failed
        assert h.last_error_type is None  # nunca se llegó a SQLITE_FULL
        assert _read(env, "SELECT COUNT(*) FROM alerts") == [(20,)]
        assert _read(env, "SELECT COUNT(*) FROM bookmarks") == [(1,)]  # solo el de "Otro": el de "Sec" está retenido
        titles = {r[0] for r in _read(env, "SELECT title FROM events")}
        assert "info" not in titles and "low" not in titles  # Info/Low siguen descartándose (y avanzan)
        ((paginas,),) = _read(env, "PRAGMA page_count")
        assert paginas * 4096 <= cap
        # "replay": al bajar la presión se quita la marca y el canal vuelve a avanzar
        with w._lock:
            w._pressure = 0
        w.clear_channel_taint("Sec")
        assert w.submit(BookmarkRecord("Sec", "<s/>")) and w.flush(10)
        assert _read(env, "SELECT bookmark_xml FROM bookmarks WHERE channel='Sec'") == [("<s/>",)]
    finally:
        assert w.close(30)


def test_sec13_el_cupo_de_bytes_de_la_canalizacion_descarta_sin_bloquear_la_cola() -> None:
    from service_support import FakeEngine, FakeWriter, Mono, alert, obs
    from tangie.service.pipeline import IMPORTANT_BYTES_BURST, Pipeline, Quota

    writer = FakeWriter()
    writer.pressure_level = 1
    pipe = Pipeline(
        FakeEngine(lambda o: [alert(o, Severity.HIGH)] if o.fields.get("k") == "malo" else []),
        writer, mono=Mono(), quotas={"powershell": Quota(1e9, 10**6), "sysmon": Quota(1e9, 10**6)},
    )  # fmt: skip
    big = "x" * 2000
    accepted = dropped = 0
    for i in range(2000):
        o = obs("powershell", 4104, {"k": "malo", "ScriptBlockText": big, "n": str(i)})
        assert pipe.submit_observation(o) is True  # nunca devuelve False: no hay bloqueo de cabeza
    dropped = pipe.stats().important_throttled
    assert dropped > 0 and len(writer.important_drops) == dropped
    assert len(writer.events()) < 2000 and len(writer.alerts()) == 2000  # las alertas siempre se entregan
    assert len(writer.events()) * 8000 <= IMPORTANT_BYTES_BURST * 2  # el cupo acota los bytes de eventos
    assert writer.tainted == {"Tangie-EDR"}  # el canal de esos eventos queda marcado
    # otro origen conserva su propio cupo, y sin presión no hay cupo
    assert pipe.submit_observation(obs("sysmon", 1, {"k": "malo"})) is True
    assert pipe.stats().important_throttled == dropped
    writer.pressure_level = 0
    before = len(writer.events())
    for i in range(50):
        assert pipe.submit_observation(obs("powershell", 4104, {"k": "malo", "ScriptBlockText": big, "n": f"z{i}"}))
    assert len(writer.events()) == before + 50 and pipe.stats().important_throttled == dropped


def test_sec13_las_fuentes_sinteticas_no_tienen_cupo_de_bytes() -> None:
    from service_support import FakeEngine, FakeWriter, Mono, alert, obs
    from tangie.service.pipeline import Pipeline

    writer = FakeWriter()
    writer.pressure_level = 2
    pipe = Pipeline(FakeEngine(lambda o: [alert(o, Severity.HIGH)]), writer, mono=Mono())
    for i in range(100):
        assert pipe.submit_observation(obs("tamper", 7, {"Detail": "x" * 3000, "n": str(i)}))
    assert pipe.stats().important_throttled == 0 and len(writer.events()) == 100


def _llena(monkeypatch) -> None:
    from tangie.storage import writer as writer_mod

    real = writer_mod._write_item

    def full(conn_, item, now_ms, dedup_ms):
        if isinstance(item, writer_mod.EventRecord):
            raise sqlite3.OperationalError("database or disk is full")
        return real(conn_, item, now_ms, dedup_ms)

    monkeypatch.setattr(writer_mod, "_write_item", full)


def test_sqlite_full_real_marca_el_canal_solo_para_eventos_media_o_mas(env, monkeypatch) -> None:
    w = make_writer(env, batch_size=100, batch_timeout_seconds=0.05)
    monkeypatch.setattr(w, "_maybe_check_pressure", lambda force=False: None)
    _llena(monkeypatch)
    w.start()
    try:
        assert w.submit(make_event(severity=Severity.INFO, channel="Low", record_id=1))
        assert w.submit(make_event(severity=Severity.MEDIUM, channel="Sec", record_id=1))
        assert w.flush(10)
        assert w.tainted_channels() == frozenset({"Sec"})  # SEC-03
        assert w.submit(BookmarkRecord("Sec", "<b/>")) and w.submit(BookmarkRecord("Low", "<l/>")) and w.flush(5)
        assert _read(env, "SELECT channel FROM bookmarks") == [("Low",)]
        h = w.health()
        assert h.bookmarks_held == 1 and h.dropped == 0  # SEC-07
    finally:
        assert w.close(10)


class _NullConn:
    def execute(self, *args):
        return None


class _FullOnExit:
    def __enter__(self):
        return None

    def __exit__(self, *args):
        raise sqlite3.OperationalError("database or disk is full")


def _row_writer(env, monkeypatch, apply):
    """Escritor sin arrancar con una conexión falsa para probar ``_row_by_row`` sin hilos."""
    from tangie.storage import writer as writer_mod

    w = make_writer(env)
    w._conn = _NullConn()
    monkeypatch.setattr(w, "_apply", apply)
    return w, writer_mod


def test_sqlite_full_fila_a_fila_marca_el_canal(env, monkeypatch) -> None:
    import contextlib

    def apply(conn, item, now_ms):
        raise sqlite3.OperationalError("database or disk is full")

    w, writer_mod = _row_writer(env, monkeypatch, apply)
    monkeypatch.setattr(writer_mod, "write_transaction", lambda conn: contextlib.nullcontext())
    w._row_by_row(
        [
            make_event(severity=Severity.HIGH, channel="Sec", record_id=1),
            make_event(severity=Severity.INFO, channel="Low", record_id=1),
        ]
    )
    assert w.tainted_channels() == frozenset({"Sec"}) and w.health().dropped == 2


def test_sqlite_full_en_el_commit_marca_los_canales_de_lo_perdido(env, monkeypatch) -> None:
    w, writer_mod = _row_writer(env, monkeypatch, lambda conn, item, now_ms: "event")
    monkeypatch.setattr(writer_mod, "write_transaction", lambda conn: _FullOnExit())
    w._row_by_row(
        [
            make_event(severity=Severity.CRITICAL, channel="Sec", record_id=1),
            make_event(severity=Severity.LOW, channel="Low", record_id=1),
        ]
    )
    assert w.tainted_channels() == frozenset({"Sec"}) and w.health().dropped == 2


def test_evento_info_perdido_por_presion_no_marca_el_canal(env, monkeypatch) -> None:
    w = make_writer(env, batch_size=100, batch_timeout_seconds=0.05)
    monkeypatch.setattr(w, "_maybe_check_pressure", lambda force=False: None)
    w.start()
    try:
        with w._lock:
            w._pressure = 2
        w._queue.put((10, make_event(severity=Severity.INFO, channel="Sec", record_id=1)))
        with w._lock:
            w._accepted += 1
        assert w.flush(10)
        assert not w.tainted_channels() and w.health().dropped_pressure == 1
    finally:
        assert w.close(10)



# ------------------------------------------------------------ SetServiceState
def test_set_service_state_valida_la_clave_y_el_valor() -> None:
    assert SERVICE_STATE_KEYS == {"persistence_learned_kinds", "network_learned"}
    with pytest.raises(ValueError):
        SetServiceState("last_seen", "x")  # last_seen es del latido
    with pytest.raises(ValueError):
        SetServiceState("storage_pressure", "x")
    with pytest.raises(ValueError):
        SetServiceState("network_learned", 1)  # type: ignore[arg-type]
    assert SetServiceState("network_learned", "1\n\x00").value == "1"


def test_set_service_state_se_ejecuta_en_el_escritor(env) -> None:
    w = make_writer(env)
    w.start()
    try:
        assert w.submit_command(SetServiceState("persistence_learned_kinds", "run_key,service"), internal=True).result(5) == "run_key,service"
        assert w.submit_command(SetServiceState("persistence_learned_kinds", "run_key"), internal=True).result(5) == "run_key"
        assert w.submit_command(SetServiceState("network_learned", "1"), internal=True).result(5) == "1"
        assert w.submit_command(Heartbeat(NOW), internal=True).result(5)
    finally:
        assert w.close(10)
    rows = dict(_read(env, "SELECT key, value FROM service_state"))
    assert rows["persistence_learned_kinds"] == "run_key" and rows["network_learned"] == "1"


def test_set_service_state_usa_parametros_enlazados(env) -> None:
    conn, _ = db.open_write_connection(env.db_path, env.root, max_db_mb=50)
    try:
        evil = "x'); DROP TABLE alerts; --"
        set_service_state(conn, SetServiceState("network_learned", evil), 1)
        assert conn.execute("SELECT value FROM service_state WHERE key='network_learned'").fetchone()[0] == evil
        assert conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 0  # la tabla sigue ahí
    finally:
        conn.close()


# ------------------------------------------------------- ayudas de lectura
def test_list_persistence_items_device_map_y_estado(env) -> None:
    conn, _ = db.open_write_connection(env.db_path, env.root, max_db_mb=50)
    conn.close()
    w = make_writer(env)
    w.start()
    try:
        assert w.submit(PersistenceRecord("service", "Spooler", "a" * 64, "data"))
        assert w.submit(PersistenceRecord("run_key", "HKLM\\Run\\x", "b" * 64, "data"))
        assert w.submit(DeviceRecord("192.168.1.5", "aa:bb:cc:dd:ee:ff", "pc"))
        assert w.submit(DeviceRecord("192.168.1.6", "aa:bb:cc:dd:ee:00"))
        assert w.submit_command(SetServiceState("network_learned", "1"), internal=True).result(5)
        assert w.flush(5)
    finally:
        assert w.close(10)
    conn = db.open_read_connection(env.db_path, env.root)
    try:
        items = repository.list_persistence_items(conn)
        assert items == {("run_key", "HKLM\\Run\\x"): "b" * 64, ("service", "Spooler"): "a" * 64}
        assert repository.list_persistence_items(conn, limit=1) == {("run_key", "HKLM\\Run\\x"): "b" * 64}
        devices = repository.device_map(conn)
        assert devices == {"192.168.1.5": ("aa:bb:cc:dd:ee:ff", "pc"), "192.168.1.6": ("aa:bb:cc:dd:ee:00", None)}
        assert len(repository.device_map(conn, limit=1)) == 1
        assert repository.get_service_state(conn, "network_learned") == "1"
        assert repository.get_service_state(conn, "no_existe") is None
    finally:
        conn.close()


@pytest.mark.parametrize("bad", [0, -1, 10**9, "5", True, None])
def test_los_limites_de_las_ayudas_se_validan(bad) -> None:
    conn = sqlite3.connect(":memory:", isolation_level=None)
    try:
        with pytest.raises(InvalidQueryError):
            repository.list_persistence_items(conn, limit=bad)
        with pytest.raises(InvalidQueryError):
            repository.device_map(conn, limit=bad)
    finally:
        conn.close()


def test_get_service_state_valida_la_clave() -> None:
    conn = sqlite3.connect(":memory:", isolation_level=None)
    try:
        for bad in ("", "x" * 200, 5):
            with pytest.raises(InvalidQueryError):
                repository.get_service_state(conn, bad)  # type: ignore[arg-type]
    finally:
        conn.close()


def test_las_ayudas_son_de_solo_lectura_y_con_parametros(env) -> None:
    conn, _ = db.open_write_connection(env.db_path, env.root, max_db_mb=50)
    conn.close()
    ro = db.open_read_connection(env.db_path, env.root)
    try:
        assert repository.get_service_state(ro, "x' OR '1'='1") is None
        with pytest.raises(sqlite3.OperationalError):
            ro.execute("INSERT INTO service_state VALUES ('a', 'b', 0)")
    finally:
        ro.close()
