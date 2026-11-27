"""Pruebas de tangie.storage.db y tangie.storage.migrations."""

import os
import sqlite3

import pytest

from storage_support import Env, count, env, make_event  # noqa: F401
from tangie.common import acl
from tangie.storage import db, migrations
from tangie.storage.db import StorageError, open_read_connection, open_write_connection, query_budget


def _abrir(env: Env, **kw):
    return open_write_connection(env.db_path, env.root, max_db_mb=kw.get("max_db_mb", 50))


# ------------------------------------------------------------- migraciones
def test_version_de_sqlite_soporta_strict() -> None:
    assert sqlite3.sqlite_version_info >= migrations.MIN_SQLITE_VERSION


def test_migracion_fresca(env) -> None:
    conn, report = _abrir(env)
    with conn:
        assert report.schema_version == migrations.LATEST_VERSION == 1
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 1
        names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert {
            "events", "alerts", "alert_audit", "devices", "persistence_items",
            "bookmarks", "service_state",
        } <= names
        names = {n for n in names if not n.startswith("sqlite_")}
        strict = {r[1]: r[5] for r in conn.execute("PRAGMA table_list") if r[1] in names}
        assert all(strict[n] == 1 for n in names)


def test_migrar_es_idempotente(env) -> None:
    conn, _ = _abrir(env)
    with conn:
        before = conn.execute("SELECT group_concat(sql) FROM sqlite_master").fetchone()[0]
        assert migrations.migrate(conn) == 1
        assert conn.execute("SELECT group_concat(sql) FROM sqlite_master").fetchone()[0] == before
    conn2, report = _abrir(env)
    with conn2:
        assert not report.recreated and report.schema_version == 1


def test_version_mas_nueva_se_rechaza_sin_tocar(env) -> None:
    conn, _ = _abrir(env)
    conn.execute("PRAGMA user_version = 99")
    conn.close()
    with pytest.raises(StorageError, match="más nuevo"):
        _abrir(env)
    raw = sqlite3.connect(env.db_path)
    assert raw.execute("PRAGMA user_version").fetchone()[0] == 99
    raw.close()
    assert not [f for f in os.listdir(env.data_dir) if "corrupt" in f]


def test_migracion_fallida_hace_rollback(monkeypatch) -> None:
    conn = sqlite3.connect(":memory:", isolation_level=None)
    monkeypatch.setattr(
        migrations, "MIGRATIONS", ((1, "CREATE TABLE a (x INTEGER); CREATE TABLE a (y INTEGER);"),)
    )
    monkeypatch.setattr(migrations, "LATEST_VERSION", 1)
    with pytest.raises(sqlite3.OperationalError):
        migrations.migrate(conn)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()[0] == 0
    assert not conn.in_transaction


def test_split_statements_respeta_triggers() -> None:
    parts = migrations.split_statements(migrations._V1)
    assert sum(p.startswith("CREATE TRIGGER") for p in parts) == 3
    assert all(sqlite3.complete_statement(p) for p in parts)


def test_strict_y_check_rechazan_datos_invalidos(env) -> None:
    conn, _ = _abrir(env)
    with conn:
        base = (
            "INSERT INTO events (event_uid, source, time_ms, received_ms, category, severity, "
            "title, details_json) VALUES (?, 's', ?, 0, 'red', ?, 't', '{}')"
        )
        conn.execute(base, ("a" * 32, 1, 4))
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(base, ("b" * 32, 1, 5))
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(base, ("c" * 32, 1, -1))
        with pytest.raises(sqlite3.IntegrityError):  # STRICT: texto no numérico en INTEGER
            conn.execute(base, ("d" * 32, "no es número", 1))
        with pytest.raises(sqlite3.IntegrityError):  # event_uid único
            conn.execute(base, ("a" * 32, 1, 1))
        alert = (
            "INSERT INTO alerts (rule_id, title, category, severity, group_key_hash, "
            "evidence_json, evidence_last_json, status, first_seen_ms, last_seen_ms, updated_ms, "
            "created_ms, last_ingest_ms) "
            "VALUES ('TG-AAA-001', 't', 'red', 1, 'h', '{}', '{}', ?, 0, 0, 0, 0, 0)"
        )
        conn.execute(alert, ("nueva",))
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(alert, ("inventado",))
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO persistence_items VALUES ('otro', 'k', 'h', 'd', 0, 0)"
            )


def test_indice_canal_registro_no_es_unico(env) -> None:
    conn, _ = _abrir(env)
    with conn:
        base = (
            "INSERT INTO events (event_uid, source, channel, record_id, time_ms, received_ms, "
            "category, severity, title, details_json) VALUES (?, 's', ?, ?, 0, 0, 'red', 0, 't', '{}')"
        )
        conn.execute(base, ("a" * 32, "Sec", 1))
        conn.execute(base, ("b" * 32, "Sec", 1))  # el RecordID puede reutilizarse
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(base, ("a" * 32, "Sec", 2))  # event_uid sí es único
        assert conn.execute("PRAGMA index_list(events)").fetchall()
        info = {r[1]: r[2] for r in conn.execute("PRAGMA index_list(events)")}
        assert info["ix_events_channel_record"] == 0


def test_auditoria_es_solo_anexado(env) -> None:
    conn, _ = _abrir(env)
    with conn:
        conn.execute(
            "INSERT INTO alert_audit (alert_id, time_ms, old_status, new_status) "
            "VALUES (1, 0, 'nueva', 'revisada')"
        )
        with pytest.raises(sqlite3.IntegrityError, match="solo anexado"):
            conn.execute("UPDATE alert_audit SET comment = 'x'")
        with pytest.raises(sqlite3.IntegrityError, match="solo anexado"):
            conn.execute("DELETE FROM alert_audit")
        assert count(conn, "alert_audit") == 1


# ------------------------------------------------------------------ pragmas
def test_pragmas_aplicados(env) -> None:
    conn, _ = _abrir(env, max_db_mb=50)
    with conn:
        one = lambda q: conn.execute(q).fetchone()[0]  # noqa: E731
        assert one("PRAGMA journal_mode") == "wal"
        assert one("PRAGMA synchronous") == 2  # FULL
        assert one("PRAGMA foreign_keys") == 1
        assert one("PRAGMA trusted_schema") == 0
        assert one("PRAGMA cell_size_check") == 1
        assert one("PRAGMA busy_timeout") == 5000
        assert one("PRAGMA journal_size_limit") == 67108864
        assert one("PRAGMA auto_vacuum") == 2  # INCREMENTAL
        assert one("PRAGMA max_page_count") == 50 * 1024 * 1024 // one("PRAGMA page_size")
        assert conn.isolation_level is None


def test_max_db_mb_invalido(env) -> None:
    for bad in (0, -1, True, 1.5):
        with pytest.raises(StorageError):
            _abrir(env, max_db_mb=bad)


def test_conexion_de_escritura_es_de_un_solo_hilo(env) -> None:
    import threading

    conn, _ = _abrir(env)
    errores: list[BaseException] = []

    def usar() -> None:
        try:
            conn.execute("SELECT 1")
        except sqlite3.ProgrammingError as exc:
            errores.append(exc)

    t = threading.Thread(target=usar)
    t.start()
    t.join(30)
    conn.close()
    assert errores


def test_extensiones_desactivadas(env) -> None:
    conn, _ = _abrir(env)
    with conn:
        if hasattr(conn, "enable_load_extension"):
            with pytest.raises(sqlite3.OperationalError):
                conn.execute("SELECT load_extension('x')")


# ------------------------------------------------------ verificación de ACL
def test_se_verifican_cadena_y_ficheros(env, monkeypatch) -> None:
    chains: list[tuple[str, str]] = []
    paths: list[str] = []
    real_chain, real_path = acl.verify_secure_chain, acl.verify_private_path
    monkeypatch.setattr(
        acl, "verify_secure_chain", lambda p, r: (chains.append((p, r)), real_chain(p, r))[1]
    )
    monkeypatch.setattr(acl, "verify_private_path", lambda p: (paths.append(p), real_path(p))[1])
    conn, _ = _abrir(env)
    conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
    conn.close()
    assert chains == [(env.data_dir, env.root)]
    assert env.db_path in paths
    # en una segunda apertura la base existe y se verifica antes y después de abrirla
    paths.clear()
    _abrir(env)[0].close()
    assert paths.count(env.db_path) >= 2


def test_se_verifican_wal_y_shm(env, monkeypatch) -> None:
    conn, _ = _abrir(env)
    conn.execute("CREATE TABLE IF NOT EXISTS t_x (a)")  # asegura que existan -wal/-shm
    paths: list[str] = []
    real = acl.verify_private_path
    monkeypatch.setattr(acl, "verify_private_path", lambda p: (paths.append(p), real(p))[1])
    conn2, _ = _abrir(env)
    conn2.close()
    conn.close()
    assert env.db_path + "-wal" in paths and env.db_path + "-shm" in paths


def test_cadena_insegura_propaga(tmp_path) -> None:
    (tmp_path / "data").mkdir()  # sin anular _check_sd: el propietario es el usuario
    with pytest.raises(acl.InsecurePathError):
        open_write_connection(str(tmp_path / "data" / "x.db"), str(tmp_path), max_db_mb=50)
    assert not (tmp_path / "data" / "x.db").exists()
    with pytest.raises(acl.InsecurePathError):
        open_read_connection(str(tmp_path / "data" / "x.db"), str(tmp_path))


def test_fichero_inseguro_propaga(env, monkeypatch) -> None:
    _abrir(env)[0].close()

    def falla(path: str) -> None:
        raise acl.InsecurePathError("fichero inseguro")

    monkeypatch.setattr(acl, "verify_private_path", falla)
    with pytest.raises(acl.InsecurePathError):
        _abrir(env)
    with pytest.raises(acl.InsecurePathError):
        open_read_connection(env.db_path, env.root)


# ---------------------------------------------------- cuarentena (corrupta)
def _bytes(path: str) -> bytes:
    with open(path, "rb") as fh:
        return fh.read()


def test_quick_check_fallido_renombra_y_recrea(env, monkeypatch) -> None:
    conn, _ = _abrir(env)
    conn.execute("PRAGMA user_version")
    conn.execute("INSERT INTO service_state VALUES ('k', 'v', 0)")
    conn.close()
    original = _bytes(env.db_path)
    llamadas = []
    real = db._integrity_problem

    def simulada(c):
        llamadas.append(1)
        return "fallo simulado" if len(llamadas) == 1 else real(c)

    monkeypatch.setattr(db, "_integrity_problem", simulada)
    conn, report = _abrir(env)
    with conn:
        assert report.recreated and report.reason == "fallo simulado"
        assert report.quarantine_path and os.path.exists(report.quarantine_path)
        assert os.path.basename(report.quarantine_path).startswith("tangie.db.corrupt-")
        assert _bytes(report.quarantine_path)[:15] == b"SQLite format 3"
        assert len(_bytes(report.quarantine_path)) == len(original)
        viejo = sqlite3.connect(report.quarantine_path)  # los datos originales siguen ahí
        assert viejo.execute("SELECT value FROM service_state WHERE key = 'k'").fetchone()[0] == "v"
        viejo.close()
        assert conn.execute("SELECT COUNT(*) FROM service_state WHERE key = 'k'").fetchone()[0] == 0
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 1


def test_fichero_no_sqlite_se_pone_en_cuarentena(env) -> None:
    contenido = b"esto no es una base sqlite" * 50
    with open(env.db_path, "wb") as fh:
        fh.write(contenido)
    conn, report = _abrir(env)
    conn.close()
    assert report.recreated
    assert _bytes(report.quarantine_path) == contenido
    assert _bytes(env.db_path)[:15] == b"SQLite format 3"


def test_cuarentena_renombra_los_tres_ficheros(env) -> None:
    for suffix, data in (("", b"db"), ("-wal", b"wal"), ("-shm", b"shm")):
        with open(env.db_path + suffix, "wb") as fh:
            fh.write(data)
    principal = db._quarantine_files(env.db_path)
    names = sorted(os.listdir(env.data_dir))
    assert len(names) == 3 and not any(n in ("tangie.db", "tangie.db-wal") for n in names)
    assert any(n.startswith("tangie.db-wal.corrupt-") for n in names)
    assert any(n.startswith("tangie.db-shm.corrupt-") for n in names)
    assert _bytes(principal) == b"db"


def test_cuarentena_revierte_si_falla(env, monkeypatch) -> None:
    for suffix in ("", "-wal"):
        with open(env.db_path + suffix, "wb") as fh:
            fh.write(b"x")
    real = os.rename
    llamadas = []

    def falla_la_segunda(src, dst):
        llamadas.append(src)
        if len(llamadas) == 2:
            raise PermissionError("bloqueado")
        return real(src, dst)

    monkeypatch.setattr(os, "rename", falla_la_segunda)
    with pytest.raises(StorageError):
        db._quarantine_files(env.db_path)
    monkeypatch.undo()
    assert sorted(os.listdir(env.data_dir)) == ["tangie.db", "tangie.db-wal"]


def test_nunca_se_borra_ante_reintento_sin_exito(env, monkeypatch) -> None:
    _abrir(env)[0].close()
    monkeypatch.setattr(db, "_integrity_problem", lambda c: "siempre falla")
    with pytest.raises(StorageError, match="recreada"):
        _abrir(env)
    assert any(".corrupt-" in n for n in os.listdir(env.data_dir))


def test_cuarentena_no_sobrescribe_existentes(env) -> None:
    for _ in range(2):
        with open(env.db_path, "wb") as fh:
            fh.write(b"basura" * 100)
        _abrir(env)[0].close()
    corrupt = [n for n in os.listdir(env.data_dir) if n.startswith("tangie.db.corrupt-")]
    assert len(corrupt) == 2


# ------------------------------------------------------------ solo lectura
def test_conexion_de_lectura(env) -> None:
    w, _ = _abrir(env)
    w.execute("INSERT INTO service_state VALUES ('k', 'v', 0)")
    r = open_read_connection(env.db_path, env.root)
    with r:
        one = lambda q: r.execute(q).fetchone()[0]  # noqa: E731
        assert one("PRAGMA query_only") == 1
        assert one("PRAGMA trusted_schema") == 0
        assert one("PRAGMA busy_timeout") == 5000
        assert r.execute("SELECT value FROM service_state WHERE key = 'k'").fetchone()[0] == "v"
        with pytest.raises(sqlite3.OperationalError):
            r.execute("INSERT INTO service_state VALUES ('x', 'y', 0)")
        with pytest.raises(sqlite3.OperationalError):
            r.execute("CREATE TABLE zz (a)")
    w.close()


def test_lectura_de_base_inexistente(env) -> None:
    with pytest.raises((acl.InsecurePathError, StorageError)):
        open_read_connection(env.db_path, env.root)


_LENTA = (
    "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 100000000) "
    "SELECT COUNT(*) FROM c"
)


def test_presupuesto_de_tiempo_aborta(env) -> None:
    _abrir(env)[0].close()
    r = open_read_connection(env.db_path, env.root)
    with r:
        with pytest.raises(StorageError, match="consulta excedió el tiempo"):
            with query_budget(r, 0.2):
                r.execute(_LENTA).fetchall()
        # tras abortar, la conexión sigue usable y sin manejador de progreso
        assert r.execute("SELECT 1").fetchone()[0] == 1
        assert r.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0


def test_presupuesto_no_interfiere_si_basta(env) -> None:
    _abrir(env)[0].close()
    r = open_read_connection(env.db_path, env.root)
    with r, query_budget(r, 5):
        assert r.execute("SELECT 1").fetchone()[0] == 1


def test_presupuesto_otros_errores_pasan(env) -> None:
    _abrir(env)[0].close()
    r = open_read_connection(env.db_path, env.root)
    with r:
        with pytest.raises(sqlite3.OperationalError, match="no such table"):
            with query_budget(r, 5):
                r.execute("SELECT * FROM no_existe")


def test_presupuesto_invalido(env) -> None:
    _abrir(env)[0].close()
    r = open_read_connection(env.db_path, env.root)
    with r:
        for bad in (0, -1, True, "2", 10**6):
            with pytest.raises(StorageError):
                with query_budget(r, bad):
                    pass


def test_lector_ve_datos_confirmados_con_escritor_abierto(env) -> None:
    w, _ = _abrir(env)
    w.execute("INSERT INTO service_state VALUES ('k', 'v', 0)")
    r = open_read_connection(env.db_path, env.root)
    with r:
        assert r.execute("SELECT COUNT(*) FROM service_state WHERE key = 'k'").fetchone()[0] == 1
    w.close()


def test_no_se_usa_load_extension_en_codigo() -> None:
    import pathlib

    for p in pathlib.Path(db.__file__).parent.glob("*.py"):
        text = p.read_text(encoding="utf-8")
        assert "enable_load_extension(True" not in text


# ------------------------------------------------ confidencialidad (SEC-07)
def test_se_exige_acceso_privado_en_directorio_base_y_auxiliares(env, monkeypatch) -> None:
    _abrir(env)[0].close()
    vistos: list[str] = []
    real = acl.verify_private_path
    monkeypatch.setattr(acl, "verify_private_path", lambda p: (vistos.append(p), real(p))[1])
    _abrir(env)[0].close()
    assert env.data_dir in vistos and env.db_path in vistos
    vistos.clear()
    conn, _ = _abrir(env)  # con la conexión abierta existen -wal y -shm
    r = open_read_connection(env.db_path, env.root)
    r.close()
    conn.close()
    assert env.data_dir in vistos and env.db_path in vistos
    assert env.db_path + "-wal" in vistos and env.db_path + "-shm" in vistos


def test_lector_rechaza_auxiliar_con_acceso_de_usuarios(env, monkeypatch) -> None:
    w, _ = _abrir(env)
    real = acl.verify_private_path

    def solo_el_wal_es_publico(path: str) -> None:
        if path.endswith("-wal"):
            raise acl.InsecurePathError("Usuarios puede leer el WAL")
        real(path)

    monkeypatch.setattr(acl, "verify_private_path", solo_el_wal_es_publico)
    with pytest.raises(acl.InsecurePathError):
        open_read_connection(env.db_path, env.root)
    with pytest.raises(acl.InsecurePathError):
        _abrir(env)
    w.close()


def test_directorio_de_datos_no_privado_se_rechaza(env, monkeypatch) -> None:
    def rechaza_dir(path: str) -> None:
        if path == env.data_dir:
            raise acl.InsecurePathError("directorio legible por Usuarios")

    monkeypatch.setattr(acl, "verify_private_path", rechaza_dir)
    with pytest.raises(acl.InsecurePathError):
        _abrir(env)
    with pytest.raises(acl.InsecurePathError):
        open_read_connection(env.db_path, env.root)
    assert not os.path.exists(env.db_path)


# ------------------------------------------------ arranque y esquema (SEC-08/11)
def test_demasiadas_copias_danadas_falla_cerrado(env) -> None:
    for n in range(3):
        with open(env.db_path + f".corrupt-2026010{n}T000000Z", "wb") as fh:
            fh.write(b"viejo")
    contenido = b"no es sqlite" * 20
    with open(env.db_path, "wb") as fh:
        fh.write(contenido)
    with pytest.raises(StorageError, match="demasiadas"):
        _abrir(env)
    assert _bytes(env.db_path) == contenido  # no se tocó
    assert len([n for n in os.listdir(env.data_dir) if ".corrupt-" in n]) == 3


def test_dos_copias_previas_todavia_permiten_recrear(env) -> None:
    for n in range(2):
        with open(env.db_path + f".corrupt-2026010{n}T000000Z", "wb") as fh:
            fh.write(b"viejo")
    with open(env.db_path, "wb") as fh:
        fh.write(b"no es sqlite" * 20)
    conn, report = _abrir(env)
    conn.close()
    assert report.recreated


def test_temp_store_en_memoria(env) -> None:
    conn, _ = _abrir(env)
    with conn:
        assert conn.execute("PRAGMA temp_store").fetchone()[0] == 2
    r = open_read_connection(env.db_path, env.root)
    with r:
        assert r.execute("PRAGMA temp_store").fetchone()[0] == 2
    conn2, _ = _abrir(env)
    conn2.close()


def test_modo_defensivo_obligatorio(env, monkeypatch) -> None:
    monkeypatch.delattr(sqlite3, "SQLITE_DBCONFIG_DEFENSIVE")
    with pytest.raises(StorageError, match="defensivo"):
        _abrir(env)


def test_modo_defensivo_activo(env) -> None:
    conn, _ = _abrir(env)
    with conn:
        assert conn.getconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE) is True


@pytest.mark.parametrize("trigger", ["trg_alert_audit_no_update", "trg_alert_audit_no_delete",
                                     "trg_alert_audit_no_replace"])
def test_falta_un_disparador_de_auditoria(env, trigger) -> None:
    conn, _ = _abrir(env)
    conn.execute("DROP TRIGGER " + trigger)  # nombre fijo de la lista parametrizada
    conn.close()
    with pytest.raises(StorageError, match="Esquema alterado"):
        _abrir(env)
    with pytest.raises(StorageError, match="Esquema alterado"):
        open_read_connection(env.db_path, env.root)


def test_insert_de_evento_solo_ignora_duplicados_de_uid(env) -> None:
    from tangie.storage import writer as writer_mod

    conn, _ = _abrir(env)
    with conn:
        fila = ("a" * 32, "s", None, None, 1, 1, "red", 1, "t", "{}")
        assert conn.execute(writer_mod._INSERT_EVENT, fila).rowcount == 1
        assert conn.execute(writer_mod._INSERT_EVENT, fila).rowcount == 0  # ON CONFLICT DO NOTHING
        malo = ("b" * 32, "s", None, None, 1, 1, "red", 9, "t", "{}")  # severidad fuera de rango
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(writer_mod._INSERT_EVENT, malo)
        nulo = ("c" * 32, None, None, None, 1, 1, "red", 1, "t", "{}")  # source NOT NULL
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(writer_mod._INSERT_EVENT, nulo)
        assert count(conn, "events") == 1


def test_autoincrement_en_alertas_y_auditoria(env) -> None:
    conn, _ = _abrir(env)
    with conn:
        for tabla in ("alerts", "alert_audit"):
            sql = conn.execute("SELECT sql FROM sqlite_master WHERE name = ?", (tabla,)).fetchone()[0]
            assert "AUTOINCREMENT" in sql
