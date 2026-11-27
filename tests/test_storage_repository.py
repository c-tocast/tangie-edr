"""Pruebas de tangie.storage.repository y tangie.storage.bookmarks."""

import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from storage_support import NOW, conn, count, env, make_alert, make_event  # noqa: F401
from tangie.common.models import Category, Severity
from tangie.storage import repository as repo
from tangie.storage.bookmarks import load_bookmarks
from tangie.storage.commands import Actor, SetAlertStatus, set_alert_status
from tangie.storage.db import StorageError, open_read_connection
from tangie.storage.errors import InvalidQueryError
from tangie.storage.records import DeviceRecord, to_ms
from storage_support import put  # noqa: E402

ACTOR = Actor("S-1", "n", 1, "i")


@pytest.fixture
def lector(env, conn):
    r = open_read_connection(env.db_path, env.root)
    yield r
    r.close()


def _tx(conn, items) -> None:
    conn.execute("BEGIN IMMEDIATE")
    for item, dedup in items:
        put(conn, item, dedup)
    conn.execute("COMMIT")


def _alertas(conn, n: int, *, mismo_instante: bool = False) -> None:
    _tx(
        conn,
        [
            (
                make_alert(
                    rule_id=f"TG-PRO-{i:03d}",
                    first=NOW if mismo_instante else NOW + timedelta(seconds=i),
                    title=f"a{i}",
                ),
                0,
            )
            for i in range(n)
        ],
    )


def _eventos(conn, n: int, *, mismo_instante: bool = False) -> None:
    _tx(
        conn,
        [
            (make_event(title=f"e{i}", when=NOW if mismo_instante else NOW + timedelta(seconds=i)), 0)
            for i in range(n)
        ],
    )


def _recorrer(funcion):
    items, cursor, paginas = [], None, 0
    while True:
        page = funcion(cursor)
        items.extend(page.items)
        paginas += 1
        assert paginas < 100
        cursor = page.next_cursor
        if cursor is None:
            return items, paginas


# --------------------------------------------------------------- paginación
@pytest.mark.parametrize("empates", [False, True])
def test_paginacion_de_alertas_completa_y_ordenada(conn, lector, empates) -> None:
    _alertas(conn, 23, mismo_instante=empates)
    items, paginas = _recorrer(lambda c: repo.list_alerts(lector, limit=5, cursor=c))
    assert paginas == 5 and len(items) == 23
    assert len({a.id for a in items}) == 23
    claves = [(a.last_seen, a.id) for a in items]
    assert claves == sorted(claves, reverse=True)


@pytest.mark.parametrize("empates", [False, True])
def test_paginacion_de_eventos_completa_y_ordenada(conn, lector, empates) -> None:
    _eventos(conn, 31, mismo_instante=empates)
    items, paginas = _recorrer(lambda c: repo.list_events(lector, limit=10, cursor=c))
    assert paginas == 4 and len({e.id for e in items}) == 31
    claves = [(e.time, e.id) for e in items]
    assert claves == sorted(claves, reverse=True)


def test_pagina_exacta_no_deja_cursor(conn, lector) -> None:
    _alertas(conn, 10)
    page = repo.list_alerts(lector, limit=10)
    assert len(page.items) == 10 and page.next_cursor is None
    assert repo.list_alerts(lector, limit=9).next_cursor is not None


def test_nuevas_filas_no_alteran_el_recorrido(conn, lector) -> None:
    _alertas(conn, 10)
    p1 = repo.list_alerts(lector, limit=4)
    _tx(conn, [(make_alert(rule_id="TG-NEW-001", first=NOW + timedelta(days=1)), 0)])
    p2 = repo.list_alerts(lector, limit=4, cursor=p1.next_cursor)
    assert not ({a.id for a in p1.items} & {a.id for a in p2.items})


@pytest.mark.parametrize(
    "cursor",
    [
        "", "!!!", "abc", "A" * 65, "OTk5OTk5OTk5OTk5OTk5OTk5OTk6MQ",
        "MTox==", 5, b"MToxMQ", ["x"], "MToxMQ\n", "MTox MQ",
    ],
)
def test_cursor_manipulado_se_rechaza(lector, cursor) -> None:
    with pytest.raises(InvalidQueryError):
        repo.list_alerts(lector, cursor=cursor)
    with pytest.raises(InvalidQueryError):
        repo.list_events(lector, cursor=cursor)


def test_cursor_ida_y_vuelta_y_forma_canonica() -> None:
    c = repo.encode_cursor(1234, 99)
    assert repo.decode_cursor(c) == (1234, 99)
    assert repo.decode_cursor(repo.encode_cursor(-5, 0)) == (-5, 0)
    with pytest.raises(InvalidQueryError):
        repo.decode_cursor(c + "A")
    with pytest.raises(InvalidQueryError):
        repo.decode_cursor(repo.encode_cursor(2**63, 1))


@pytest.mark.parametrize("limit", [0, -1, 501, True, 1.5, "10", None])
def test_limite_fuera_de_rango(lector, limit) -> None:
    with pytest.raises(InvalidQueryError):
        repo.list_alerts(lector, limit=limit)
    with pytest.raises(InvalidQueryError):
        repo.list_events(lector, limit=limit)
    with pytest.raises(InvalidQueryError):
        repo.list_devices(lector, limit)


def test_limites_validos(conn, lector) -> None:
    _alertas(conn, 3)
    assert len(repo.list_alerts(lector, limit=1).items) == 1
    assert len(repo.list_alerts(lector, limit=500).items) == 3


# ------------------------------------------------------------------ filtros
def test_filtros_de_alertas(conn, lector) -> None:
    _tx(
        conn,
        [
            (make_alert(rule_id="TG-PRO-001", category=Category.RED, severity=Severity.LOW, first=NOW), 0),
            (make_alert(rule_id="TG-PRO-002", category=Category.MALWARE, severity=Severity.CRITICAL,
                        first=NOW + timedelta(hours=1)), 0),
            (make_alert(rule_id="TG-PRO-003", category=Category.RED, severity=Severity.HIGH,
                        first=NOW + timedelta(hours=2)), 0),
        ],
    )
    conn.execute("UPDATE alerts SET status = 'resuelta' WHERE rule_id = 'TG-PRO-003'")

    def reglas(**k):
        return {a.rule_id for a in repo.list_alerts(lector, **k).items}

    assert reglas(status="resuelta") == {"TG-PRO-003"}
    assert reglas(status=["nueva", "resuelta"]) == {"TG-PRO-001", "TG-PRO-002", "TG-PRO-003"}
    assert reglas(categories=["red"]) == {"TG-PRO-001", "TG-PRO-003"}
    assert reglas(categories="malware") == {"TG-PRO-002"}
    assert reglas(min_severity=Severity.HIGH) == {"TG-PRO-002", "TG-PRO-003"}
    assert reglas(min_severity=4) == {"TG-PRO-002"}
    assert reglas(since=NOW + timedelta(minutes=30)) == {"TG-PRO-002", "TG-PRO-003"}
    assert reglas(until=NOW + timedelta(minutes=30)) == {"TG-PRO-001"}
    assert reglas(categories=["red"], min_severity=3, status="nueva") == set()


@pytest.mark.parametrize(
    "kw",
    [
        dict(status="inventado"), dict(status=[]), dict(status=[1]),
        dict(status="x' OR '1'='1"), dict(categories=["red", "nope"]), dict(categories=5),
        dict(min_severity=5), dict(min_severity=-1), dict(min_severity=True),
        dict(min_severity="1"), dict(since=NOW.replace(tzinfo=None)), dict(until="ayer"),
        dict(text=5),
    ],
)
def test_parametros_invalidos(lector, kw) -> None:
    with pytest.raises(InvalidQueryError):
        repo.list_alerts(lector, **kw)


def test_filtros_de_eventos(conn, lector) -> None:
    _tx(
        conn,
        [
            (make_event(title="a", category=Category.RED, severity=Severity.LOW, when=NOW), 0),
            (make_event(title="b", category=Category.RED, severity=Severity.HIGH,
                        when=NOW + timedelta(hours=1)), 0),
            (make_event(title="c", category=Category.SCRIPTS, severity=Severity.HIGH,
                        when=NOW + timedelta(hours=2)), 0),
        ],
    )

    def titulos(**k):
        return [e.title for e in repo.list_events(lector, **k).items]

    assert titulos() == ["c", "b", "a"]
    assert titulos(categories=["red"], min_severity=3) == ["b"]
    assert titulos(since=NOW + timedelta(minutes=30), until=NOW + timedelta(minutes=90)) == ["b"]
    with pytest.raises(InvalidQueryError):
        repo.list_events(lector, categories=["x"])


def test_like_trata_comodines_literalmente(conn, lector) -> None:
    nombres = ["100% seguro", "100X seguro", "a_b", "aXb", "ruta\\x", "ruta/x", "normal"]
    _tx(conn, [(make_alert(rule_id=f"TG-PRO-{i:03d}", title=t), 0) for i, t in enumerate(nombres)])

    def buscar(texto):
        return sorted(a.title for a in repo.list_alerts(lector, text=texto).items)

    assert buscar("%") == ["100% seguro"]
    assert buscar("_") == ["a_b"]
    assert buscar("a_b") == ["a_b"]
    assert buscar("\\") == ["ruta\\x"]
    assert buscar("%%") == []
    assert buscar("100%") == ["100% seguro"]
    assert buscar("seguro") == ["100% seguro", "100X seguro"]
    assert buscar("TG-PRO-006") == ["normal"]
    assert len(buscar("   ")) == 7  # vacío tras sanear: sin filtro
    assert repo.escape_like("a\\b%c_d") == "a\\\\b\\%c\\_d"


def test_busqueda_no_mira_otras_columnas(conn, lector) -> None:
    _tx(conn, [(make_alert(title="x", evidence={"k": "secretoevidencia"}), 0)])
    assert repo.list_alerts(lector, text="secretoevidencia").items == ()


# -------------------------------------------------------------- inyección SQL
INYECCIONES = [
    "'; DROP TABLE alerts; --",
    '" OR "1"="1',
    "x'); DELETE FROM events; --",
    "1 UNION SELECT sql FROM sqlite_master",
    "'||(SELECT 1)||'",
    "%' ESCAPE '\\' OR 1=1 --",
]


@pytest.mark.parametrize("texto", INYECCIONES)
def test_inyeccion_sql_se_guarda_y_devuelve_literalmente(conn, lector, texto) -> None:
    _tx(
        conn,
        [
            (make_event(title=texto, details={texto: texto}), 0),
            (make_alert(title=texto, evidence={texto: texto}), 0),
        ],
    )
    (ev,) = repo.list_events(lector).items
    assert ev.title == texto
    assert dict(repo.get_event(lector, ev.event_uid).details) == {texto: texto}
    (al,) = repo.list_alerts(lector).items
    assert al.title == texto
    assert dict(repo.get_alert(lector, al.id).evidence) == {texto: texto}
    assert [a.title for a in repo.list_alerts(lector, text=texto).items] == [texto]
    assert repo.list_alerts(lector, text=texto + "zzz").items == ()
    assert count(conn, "alerts") == 1 and count(conn, "events") == 1
    assert conn.execute("SELECT COUNT(*) FROM sqlite_master WHERE name = 'alerts'").fetchone()[0] == 1


@pytest.mark.parametrize("valor", ["x'", "1; DROP TABLE alerts", True, 0, -1, 2**63, "1"])
def test_get_alert_id_invalido(lector, valor) -> None:
    with pytest.raises(InvalidQueryError):
        repo.get_alert(lector, valor)


# --------------------------------------------------------------- detalle
def test_get_alert_con_evidencia_y_auditoria(conn, lector) -> None:
    conn.execute("BEGIN IMMEDIATE")
    put(conn, make_alert(first=NOW, evidence={"v": "1"}), 300_000)
    put(conn, make_alert(first=NOW + timedelta(seconds=5), evidence={"v": "2"}), 300_000)
    conn.execute("COMMIT")
    set_alert_status(conn, SetAlertStatus(1, "revisada", 2, ACTOR, "uno"), 10)
    set_alert_status(conn, SetAlertStatus(1, "resuelta", 3, ACTOR, "dos"), 20)
    d = repo.get_alert(lector, 1)
    assert dict(d.evidence) == {"v": "1"} and dict(d.evidence_last) == {"v": "2"}
    assert d.summary.count == 2 and d.summary.version == 4 and d.summary.status == "resuelta"
    assert [a.comment for a in d.audit] == ["uno", "dos"]
    assert d.audit[0].old_status == "nueva" and d.audit[0].time.endswith("+00:00")
    assert d.summary.first_seen == NOW.isoformat()
    assert repo.get_alert(lector, 999) is None


def test_auditoria_acotada_a_200(conn, lector) -> None:
    _tx(conn, [(make_alert(), 0)])
    conn.execute("BEGIN IMMEDIATE")
    for i in range(250):
        conn.execute(
            "INSERT INTO alert_audit (alert_id, time_ms, old_status, new_status, comment) "
            "VALUES (1, ?, 'nueva', 'revisada', ?)",
            (i, f"c{i}"),
        )
    conn.execute("COMMIT")
    audit = repo.get_alert(lector, 1).audit
    assert len(audit) == 200
    assert audit[0].comment == "c50" and audit[-1].comment == "c249"


def test_dispositivos_y_conteos(conn, lector) -> None:
    items = [
        (DeviceRecord(f"10.0.0.{i + 1}", f"aa:bb:cc:dd:ee:0{i}", f"h{i}", NOW + timedelta(minutes=i)), 0)
        for i in range(3)
    ]
    items += [
        (make_alert(rule_id="TG-PRO-001", category=Category.RED, severity=Severity.HIGH), 0),
        (make_alert(rule_id="TG-PRO-002", category=Category.RED, severity=Severity.HIGH), 0),
        (make_alert(rule_id="TG-PRO-003", category=Category.MALWARE, severity=Severity.LOW), 0),
        (make_event(category=Category.RED, when=NOW - timedelta(hours=1)), 0),
        (make_event(category=Category.RED, when=NOW - timedelta(hours=30)), 0),
        (make_event(category=Category.SCRIPTS, when=NOW - timedelta(hours=2)), 0),
    ]
    _tx(conn, items)
    conn.execute("UPDATE alerts SET status = 'resuelta' WHERE rule_id = 'TG-PRO-003'")
    assert [d.ip for d in repo.list_devices(lector)] == ["10.0.0.3", "10.0.0.2", "10.0.0.1"]
    assert len(repo.list_devices(lector, 2)) == 2
    c = repo.counts(lector, now=NOW)
    assert [(a.category, a.severity, a.count) for a in c.open_alerts] == [("red", 3, 2)]
    assert dict(c.alerts_by_status) == {"nueva": 2, "resuelta": 1}
    assert dict(c.events_24h) == {"red": 1, "scripts": 1}


# ------------------------------------------------- presupuesto de tiempo
_LENTA = (
    "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 100000000) "
    "SELECT COUNT(*) FROM c"
)


def test_presupuesto_aborta_consulta_lenta_y_libera_la_transaccion(lector) -> None:
    with pytest.raises(StorageError, match="consulta excedió el tiempo"):
        with repo._read(lector, 0.2):
            lector.execute(_LENTA).fetchall()
    assert not lector.in_transaction
    assert repo.list_alerts(lector).items == ()


def test_presupuesto_invalido_en_repositorio(lector) -> None:
    with pytest.raises(StorageError):
        repo.list_alerts(lector, budget_seconds=0)


def test_lectura_es_de_solo_lectura(lector) -> None:
    with pytest.raises(sqlite3.OperationalError):
        lector.execute("DELETE FROM alerts")


# ---------------------------------------------------------- textos hostiles
def test_cadenas_hostiles_dan_la_vuelta_sin_romper(conn, lector) -> None:
    hostil = (
        "A" * 70000 + "\x00\x01\x1b[31m‮ 𐏿\udc00"
        + "\U0001f600" + "\r\n\t" + "'; DROP TABLE events;--"
    )
    _tx(
        conn,
        [
            (
                make_event(
                    title=hostil,
                    details={hostil: hostil, "k\x00": "v\ud800"},
                    channel="Canal\ud800",
                    record_id=1,
                ),
                0,
            ),
            (make_alert(title=hostil, evidence={hostil: hostil}), 0),
        ],
    )
    (ev,) = repo.list_events(lector).items
    (al,) = repo.list_alerts(lector).items
    det = repo.get_event(lector, ev.event_uid).details
    for texto in (ev.title, al.title, *det.keys(), *det.values()):
        assert "\x00" not in texto and "\ud800" not in texto and "\x1b" not in texto
        texto.encode("utf-8")
    assert len(ev.title) <= 256 and len(al.title) <= 200
    assert repo.get_alert(lector, al.id) is not None
    assert count(conn, "events") == 1


# ---------------------------------------------------------------- marcadores
def test_load_bookmarks(env, conn) -> None:
    conn.execute("INSERT INTO bookmarks VALUES ('Security', '<a/>', 1), ('System', '<b/>', 1)")
    r = open_read_connection(env.db_path, env.root)
    with r:
        assert load_bookmarks(r) == {"Security": "<a/>", "System": "<b/>"}
    assert load_bookmarks(conn) == {"Security": "<a/>", "System": "<b/>"}


# ------------------------------------------------- tamaño de respuesta (SEC-04) y recepción (SEC-02)
def test_list_events_limite_maximo_100(conn, lector) -> None:
    _eventos(conn, 5)
    assert len(repo.list_events(lector, limit=100).items) == 5
    for malo in (101, 500):
        with pytest.raises(InvalidQueryError):
            repo.list_events(lector, limit=malo)
    assert len(repo.list_alerts(lector, limit=500).items) == 0  # las alertas siguen hasta 500


def test_list_events_devuelve_solo_vista_previa_y_get_event_el_detalle(conn, lector) -> None:
    grande = {f"k{i}": "v" * 1000 for i in range(10)}
    pequeno = {"a": "b"}
    put(conn, make_event(title="grande", details=grande, when=NOW + timedelta(seconds=1)))
    put(conn, make_event(title="pequeno", details=pequeno, when=NOW))
    page = repo.list_events(lector)
    g, p = page.items
    assert g.title == "grande" and g.details_truncated and len(g.details_preview) == 2048
    assert p.details_preview == '{"a":"b"}' and not p.details_truncated
    assert not hasattr(g, "details")
    detalle = repo.get_event(lector, g.event_uid)
    assert dict(detalle.details) == grande and detalle.summary.title == "grande"
    assert repo.get_event(lector, "0" * 32) is None
    for malo in ("x", "A" * 32, "a" * 31, 5, "a" * 32 + "'"):
        with pytest.raises(InvalidQueryError):
            repo.get_event(lector, malo)


def test_los_resumenes_de_alertas_no_incluyen_evidencia(conn, lector) -> None:
    put(conn, make_alert(evidence={"k": "v" * 4000}))
    (a,) = repo.list_alerts(lector).items
    assert not hasattr(a, "evidence") and not hasattr(a, "evidence_last")
    assert repo.get_alert(lector, a.id).evidence["k"] == "v" * 4000


def test_orden_filtros_y_conteo_usan_la_hora_de_recepcion(conn, lector) -> None:
    futuro = datetime(9999, 1, 1, tzinfo=timezone.utc)
    put(conn, make_event(title="declarado-futuro", when=futuro), 0, to_ms(NOW - timedelta(hours=3)))
    put(conn, make_event(title="declarado-pasado", when=datetime(1970, 1, 2, tzinfo=timezone.utc)),
        0, to_ms(NOW - timedelta(hours=1)))
    assert [e.title for e in repo.list_events(lector).items] == [
        "declarado-pasado", "declarado-futuro",
    ]
    desde = NOW - timedelta(hours=2)
    assert [e.title for e in repo.list_events(lector, since=desde).items] == ["declarado-pasado"]
    assert [e.title for e in repo.list_events(lector, until=desde).items] == ["declarado-futuro"]
    c = repo.counts(lector, now=NOW)
    assert dict(c.events_24h) == {"procesos": 2}
    assert dict(repo.counts(lector, now=NOW + timedelta(hours=23)).events_24h) == {"procesos": 1}
    item = repo.list_events(lector).items[1]
    assert item.time.startswith("9999-01-01") and item.received.startswith("2026-06-01T09:00")


# ------------------------------------------------- alertas ordenadas por ingesta (B3)
def test_alertas_se_ordenan_y_filtran_por_hora_de_ingesta(conn, lector) -> None:
    # a1: declarada NOW pero ingerida 1 h después; a2: declarada NOW+4 min, ingerida en NOW
    put(conn, make_alert(rule_id="TG-PRO-001", first=NOW), 0, to_ms(NOW + timedelta(hours=1)))
    put(conn, make_alert(rule_id="TG-PRO-002", first=NOW + timedelta(minutes=4)), 0, to_ms(NOW))
    page = repo.list_alerts(lector)
    assert [a.rule_id for a in page.items] == ["TG-PRO-001", "TG-PRO-002"]
    assert page.items[0].last_ingest == (NOW + timedelta(hours=1)).isoformat()
    assert page.items[0].last_seen == NOW.isoformat()  # lo declarado es solo informativo
    medio = NOW + timedelta(minutes=30)
    assert [a.rule_id for a in repo.list_alerts(lector, since=medio).items] == ["TG-PRO-001"]
    assert [a.rule_id for a in repo.list_alerts(lector, until=medio).items] == ["TG-PRO-002"]
    uno = repo.list_alerts(lector, limit=1)
    resto = repo.list_alerts(lector, limit=1, cursor=uno.next_cursor)
    assert [a.rule_id for a in resto.items] == ["TG-PRO-002"]
