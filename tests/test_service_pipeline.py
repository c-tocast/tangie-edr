"""Canalización (H1g): equidad por origen, reintentos sin duplicar alertas, política de presión."""

from __future__ import annotations

import pytest

from service_support import FakeEngine, FakeWriter, Mono, alert, obs
from tangie.common.models import Severity
from tangie.detection.observation import SOURCES
from tangie.service.pipeline import DEFAULT_QUOTAS, Pipeline, Quota
from tangie.storage.records import (
    AlertRecord,
    BookmarkRecord,
    DeviceRecord,
    EventRecord,
    PersistenceRecord,
)
from tangie.storage.writer import SUBMIT_ACCEPTED, SUBMIT_PRESSURE, SUBMIT_REJECTED


def make(engine=None, writer=None, **kw) -> tuple[Pipeline, FakeEngine, FakeWriter, Mono]:
    engine = engine or FakeEngine()
    writer = writer or FakeWriter()
    mono = Mono()
    return Pipeline(engine, writer, mono=mono, **kw), engine, writer, mono


def test_hay_cuota_para_cada_origen_y_tamper_esta_garantizado() -> None:
    assert set(DEFAULT_QUOTAS) == set(SOURCES)
    assert DEFAULT_QUOTAS["tamper"].guaranteed
    assert not any(q.guaranteed for name, q in DEFAULT_QUOTAS.items() if name != "tamper")


def test_cuota_de_origen_desconocido_o_invalida_se_rechaza() -> None:
    with pytest.raises(ValueError):
        Pipeline(FakeEngine(), FakeWriter(), quotas={"nube": Quota(1, 1)})
    with pytest.raises(ValueError):
        Quota(0, 1)
    with pytest.raises(ValueError):
        Pipeline(FakeEngine(), FakeWriter(), queue_capacity=0)


def test_una_inundacion_4104_no_deja_sin_cupo_a_sysmon_ni_a_tamper() -> None:
    p, _, writer, mono = make()
    ok_ps = sum(p.submit_observation(obs("powershell", 4104, {"ScriptBlockText": f"x{i}"})) for i in range(5000))
    assert ok_ps == DEFAULT_QUOTAS["powershell"].burst  # el cubo de PowerShell se agota...
    assert p.stats().throttled["powershell"] == 5000 - ok_ps
    # ...y los demás orígenes siguen aceptando a pleno cupo
    assert all(p.submit_observation(obs("sysmon", 1, {"Image": f"C:\\{i}.exe"})) for i in range(200))
    assert all(p.submit_observation(obs("tamper", 7, {"Detail": f"d{i}"})) for i in range(100))
    assert all(p.submit_observation(obs("security", 4625, {"TargetUserName": f"u{i}"})) for i in range(100))


def test_el_cubo_se_rellena_con_el_tiempo() -> None:
    p, _, _, mono = make(quotas={"powershell": Quota(10.0, 2)})
    assert p.submit_observation(obs("powershell", 4104, {"a": "1"}))
    assert p.submit_observation(obs("powershell", 4104, {"a": "2"}))
    assert not p.submit_observation(obs("powershell", 4104, {"a": "3"}))
    mono.advance(0.5)  # 5 fichas
    assert p.submit_observation(obs("powershell", 4104, {"a": "3"}))


def test_el_reintento_del_mismo_evento_no_gasta_otra_ficha() -> None:
    p, _, writer, mono = make(quotas={"sysmon": Quota(0.001, 1)})
    o = obs("sysmon", 1, {"Image": "a"})
    writer.verdict = lambda item: SUBMIT_REJECTED
    assert not p.submit_observation(o)
    writer.verdict = lambda item: SUBMIT_ACCEPTED
    assert p.submit_observation(o)  # sin fichas nuevas: el evento ya había sido admitido
    assert not p.submit_observation(obs("sysmon", 1, {"Image": "b"}))


def test_limite_blando_de_la_cola_frena_a_todos_menos_a_tamper() -> None:
    p, _, writer, _ = make(queue_capacity=100)
    writer.queued = 80
    assert not p.submit_observation(obs("sysmon", 1))
    assert not p.submit_observation(obs("powershell", 4104, {"a": "1"}))
    assert p.submit_observation(obs("tamper", 7, {"Detail": "x"}))
    assert p.stats().queue_limited == 2
    writer.queued = 79
    assert p.submit_observation(obs("sysmon", 1, {"Image": "z"}))


def test_guarda_evento_y_despues_sus_alertas_con_la_severidad_maxima() -> None:
    o = obs("sysmon", 1, {"Image": "C:\\x.exe"})
    p, engine, writer, _ = make(FakeEngine(lambda x: [alert(x, Severity.MEDIUM), alert(x, Severity.CRITICAL, "TG-PRC-002")]))
    assert p.submit_observation(o)
    kinds = [type(i) for i in writer.items]
    assert kinds == [EventRecord, AlertRecord, AlertRecord]
    event = writer.events()[0]
    assert event.event.severity == Severity.CRITICAL and event.event.event_id == o.event_uid()
    assert event.event.source == "sysmon" and event.channel == o.channel and event.record_id == o.record_id
    assert event.event.title == "Proceso creado" and event.event.category.value == "procesos"
    assert p.stats().alerts == 2


def test_sin_alertas_el_evento_es_info() -> None:
    p, _, writer, _ = make()
    assert p.submit_observation(obs("security", 4624, {"TargetUserName": "a"}))
    assert writer.events()[0].event.severity == Severity.INFO and not writer.alerts()


def test_origenes_sinteticos_no_guardan_record_id_pero_si_el_canal() -> None:
    p, _, writer, _ = make()
    assert p.submit_observation(obs("tamper", 7, {"Detail": "x"}))
    assert p.submit_observation(obs("arp", 1, {"Ip": "10.0.0.2"}))
    for ev in writer.events():
        assert ev.record_id is None and ev.channel == "Tangie-EDR"


def test_observacion_sin_canal_se_guarda_sin_canal() -> None:
    p, _, writer, _ = make()
    assert p.submit_observation(obs("system", 7045, {"ServiceName": "x"}, channel=""))
    assert writer.events()[0].channel is None and writer.events()[0].record_id is None


def test_mas_de_63_campos_se_acotan_con_una_marca() -> None:
    fields = {f"F{i}": "v" for i in range(100)}
    p, _, writer, _ = make()
    assert p.submit_observation(obs("sysmon", 1, fields))
    details = writer.events()[0].event.details
    assert len(details) == 64 and details["_omitidos"] == "37"


def test_reintento_tras_rechazo_no_evalua_dos_veces_ni_duplica_alertas() -> None:
    o = obs("sysmon", 1)
    p, engine, writer, _ = make(FakeEngine(lambda x: [alert(x, Severity.HIGH)]))
    rejected = {"n": 1}

    def verdict(item):  # el evento entra; la alerta se rechaza una vez
        if isinstance(item, AlertRecord) and rejected["n"]:
            rejected["n"] -= 1
            return SUBMIT_REJECTED
        return SUBMIT_ACCEPTED

    writer.verdict = verdict
    assert p.submit_observation(o) is False
    assert len(engine.evaluated) == 1 and len(writer.events()) == 1 and not writer.alerts()
    assert p.submit_observation(o) is True
    assert len(engine.evaluated) == 1  # no se volvió a evaluar
    assert len(writer.events()) == 1 and len(writer.alerts()) == 1  # nada duplicado
    assert p.submit_observation(o) is True  # el mismo evento más tarde se evalúa de nuevo (caché vaciada)
    assert len(engine.evaluated) == 2


def test_rechazo_del_evento_conserva_todo_para_el_reintento() -> None:
    o = obs("sysmon", 1)
    p, engine, writer, _ = make(FakeEngine(lambda x: [alert(x)]))
    writer.verdict = lambda item: SUBMIT_REJECTED
    assert not p.submit_observation(o)
    assert not writer.items and p.stats().backpressure == 1
    writer.verdict = lambda item: SUBMIT_ACCEPTED
    assert p.submit_observation(o)
    assert [type(i) for i in writer.items] == [EventRecord, AlertRecord] and len(engine.evaluated) == 1


def test_presion_dura_info_se_descarta_y_el_marcador_avanza() -> None:
    p, _, writer, _ = make()
    writer.pressure_level = 2
    assert p.submit_observation(obs("sysmon", 1)) is True
    assert not writer.items and p.stats().pressure_dropped == 1


def test_presion_blanda_descarta_low_pero_guarda_media() -> None:
    p, _, writer, _ = make(FakeEngine(lambda x: [alert(x, Severity.LOW)] if x.fields.get("k") == "low" else [alert(x, Severity.MEDIUM)] if x.fields.get("k") == "med" else []))
    writer.pressure_level = 1
    assert p.submit_observation(obs("sysmon", 1, {"k": "info"})) is True
    assert p.submit_observation(obs("sysmon", 1, {"k": "low"})) is True
    assert [type(i) for i in writer.items] == [AlertRecord]  # solo la alerta Low (los eventos Info/Low no)
    assert p.submit_observation(obs("sysmon", 1, {"k": "med"})) is True
    assert [type(i) for i in writer.items] == [AlertRecord, EventRecord, AlertRecord]


def test_presion_dura_nunca_retiene_ni_descarta_eventos_media_o_mas() -> None:
    o = obs("sysmon", 1)
    p, engine, writer, _ = make(FakeEngine(lambda x: [alert(x, Severity.MEDIUM)]))
    writer.pressure_level = 2
    assert p.submit_observation(o) is True  # SEC-01: el canal avanza
    assert [type(i) for i in writer.items] == [EventRecord, AlertRecord]
    assert p.stats().pressure_dropped == 0 and len(engine.evaluated) == 1


def test_inundacion_con_presion_dura_los_eventos_posteriores_del_canal_se_evaluan_y_guardan() -> None:
    p, engine, writer, _ = make(
        FakeEngine(lambda x: [alert(x, Severity.HIGH)] if x.fields.get("k") == "x" else []),
        quotas={"sysmon": Quota(1e9, 10**6)},
    )
    writer.pressure_level = 2
    for i in range(500):  # ruido Info: se descarta y el marcador avanza
        assert p.submit_observation(obs("sysmon", 1, {"k": f"n{i}"})) is True
    assert not writer.items and p.stats().pressure_dropped == 500
    assert p.submit_observation(obs("sysmon", 1, {"k": "x"})) is True
    assert [type(i) for i in writer.items] == [EventRecord, AlertRecord]
    assert len(engine.evaluated) == 501


def test_las_fuentes_sinteticas_nunca_se_retienen_con_presion() -> None:
    p, _, writer, _ = make(FakeEngine(lambda x: [alert(x, Severity.HIGH)] if x.event_id == 7 else []))
    writer.pressure_level = 2
    assert p.submit_observation(obs("tamper", 7, {"Detail": "a"})) is True
    assert p.submit_observation(obs("persistence", 1, {"Kind": "run_key", "Key": "k"})) is True
    assert p.submit_observation(obs("arp", 1, {"Ip": "10.0.0.2"})) is True
    assert len(writer.alerts()) == 1 and len(writer.events()) == 1  # solo el tamper con alerta


def test_carrera_de_presion_entre_la_consulta_y_el_envio_descarta_solo_info() -> None:
    o = obs("sysmon", 1)
    p, _, writer, _ = make()
    writer.verdict = lambda item: SUBMIT_PRESSURE if isinstance(item, EventRecord) else SUBMIT_ACCEPTED
    assert p.submit_observation(o) is True
    assert not writer.items and p.stats().pressure_dropped == 1


def test_marcadores_van_al_escritor_y_se_reintentan_si_se_rechazan() -> None:
    p, _, writer, _ = make()
    assert p.submit_bookmark("Security", "<BookmarkList/>") is True
    assert isinstance(writer.items[0], BookmarkRecord) and writer.items[0].channel == "Security"
    writer.verdict = lambda item: SUBMIT_REJECTED
    assert p.submit_bookmark("Security", "<BookmarkList/>") is False


def test_marcador_no_valido_no_bloquea_el_canal() -> None:
    p, _, writer, _ = make()
    assert p.submit_bookmark("Security", "x" * 70000) is True
    assert p.submit_bookmark("Security", "") is True
    assert not writer.items and p.stats().bookmarks_invalid == 2


def test_orden_fifo_marcador_despues_de_sus_eventos() -> None:
    p, _, writer, _ = make()
    for i in range(3):
        assert p.submit_observation(obs("security", 4624, {"TargetUserName": f"u{i}"}))
    assert p.submit_bookmark("Security", "<b/>")
    assert [type(i).__name__ for i in writer.items] == ["EventRecord"] * 3 + ["BookmarkRecord"]


def test_registros_de_inventario_se_enrutan_al_escritor() -> None:
    p, _, writer, _ = make()
    device = DeviceRecord("192.168.1.5", "aa:bb:cc:dd:ee:ff")
    item = PersistenceRecord("run_key", "HKLM\\x", "a" * 64)
    assert p.submit_record(device) is True and p.submit_record(item) is True
    assert writer.items == [device, item]
    writer.verdict = lambda i: SUBMIT_REJECTED
    assert p.submit_record(device) is False and p.stats().records_rejected == 1
    with pytest.raises(TypeError):
        p.submit_record("no es un registro")  # type: ignore[arg-type]


def test_la_cache_de_reintentos_esta_acotada() -> None:
    p, _, writer, _ = make(quotas={"sysmon": Quota(1e9, 10**6)})
    writer.verdict = lambda item: SUBMIT_REJECTED
    for i in range(400):
        p.submit_observation(obs("sysmon", 1, {"Image": f"a{i}"}))
    assert p.stats().cache_evicted == 400 - 256


def test_evento_no_almacenable_sin_alertas_no_bloquea_el_canal() -> None:
    p, _, writer, _ = make()
    o = obs("sysmon", 1, {"Image": "a"}, channel="Microsoft-Windows-Sysmon/Operational")
    object.__setattr__(o, "channel", "\x00")  # sanea a vacío: EventRecord(channel=...) lo rechaza
    assert p.submit_observation(o) is True
    assert not writer.items and p.stats().build_errors == 1
