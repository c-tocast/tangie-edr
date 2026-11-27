"""Integración con el Event Log real de Windows (se omite si no hay acceso)."""

from __future__ import annotations

import threading

import pytest
import pywintypes
import win32evtlog
from collectors_support import FakeSink, spec_of

from tangie.collectors.channels import CHANNELS, ChannelSpec, EventSpec
from tangie.collectors.evtlog import EventLogCollector
from tangie.collectors.render import Renderer
from tangie.common.privileges import is_elevated
from tangie.detection.fields import TAMPER_LOG_GAP
from tangie.detection.observation import make_observation


def newest(channel: str, query: str, count: int) -> list:
    try:
        q = win32evtlog.EvtQuery(
            channel, win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection, query
        )
        return list(win32evtlog.EvtNext(q, count, Timeout=0) or ())
    except pywintypes.error as exc:
        if exc.winerror in (5, 15007, 1722):
            pytest.skip(f"Sin acceso o sin canal {channel}: error {exc.winerror}")
        if exc.winerror == 259:
            return []
        raise


def check_observation(spec: ChannelSpec, rendered, provider_ok: bool = True) -> None:
    obs = make_observation(
        spec.source, rendered.event_id, rendered.fields, time_utc=rendered.time_utc,
        channel=spec.channel, provider=rendered.provider, record_id=rendered.record_id,
    )
    assert len(obs.event_uid()) == 32
    assert rendered.system_ok and rendered.time_utc is not None and rendered.time_utc.tzinfo is not None
    assert rendered.provider and not rendered.provider.startswith("{")  # nombre, no GUID
    assert all(isinstance(k, str) and isinstance(v, str) for k, v in rendered.fields.items())
    assert obs.dropped_fields == 0
    if provider_ok:
        assert rendered.provider in spec.allowed_providers(rendered.event_id)


def test_system_real_se_renderiza_bien_formado() -> None:
    spec = spec_of("system")
    handles = newest("System", spec.query(), 40)
    if not handles:
        pytest.skip("El canal System no tiene eventos de interés.")
    renderer = Renderer(spec)
    try:
        for h in handles:
            rendered = renderer.render(h)
            check_observation(spec, rendered, provider_ok=False)
            assert not rendered.render_error
            event = spec.event(rendered.event_id)
            assert set(rendered.fields) <= {f.name for f in event.fields}
        assert renderer.render_errors == 0 and renderer.parse_errors == 0
    finally:
        renderer.close()


def test_7045_real_por_valores_trae_los_campos_de_las_reglas() -> None:
    spec = spec_of("system")
    handles = newest("System", "*[System[(EventID=7045)]]", 5)
    if not handles:
        pytest.skip("No hay eventos 7045.")
    renderer = Renderer(spec)
    try:
        for h in handles:
            rendered = renderer.render(h)
            assert rendered.provider == "Service Control Manager"
            assert {"ServiceName", "ImagePath"} <= set(rendered.fields)
    finally:
        renderer.close()


def test_application_real_solo_propiedades_del_sistema() -> None:
    handles = newest("Application", "*", 20)
    if not handles:
        pytest.skip("Application vacío.")
    ids = sorted({1000, 1001, 11707, 4097, 1002})
    spec = ChannelSpec("system", "Application", ("x",), tuple(EventSpec(i) for i in ids))
    renderer = Renderer(spec)
    try:
        for h in handles:
            rendered = renderer.render(h)
            check_observation(spec, rendered, provider_ok=False)
    finally:
        renderer.close()


def test_defender_real_trae_los_nombres_de_campo_esperados() -> None:
    spec = spec_of("defender")
    handles = newest(spec.channel, spec.query(), 40)
    if not handles:
        pytest.skip("Defender no tiene eventos de interés.")
    renderer = Renderer(spec)
    try:
        for h in handles:
            rendered = renderer.render(h)
            check_observation(spec, rendered)
            assert "Product Name" in rendered.fields, rendered.event_id
            if rendered.event_id == 5007:
                assert {"Old Value", "New Value"} <= set(rendered.fields)
            if rendered.event_id in (1116, 1117):
                assert "Threat Name" in rendered.fields and "Path" in rendered.fields
    finally:
        renderer.close()


def test_defender_real_el_escritor_es_el_proceso_de_windefend() -> None:
    from tangie.collectors.validate import EventValidator

    spec = spec_of("defender")
    handles = newest(spec.channel, spec.query(), 60)
    if not handles:
        pytest.skip("Defender no tiene eventos de interés.")
    renderer = Renderer(spec)
    validator = EventValidator(spec)  # resolución real; arranque del colector = ahora
    verdicts = []
    try:
        for h in handles:
            verdicts.append(validator.check(renderer.render(h)))
    finally:
        renderer.close()
    assert all(v.ok for v in verdicts), [v for v in verdicts if not v.ok]


def test_system_real_scm_y_eventlog_pasan_la_validacion_de_escritor() -> None:
    from tangie.collectors.validate import EventValidator

    spec = spec_of("system")
    handles = newest("System", spec.query(), 80)
    if not handles:
        pytest.skip("System sin eventos de interés.")
    renderer = Renderer(spec)
    validator = EventValidator(spec)
    try:
        bad = []
        for h in handles:
            rendered = renderer.render(h)
            verdict = validator.check(rendered)
            if not verdict.ok:
                bad.append((rendered.event_id, rendered.provider, rendered.process_id))
    finally:
        renderer.close()
    assert bad == []


def test_powershell_4104_real_si_existe() -> None:
    spec = spec_of("powershell")
    handles = newest(spec.channel, spec.query(), 10)
    if not handles:
        pytest.skip("No hay eventos 4104.")
    renderer = Renderer(spec)
    try:
        for h in handles:
            rendered = renderer.render(h)
            check_observation(spec, rendered)
            assert {"ScriptBlockText", "ScriptBlockId", "MessageNumber", "MessageTotal"} <= set(rendered.fields)
            assert rendered.fields["MessageNumber"].isdigit()
    finally:
        renderer.close()


@pytest.mark.parametrize("spec", [s for s in CHANNELS], ids=lambda s: s.source)
def test_consultas_con_y_sin_limite_son_validas_para_windows(spec: ChannelSpec) -> None:
    for query in (spec.query(), spec.query(min_record_id=1)):
        try:
            win32evtlog.EvtQuery(spec.channel, win32evtlog.EvtQueryChannelPath, query)
        except pywintypes.error as exc:
            if exc.winerror in (5, 15007):
                pytest.skip(f"Sin acceso o sin canal {spec.channel}")
            if exc.winerror != 259:
                raise


def test_colector_real_marcador_invalido_acota_y_entrega_eventos_reales() -> None:
    spec = spec_of("system")
    sink = FakeSink()
    bad = "<BookmarkList><Bookmark Channel='System' RecordId='999999999' IsCurrent='true'/></BookmarkList>"
    collector = EventLogCollector(spec, sink, bookmark_xml=bad, lookback=400, wait_ms=50)
    collector._thread = threading.current_thread()
    try:
        for _ in range(5):
            collector._step()
        health = collector.health()
        if health.state == "degraded" and "acceso" in health.reason:
            pytest.skip(health.reason)
        assert health.gaps == 1
        assert (sink.obs[0].source, sink.obs[0].event_id) == ("tamper", TAMPER_LOG_GAP)
        real = [o for o in sink.obs if o.source == "system"]
        assert len(sink.obs) > 1 and len(real) == len(sink.obs) - 1
        assert all(o.record_id is not None for o in real)
        assert sink.bookmarks and "RecordId=" in sink.bookmarks[-1][1]
        assert health.render_errors == 0
    finally:
        collector.stop(timeout=3.0)


def test_colector_real_primera_ejecucion_siembra_un_marcador() -> None:
    spec = spec_of("system")
    sink = FakeSink()
    collector = EventLogCollector(spec, sink, wait_ms=20)
    collector._thread = threading.current_thread()
    try:
        collector._step()
        assert sink.bookmarks and "RecordId=" in sink.bookmarks[0][1]
        assert collector.health().user_writable is not None or collector.health().state != "running"
    finally:
        collector.stop(timeout=3.0)


# --- solo con privilegios de administrador -------------------------------------------------------


@pytest.mark.elevated
@pytest.mark.skipif(not is_elevated(), reason="Requiere elevación.")
@pytest.mark.parametrize("source", ["security", "sysmon", "defender"])
def test_elevado_los_campos_que_usan_las_reglas_aparecen(source: str, capsys) -> None:
    spec = spec_of(source)
    handles = newest(spec.channel, spec.query(), 200)
    if not handles:
        pytest.skip(f"{spec.channel} sin eventos de interés.")
    renderer = Renderer(spec)
    seen: dict[int, set[str]] = {}
    errors: list[str] = []
    try:
        for h in handles:
            rendered = renderer.render(h)
            if rendered.render_error:
                errors.append(f"evento {rendered.event_id}: no se pudo leer")
            if rendered.provider not in spec.allowed_providers(rendered.event_id):
                errors.append(f"evento {rendered.event_id}: proveedor {rendered.provider!r} no permitido")
            seen.setdefault(rendered.event_id, set()).update(rendered.fields)
    finally:
        renderer.close()
    report = []
    for event_id, names in sorted(seen.items()):
        expected = {f.name for f in spec.event(event_id).fields}
        report.append(f"{source} {event_id}: ausentes={sorted(expected - names)} (vistos {len(names)})")
    with capsys.disabled():
        print("\n" + "\n".join(report + errors))
    assert not errors, errors
