"""Pruebas del colector de Event Log con dobles de win32evtlog (sin suscripciones reales)."""

from __future__ import annotations

import threading
import time

import pytest
from collectors_support import (
    T0, USER_SID, Clock, FakeEvt, FakeHandle, FakeSink, FakeWin, Mono, make_renderer,
    make_validator, spec_of, werr,
)

from tangie.collectors.channels import P_EVENTLOG, P_SCM
from tangie.collectors.evtlog import GAP_DETAIL, EventLogCollector, build_collectors
from tangie.common.config import CollectorsConfig
from tangie.detection.fields import (
    TAMPER_CHANNEL_DISABLED,
    TAMPER_FORGED_EVENT,
    TAMPER_LOG_GAP,
)
from tangie.storage.records import to_ms

BM_XML = "<BookmarkList><Bookmark Channel='System' RecordId='5' IsCurrent='true'/></BookmarkList>"


class Rig:
    def __init__(self, source: str = "system", *, bookmark: str | None = None, **kw) -> None:
        self.spec = spec_of(source)
        self.evt = FakeEvt(self.spec.channel)
        self.sink = FakeSink()
        self.mono = Mono()
        self.clock = Clock()
        self.win = FakeWin()
        validator = kw.pop("validator", None) or make_validator(self.spec)
        self.collector = EventLogCollector(
            self.spec, self.sink, bookmark_xml=bookmark, clock=self.clock, evt=self.evt,
            win=self.win, renderer=make_renderer(self.spec, self.evt), validator=validator,
            monotonic=self.mono, wait_ms=1, retry_seconds=60.0, config_check_seconds=60.0, **kw,
        )
        # Se maneja de forma síncrona (sin hilo): se simula "iniciado" para health().
        self.collector._thread = threading.current_thread()

    def steps(self, n: int = 1) -> list[float]:
        return [self.collector._step() for _ in range(n)]

    def push(self, *events: FakeHandle) -> None:
        """Nuevos eventos en el canal: Windows activa la señal de la suscripción."""
        self.evt.events.extend(events)
        self.win.SetEvent(self.collector._sig)

    def until(self, predicate, limit: int = 20) -> None:
        for _ in range(limit):
            if predicate():
                return
            self.collector._step()
        assert predicate()


def svc_event(rid: int, *, event_id: int = 7036, provider: str = P_SCM, **kw) -> FakeHandle:
    data = {"param1": f"Servicio{rid}", "param2": "running"}
    kw.setdefault("pid", 200)  # services.exe del validador de pruebas
    return FakeHandle(rid, event_id, provider, data, **kw)


# --- banderas de suscripción ---------------------------------------------------------


def test_primera_ejecucion_usa_eventos_futuros_sin_marcador() -> None:
    rig = Rig()
    rig.steps()
    call = rig.evt.subscribe_calls[0]
    assert call["flags"] == rig.evt.EvtSubscribeToFutureEvents
    assert "Bookmark" not in call
    assert call["Query"] == rig.spec.query()
    assert call["SignalEvent"] is not None


def test_primera_ejecucion_siembra_marcador_en_el_ultimo_registro() -> None:
    rig = Rig()
    rig.evt.newest = svc_event(77)
    rig.steps()
    # con marcador sembrado se suscribe DESPUÉS de él (sin hueco), no con ToFutureEvents
    assert [c["flags"] for c in rig.evt.subscribe_calls] == [
        rig.evt.EvtSubscribeStartAfterBookmark | rig.evt.EvtSubscribeStrict
    ]
    assert rig.sink.bookmarks and "RecordId='77'" in rig.sink.bookmarks[0][1]
    assert rig.sink.bookmarks[0][0] == "System"


def test_con_marcador_se_suscribe_despues_del_marcador_en_modo_estricto() -> None:
    rig = Rig(bookmark=BM_XML)
    rig.steps()
    call = rig.evt.subscribe_calls[0]
    assert call["flags"] == rig.evt.EvtSubscribeStartAfterBookmark | rig.evt.EvtSubscribeStrict
    assert rig.evt.bookmark_xml_given[0] == BM_XML
    assert call["Bookmark"].record_id == 5
    assert call["Query"] == rig.spec.query()


@pytest.mark.parametrize("code", [1168, 15011, 15012])
def test_marcador_perdido_emite_hueco_y_resuscribe_acotado(code: int) -> None:
    rig = Rig(bookmark=BM_XML)
    rig.evt.subscribe_errors.append(werr(code, "EvtSubscribe"))
    rig.evt.newest = svc_event(20000)
    rig.steps()
    first, second = rig.evt.subscribe_calls
    assert first["flags"] == rig.evt.EvtSubscribeStartAfterBookmark | rig.evt.EvtSubscribeStrict
    assert second["flags"] == rig.evt.EvtSubscribeStartAtOldestRecord
    assert "Bookmark" not in second
    assert second["Query"] == rig.spec.query(min_record_id=15000)
    assert "EventRecordID&gt;15000" in second["Query"]
    gap = rig.sink.obs[0]
    assert (gap.source, gap.event_id) == ("tamper", TAMPER_LOG_GAP)
    assert gap.fields["Detail"] == GAP_DETAIL
    assert gap.fields["Channel"] == "System"
    assert gap.record_id == to_ms(rig.clock())
    assert rig.collector.health().gaps == 1
    assert rig.collector.health().state == "running"


def test_xml_de_marcador_invalido_es_hueco() -> None:
    rig = Rig(bookmark="garbage")
    rig.evt.newest = svc_event(10)
    rig.steps()
    assert rig.sink.obs[0].event_id == TAMPER_LOG_GAP
    assert rig.evt.subscribe_calls[0]["flags"] == rig.evt.EvtSubscribeStartAtOldestRecord
    assert "EventRecordID&gt;0" in rig.evt.subscribe_calls[0]["Query"]  # 10 - 5000 -> 0


def test_hueco_sin_ultimo_registro_cae_a_eventos_futuros() -> None:
    rig = Rig(bookmark=BM_XML)
    rig.evt.subscribe_errors.append(werr(1168, "EvtSubscribe"))
    rig.steps()
    assert rig.evt.subscribe_calls[1]["flags"] == rig.evt.EvtSubscribeToFutureEvents
    assert rig.sink.obs[0].event_id == TAMPER_LOG_GAP


def test_hueco_se_emite_una_sola_vez_aunque_falle_la_segunda_suscripcion() -> None:
    rig = Rig(bookmark=BM_XML)
    rig.evt.newest = svc_event(9000)
    rig.evt.subscribe_errors.extend([werr(1168), werr(5)])
    rig.steps()
    assert rig.collector.health().state == "degraded"
    rig.mono.t += 61
    rig.steps()
    gaps = [o for o in rig.sink.obs if o.source == "tamper" and o.event_id == TAMPER_LOG_GAP]
    assert len(gaps) == 1
    # el reintento sigue acotado (no vuelve a usar el marcador descartado)
    assert rig.evt.subscribe_calls[-1]["flags"] == rig.evt.EvtSubscribeStartAtOldestRecord


# --- vaciado ---------------------------------------------------------------------------


@pytest.mark.parametrize("raises", [False, True])
def test_fin_de_elementos_tupla_vacia_o_error_259(raises: bool) -> None:
    rig = Rig()
    rig.evt.empty_raises = raises
    rig.evt.events.extend([svc_event(1), svc_event(2)])
    rig.until(lambda: len(rig.sink.obs) == 2)
    rig.steps(2)
    assert rig.collector.health().state == "running"
    assert [o.record_id for o in rig.sink.obs] == [1, 2]


def test_contrapresion_reintenta_el_mismo_evento_sin_avanzar_el_marcador() -> None:
    rig = Rig()
    rig.evt.events.extend([svc_event(1), svc_event(2), svc_event(3)])
    rig.sink.reject_obs = 2
    delays = rig.steps(2)
    assert delays[0] > 0 and delays[1] >= delays[0]  # retroceso creciente y acotado
    assert rig.sink.obs == []
    bm = rig.evt.bookmarks[-1]
    assert bm.updates == []  # el marcador no avanzó
    assert not rig.evt.delivered[0].closed  # el evento sigue retenido
    rig.until(lambda: len(rig.sink.obs) == 3)
    assert [o.record_id for o in rig.sink.obs] == [1, 2, 3]  # el mismo, sin saltos ni duplicados
    assert bm.updates == [1, 2, 3]
    assert rig.sink.attempts == 5  # 2 rechazos + 3 envíos
    assert rig.collector.health().backpressure_waits == 2
    assert all(h.closed for h in rig.evt.delivered)


def test_el_marcador_se_envia_despues_de_los_eventos() -> None:
    rig = Rig()
    rig.evt.events.extend([svc_event(1), svc_event(2)])
    rig.until(lambda: len(rig.sink.obs) == 2)
    kinds = [k for k, _ in rig.sink.log]
    assert kinds == ["obs", "obs", "bm"]
    assert "RecordId='2'" in rig.sink.bookmarks[-1][1]


def test_marcador_rechazado_se_reintenta_sin_perderse() -> None:
    rig = Rig()
    rig.sink.reject_bookmarks = 1
    rig.evt.events.append(svc_event(1))
    rig.until(lambda: rig.sink.bookmarks != [])
    assert "RecordId='1'" in rig.sink.bookmarks[-1][1]


def test_eventos_contados_y_campos() -> None:
    rig = Rig()
    rig.evt.events.append(svc_event(1, time_utc=T0))
    rig.until(lambda: len(rig.sink.obs) == 1)
    obs = rig.sink.obs[0]
    assert (obs.source, obs.channel, obs.provider, obs.event_id) == ("system", "System", P_SCM, 7036)
    assert obs.fields["ServiceName"] == "Servicio1" and obs.fields["State"] == "running"
    health = rig.collector.health()
    assert health.events == 1 and health.last_event_utc == T0


def test_error_en_marcha_reabre_con_el_ultimo_marcador() -> None:
    rig = Rig()
    rig.evt.events.append(svc_event(1))
    rig.until(lambda: len(rig.sink.obs) == 1)
    rig.evt.next_error = werr(15011, "EvtNext")
    rig.push()
    rig.steps()
    assert rig.collector.health().state == "degraded"
    rig.mono.t += 10
    rig.steps()
    assert rig.collector.health().state == "running"
    last = rig.evt.subscribe_calls[-1]
    assert last["flags"] == rig.evt.EvtSubscribeStartAfterBookmark | rig.evt.EvtSubscribeStrict
    assert last["Bookmark"].record_id == 1


# --- canal ausente / acceso / habilitado ------------------------------------------------


def test_canal_inexistente_degradado_y_reintento_cada_60_segundos() -> None:
    rig = Rig("sysmon")
    rig.evt.subscribe_errors.append(werr(15007, "EvtSubscribe"))
    assert rig.steps()[0] == 60.0
    health = rig.collector.health()
    assert health.state == "degraded" and "no existe" in health.reason
    assert len(rig.evt.subscribe_calls) == 1
    rig.mono.t += 30
    assert 0 < rig.steps()[0] <= 30.0
    assert len(rig.evt.subscribe_calls) == 1  # aún no toca reintentar
    rig.mono.t += 31
    rig.steps()
    assert len(rig.evt.subscribe_calls) == 2
    assert rig.collector.health().state == "running"


def test_acceso_denegado_degradado_con_motivo() -> None:
    rig = Rig("security")
    rig.evt.subscribe_errors.append(werr(5, "EvtSubscribe"))
    rig.steps()
    health = rig.collector.health()
    assert health.state == "degraded" and "acceso denegado" in health.reason


def test_canal_desactivado_emite_manipulacion_una_vez_por_transicion() -> None:
    rig = Rig()
    rig.evt.enabled = False
    rig.steps()
    disabled = lambda: [  # noqa: E731
        o for o in rig.sink.obs if o.source == "tamper" and o.event_id == TAMPER_CHANNEL_DISABLED
    ]
    assert len(disabled()) == 1
    assert disabled()[0].fields["Channel"] == "System"
    assert rig.collector.health().state == "degraded"
    rig.mono.t += 61
    rig.steps()
    assert len(disabled()) == 1  # sigue desactivado: sin repetir
    rig.evt.enabled = True
    rig.mono.t += 61
    rig.steps()
    assert rig.collector.health().state == "running" and len(disabled()) == 1
    rig.evt.enabled = False
    rig.mono.t += 61
    rig.steps()
    assert len(disabled()) == 2  # nueva transición


def test_comprobacion_de_habilitado_cada_60_segundos() -> None:
    rig = Rig()
    rig.steps()
    rig.evt.enabled = False
    rig.mono.t += 30
    rig.steps()
    assert not [o for o in rig.sink.obs if o.event_id == TAMPER_CHANNEL_DISABLED]
    rig.mono.t += 31
    rig.steps()
    assert [o for o in rig.sink.obs if o.event_id == TAMPER_CHANNEL_DISABLED]


def test_permisos_alterados_en_security_degradan_y_system_es_informativo() -> None:
    sec = Rig("security")
    sec.evt.sddl = "O:BAG:SYD:(A;;0xf0005;;;SY)(A;;0x3;;;IU)"
    sec.steps()
    health = sec.collector.health()
    assert health.state == "degraded" and "permisos del canal alterados" in health.reason
    assert health.user_writable is True
    system = Rig()
    system.evt.sddl = "O:BAG:SYD:(A;;0xf0007;;;SY)(A;;0x3;;;IU)(A;;0x3;;;SU)"
    system.steps()
    health = system.collector.health()
    assert health.state == "running" and health.user_writable is True


# --- validación anti-falsificación --------------------------------------------------------


def test_proveedor_incorrecto_emite_evento_falsificado_en_lugar_del_real() -> None:
    rig = Rig()
    rig.evt.events.append(svc_event(5, event_id=7045, provider="Proveedor-Falso"))
    rig.until(lambda: len(rig.sink.obs) == 1)
    obs = rig.sink.obs[0]
    assert (obs.source, obs.event_id) == ("tamper", TAMPER_FORGED_EVENT)
    assert obs.fields["Channel"] == "System"
    assert obs.fields["Actual"] == "Proveedor-Falso" and P_SCM in obs.fields["Expected"]
    assert obs.record_id == 5
    health = rig.collector.health()
    assert health.spoofed == 1 and health.events == 0
    assert not [o for o in rig.sink.obs if o.source == "system"]


def test_7045_escrito_por_otro_proceso_es_falsificado_y_por_services_exe_pasa() -> None:
    rig = Rig()
    data = {"ServiceName": "x", "ImagePath": "C:\\x.exe"}
    rig.evt.events.append(FakeHandle(1, 7045, P_SCM, data, pid=4242, user=USER_SID))
    rig.evt.events.append(FakeHandle(2, 7045, P_SCM, data, pid=200, user=USER_SID))
    rig.until(lambda: len(rig.sink.obs) == 2)
    assert rig.sink.obs[0].event_id == TAMPER_FORGED_EVENT and rig.sink.obs[0].source == "tamper"
    assert rig.sink.obs[1].source == "system" and rig.sink.obs[1].event_id == 7045
    assert rig.sink.obs[1].fields["ServiceName"] == "x"


def test_userid_system_con_pid_incorrecto_es_falsificado_y_sin_pid_es_no_verificado() -> None:
    rig = Rig()
    data = {"ServiceName": "x"}
    rig.evt.events.append(FakeHandle(1, 7045, P_SCM, data, pid=4242, user="S-1-5-18"))
    rig.until(lambda: len(rig.sink.obs) == 1)
    assert (rig.sink.obs[0].source, rig.sink.obs[0].event_id) == ("tamper", TAMPER_FORGED_EVENT)
    # PID ausente: se emite el evento pero marcado, contado y colector degradado
    handle = FakeHandle(2, 7045, P_SCM, data, user="S-1-5-18")
    handle.pid = None  # type: ignore[assignment]
    rig.push(handle)
    rig.until(lambda: len(rig.sink.obs) == 2)
    obs = rig.sink.obs[1]
    assert obs.source == "system" and obs.fields["WriterUnverified"] == "1"
    health = rig.collector.health()
    assert health.writer_unverified == 1 and health.state == "degraded"
    # PID correcto: limpio
    rig.push(FakeHandle(3, 7045, P_SCM, data, pid=200, user=USER_SID))
    rig.until(lambda: len(rig.sink.obs) == 3)
    assert "WriterUnverified" not in rig.sink.obs[2].fields


def test_defender_con_pid_incorrecto_es_falsificado_y_sin_windefend_es_no_verificado() -> None:
    prov = "Microsoft-Windows-Windows Defender"
    data = {"Product Name": "Defender", "Threat Name": "Evil"}
    rig = Rig("defender")
    rig.evt.events.append(FakeHandle(1, 1116, prov, data, pid=4242, user=USER_SID))
    rig.evt.events.append(FakeHandle(2, 1116, prov, data, pid=300, user=USER_SID))
    rig.until(lambda: len(rig.sink.obs) == 2)
    assert (rig.sink.obs[0].source, rig.sink.obs[0].event_id) == ("tamper", TAMPER_FORGED_EVENT)
    assert rig.sink.obs[1].source == "defender" and "WriterUnverified" not in rig.sink.obs[1].fields
    down = Rig("defender", validator=make_validator(spec_of("defender"), defender_pid=None))
    down.evt.events.append(FakeHandle(1, 1116, prov, data, pid=300, user=USER_SID))
    down.until(lambda: len(down.sink.obs) == 1)
    assert down.sink.obs[0].fields["WriterUnverified"] == "1"
    health = down.collector.health()
    assert health.writer_unverified == 1 and health.state == "degraded"


def test_scm_7036_con_pid_incorrecto_es_falsificado() -> None:
    rig = Rig()
    rig.evt.events.append(svc_event(1, pid=4242, user="S-1-5-18"))
    rig.until(lambda: len(rig.sink.obs) == 1)
    assert rig.sink.obs[0].event_id == TAMPER_FORGED_EVENT


def test_powershell_4104_siempre_lleva_writer_unverified_sin_degradar() -> None:
    rig = Rig("powershell")
    data = {"ScriptBlockText": "x", "ScriptBlockId": "{A}", "MessageNumber": (1, 8), "MessageTotal": (1, 8)}
    rig.evt.events.append(FakeHandle(1, 4104, "Microsoft-Windows-PowerShell", data, user=USER_SID))
    rig.until(lambda: len(rig.sink.obs) == 1)
    assert rig.sink.obs[0].fields["WriterUnverified"] == "1"
    health = rig.collector.health()
    assert health.state == "running" and health.writer_unverified == 0 and health.events == 1


def test_sddl_ilegible_en_canal_protegido_es_alterado_y_en_otro_degrada_con_motivo() -> None:
    reason = "no se pudo interpretar el descriptor de seguridad del canal"
    for bad in ("", "basura", None):
        sec = Rig("security")
        sec.evt.sddl = bad  # type: ignore[assignment]
        sec.steps()
        health = sec.collector.health()
        assert health.state == "degraded" and reason in health.reason, bad
        system = Rig()
        system.evt.sddl = bad  # type: ignore[assignment]
        system.steps()
        health = system.collector.health()
        assert health.state == "degraded" and reason in health.reason, bad
        assert health.user_writable is None


def test_sddl_ilegible_no_borra_un_motivo_previo_y_se_recupera_al_poder_leerlo() -> None:
    rig = Rig("security")
    rig.evt.sddl = "O:BAG:SYD:(A;;0xf0005;;;SY)(A;;0x3;;;IU)"
    rig.steps()
    assert "alterados" in rig.collector.health().reason
    rig.evt.sddl = ""
    rig.mono.t += 61
    rig.steps()
    assert "no se pudo interpretar" in rig.collector.health().reason  # no se queda en "ok"
    rig.evt.sddl = "O:BAG:SYD:(A;;0xf0005;;;SY)(A;;0x5;;;BA)"
    rig.mono.t += 61
    rig.steps()
    assert rig.collector.health().state == "running"


def test_configuracion_inaccesible_tampoco_deja_los_permisos_sin_comprobar() -> None:
    rig = Rig("security")
    rig.evt.config_error = werr(5, "EvtOpenChannelConfig")
    rig.steps()
    health = rig.collector.health()
    assert health.state == "degraded" and "descriptor de seguridad" in health.reason


def test_104_escrito_por_otro_proceso_es_falsificado() -> None:
    rig = Rig()
    data = {"Channel": "Security", "SubjectUserName": "x"}
    rig.evt.events.append(FakeHandle(1, 104, P_EVENTLOG, data, pid=4242, user=USER_SID))
    rig.evt.events.append(FakeHandle(2, 104, P_EVENTLOG, data, pid=100, user=USER_SID))
    rig.until(lambda: len(rig.sink.obs) == 2)
    assert rig.sink.obs[0].event_id == TAMPER_FORGED_EVENT
    assert (rig.sink.obs[1].source, rig.sink.obs[1].event_id) == ("system", 104)


def test_falsificados_en_avalancha_se_limitan_pero_se_cuentan() -> None:
    rig = Rig()
    for i in range(1, 61):
        rig.evt.events.append(svc_event(i, provider="Falso"))
    rig.until(lambda: not rig.evt.events and not rig.collector._queue)
    assert rig.collector.health().spoofed == 60
    emitted = [o for o in rig.sink.obs if o.event_id == TAMPER_FORGED_EVENT]
    assert 0 < len(emitted) < 60
    rig.mono.t += 100
    rig.push(svc_event(99, provider="Falso"))
    rig.until(lambda: len(rig.sink.obs) > len(emitted))
    assert rig.sink.obs[-1].fields["Count"] == str(60 - len(emitted))
    # el marcador sí avanzó por todos
    assert rig.evt.bookmarks[-1].updates[-1] == 99


def test_evento_ilegible_se_emite_con_render_error() -> None:
    rig = Rig()
    bad = svc_event(1, fail_values=True, xml="<Event><System/><EventData><Data Name='param1'>\x01</Data></EventData></Event>")
    rig.evt.events.append(bad)
    rig.until(lambda: len(rig.sink.obs) == 1)
    obs = rig.sink.obs[0]
    assert obs.source == "system" and obs.event_id == 7036 and obs.fields["RenderError"] == "1"
    health = rig.collector.health()
    assert health.render_errors == 1 and health.parse_errors == 1 and health.events == 1


# --- hilo, parada y manejadores ---------------------------------------------------------------


def threaded(**kw) -> Rig:
    rig = Rig(**kw)
    rig.collector._thread = None
    return rig


def test_hilo_procesa_y_stop_es_acotado_y_cierra_todo() -> None:
    rig = threaded()
    rig.evt.events.extend([svc_event(1), svc_event(2)])
    rig.collector.start()
    deadline = time.monotonic() + 5
    while len(rig.sink.obs) < 2 and time.monotonic() < deadline:
        time.sleep(0.01)
    assert len(rig.sink.obs) == 2
    assert rig.collector.health().state == "running"
    started = time.monotonic()
    rig.collector.stop(timeout=3.0)
    assert time.monotonic() - started < 3.0
    thread = rig.collector._thread
    assert thread is not None and not thread.is_alive() and not thread.daemon
    assert all(s.closed for s in rig.evt.subs)
    assert all(b.closed for b in rig.evt.bookmarks)
    assert all(h.closed for h in rig.evt.delivered)
    assert rig.collector._sig.closed and rig.collector._stop_evt.closed
    assert rig.collector.health().state == "stopped"
    rig.collector.stop(timeout=1.0)  # idempotente


def test_stop_con_destino_bloqueado_termina_y_cierra_el_evento_retenido() -> None:
    rig = threaded()
    rig.sink.reject_obs = 10**9
    rig.evt.events.extend([svc_event(1), svc_event(2)])
    rig.collector.start()
    deadline = time.monotonic() + 5
    while rig.collector.health().backpressure_waits < 2 and time.monotonic() < deadline:
        time.sleep(0.01)
    started = time.monotonic()
    rig.collector.stop(timeout=3.0)
    assert time.monotonic() - started < 3.0
    assert rig.sink.obs == []
    assert all(h.closed for h in rig.evt.delivered)  # nada queda abierto
    assert rig.evt.bookmarks[-1].updates == []


def test_no_se_puede_iniciar_dos_veces() -> None:
    rig = threaded()
    rig.collector.start()
    try:
        with pytest.raises(RuntimeError):
            rig.collector.start()
    finally:
        rig.collector.stop(timeout=3.0)


def test_stop_sin_iniciar_cierra_los_recursos() -> None:
    rig = threaded()
    rig.collector.stop(timeout=1.0)
    assert rig.collector._sig.closed


def test_error_inesperado_no_mata_el_hilo_ni_salta_el_evento() -> None:
    rig = threaded()
    calls = {"n": 0}
    real = rig.sink.submit_observation

    def flaky(obs):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("fallo simulado")
        return real(obs)

    rig.sink.submit_observation = flaky  # type: ignore[method-assign]
    rig.collector._retry = 0.05
    rig.evt.events.append(svc_event(1))
    rig.collector.start()
    deadline = time.monotonic() + 8
    while not rig.sink.obs and time.monotonic() < deadline:
        time.sleep(0.01)
    rig.collector.stop(timeout=3.0)
    assert [o.record_id for o in rig.sink.obs] == [1]


def test_build_collectors_respeta_la_configuracion() -> None:
    sink = FakeSink()
    cfg = CollectorsConfig(sysmon=False, security=True, system=True, defender=False, powershell=True)
    collectors = build_collectors(cfg, sink, {"Security": BM_XML})
    try:
        assert [c.name for c in collectors] == ["evtlog-security", "evtlog-system", "evtlog-powershell"]
        assert collectors[0]._bookmark_xml == BM_XML and collectors[1]._bookmark_xml is None
    finally:
        for c in collectors:
            c.stop(timeout=1.0)
