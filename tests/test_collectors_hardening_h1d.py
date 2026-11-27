"""Endurecimiento de H1d: aislamiento de eventos, hueco por sobrescritura, SDDL,
alertas con escritor sin verificar y límites de registro."""

from __future__ import annotations

import importlib.util
from datetime import datetime, timedelta, timezone

import pytest
from collectors_support import (
    T0, USER_SID, FakeHandle, FakeSink, load_shipped_ruleset, make_engine, make_validator,
    spec_of, werr,
)
from test_collectors_evtlog import BM_XML, Rig, svc_event

from tangie.collectors import access
from tangie.collectors.base import RateLimitedLog
from tangie.collectors.channels import CHANNELS, P_EVENTLOG, P_SCM
from tangie.collectors.enrich import ProcessGuidMap
from tangie.collectors.evtlog import (
    FORGED_BURST,
    FORGED_SUMMARY_DETAIL,
    OVERWRITE_DETAIL,
)
from tangie.detection.fields import (
    TAMPER_CHANNEL_ACL_ALTERED,
    TAMPER_FORGED_EVENT,
    TAMPER_LOG_GAP,
)
from tangie.detection.observation import make_observation


# --- SEC-01: un evento imposible de procesar no bloquea el canal -------------------------------


class _Exploding:
    def get(self, key):
        raise RuntimeError("datos que revientan")


class BoomHandle(FakeHandle):
    def system_values(self):
        raise RuntimeError("revienta incluso la lectura del sistema")


def test_evento_que_lanza_runtimeerror_se_emite_ilegible_y_el_canal_sigue() -> None:
    rig = Rig()
    rig.evt.events.extend([BoomHandle(1, 7036, P_SCM), svc_event(2), svc_event(3)])
    rig.until(lambda: len(rig.sink.obs) == 3)
    bad, good1, good2 = rig.sink.obs
    assert bad.source == "system" and bad.event_id == 0 and bad.fields == {"RenderError": "1"}
    assert bad.record_id is None
    assert (good1.record_id, good2.record_id) == (2, 3) and "RenderError" not in good1.fields
    assert rig.evt.bookmarks[-1].updates == [1, 2, 3]  # el marcador avanza también por el ilegible
    assert rig.collector.health().render_errors >= 1
    assert all(h.closed for h in rig.evt.delivered)


def test_excepcion_al_leer_los_valores_conserva_el_id_y_el_registro_del_evento() -> None:
    rig = Rig()
    boom = FakeHandle(7, 7036, P_SCM, pid=200)
    boom.data = _Exploding()  # type: ignore[assignment]
    rig.evt.events.extend([boom, svc_event(8)])
    rig.until(lambda: len(rig.sink.obs) == 2)
    assert (rig.sink.obs[0].event_id, rig.sink.obs[0].record_id) == (7036, 7)
    assert rig.sink.obs[0].fields == {"RenderError": "1"}
    assert rig.sink.obs[1].record_id == 8
    assert rig.evt.bookmarks[-1].updates == [7, 8]


def test_overflowerror_al_leer_no_bloquea_ni_se_pierde_el_evento() -> None:
    class Overflow(FakeHandle):
        def system_values(self):
            raise OverflowError("fecha fuera de rango")

    rig = Rig()
    rig.evt.events.extend([Overflow(1, 7036, P_SCM), svc_event(2)])
    rig.until(lambda: len(rig.sink.obs) == 2)
    assert rig.sink.obs[0].fields["RenderError"] == "1"
    assert rig.sink.obs[1].record_id == 2
    assert rig.evt.bookmarks[-1].updates == [1, 2]
    health = rig.collector.health()
    assert health.render_errors >= 1 and health.state == "running"


# --- SEC-02: registros sobrescritos antes de leerse -------------------------------------------


def gap_obs(rig: Rig):
    return [o for o in rig.sink.obs if o.source == "tamper" and o.event_id == TAMPER_LOG_GAP]


def test_oldest_posterior_a_lo_leido_emite_hueco_por_sobrescritura() -> None:
    rig = Rig(bookmark=BM_XML)  # último leído: registro 5
    rig.evt.oldest = FakeHandle(100, 7036, P_SCM)
    rig.steps(2)
    (gap,) = gap_obs(rig)
    assert gap.fields["Detail"] == OVERWRITE_DETAIL == "registros sobrescritos antes de leerse"
    assert gap.fields["Actual"].endswith("100") and "6" in gap.fields["Expected"]
    assert rig.collector.health().gaps == 1


def test_sin_pérdida_no_hay_hueco_y_los_registros_ajenos_no_cuentan_como_perdidos() -> None:
    rig = Rig(bookmark=BM_XML)
    rig.evt.oldest = FakeHandle(6, 7036, P_SCM)  # el siguiente al leído: nada se perdió
    rig.steps(2)
    assert gap_obs(rig) == []
    # canal con mucho tráfico ajeno: el más antiguo supera el último ENTREGADO pero la
    # suscripción estaba al día (vacía) con el más reciente
    quiet = Rig(bookmark=BM_XML)
    quiet.evt.newest = FakeHandle(5000, 7036, P_SCM)
    quiet.evt.oldest = FakeHandle(6, 7036, P_SCM)
    quiet.steps(2)
    assert gap_obs(quiet) == [] and quiet.collector._scanned_upto == 5000
    quiet.evt.oldest = FakeHandle(4000, 7036, P_SCM)  # el registro rota, pero ya estaba al día
    quiet.mono.t += 6
    quiet.steps(2)
    assert gap_obs(quiet) == []
    # al arrancar tras un parón largo el hueco sí se informa (antes de saltar a lo más reciente)
    stale = Rig(bookmark=BM_XML)
    stale.evt.newest = FakeHandle(5000, 7036, P_SCM)
    stale.evt.oldest = FakeHandle(4000, 7036, P_SCM)
    stale.steps(2)
    assert len(gap_obs(stale)) == 1


def test_hueco_se_emite_una_vez_por_cada_oldest_distinto() -> None:
    rig = Rig(bookmark=BM_XML)
    rig.evt.oldest = FakeHandle(100, 7036, P_SCM)
    rig.steps(2)
    for _ in range(3):
        rig.mono.t += 6
        rig.steps(2)
    assert len(gap_obs(rig)) == 1  # mismo oldest: sin repetir
    rig.evt.oldest = FakeHandle(300, 7036, P_SCM)
    rig.mono.t += 6
    rig.steps(2)
    assert len(gap_obs(rig)) == 2
    assert rig.collector.health().gaps == 2


def test_la_comprobacion_va_cada_5_segundos() -> None:
    rig = Rig(bookmark=BM_XML)
    rig.steps()
    calls = len(rig.evt.query_calls)
    rig.mono.t += 2
    rig.steps(3)
    assert len(rig.evt.query_calls) == calls  # aún no toca
    rig.mono.t += 4
    rig.steps()
    assert len(rig.evt.query_calls) > calls


def test_evtnext_que_salta_los_sobrescritos_en_silencio_da_exactamente_un_hueco() -> None:
    rig = Rig(bookmark=BM_XML)  # leído hasta el 5
    rig.steps(2)
    assert gap_obs(rig) == []
    # el canal rota: 6..99 se sobrescriben; EvtNext solo entrega 100.. sin ningún error
    rig.evt.oldest = FakeHandle(100, 7036, P_SCM)
    rig.push(svc_event(100), svc_event(101))
    rig.mono.t += 1  # aún no toca la comprobación periódica: lo detecta el inicio de la tanda
    rig.until(lambda: len(rig.sink.obs) >= 3)
    for _ in range(3):
        rig.mono.t += 6
        rig.steps(2)
    gaps = gap_obs(rig)
    assert len(gaps) == 1 and gaps[0].fields["Actual"].endswith("100")
    assert [o.record_id for o in rig.sink.obs if o.source == "system"] == [100, 101]
    assert rig.collector.health().gaps == 1


def test_sin_mas_eventos_coincidentes_tras_la_rotacion_el_hueco_se_detecta_antes_de_saltar() -> None:
    rig = Rig(bookmark=BM_XML)
    rig.steps(2)
    rig.evt.newest = FakeHandle(500, 7036, P_SCM)  # solo eventos ajenos a la consulta tras rotar
    rig.evt.oldest = FakeHandle(400, 7036, P_SCM)
    rig.mono.t += 6
    rig.steps(2)  # vacío: antes de saltar a 500 se compara 400 con 5
    assert len(gap_obs(rig)) == 1 and rig.collector._scanned_upto == 500
    rig.mono.t += 6
    rig.steps(2)
    assert len(gap_obs(rig)) == 1  # sin repetir


def test_el_hueco_se_comprueba_con_la_posicion_previa_al_salto() -> None:
    rig = Rig(bookmark=BM_XML)
    rig.evt.newest = FakeHandle(9000, 7036, P_SCM)
    rig.evt.oldest = FakeHandle(8000, 7036, P_SCM)
    order: list[str] = []
    original_check = rig.collector._overwrite_check
    original_advance = rig.collector._advance_scanned

    def check(now):
        order.append(f"check@{rig.collector._scanned_upto}")
        original_check(now)

    def advance(rid):
        order.append(f"advance->{rid}")
        original_advance(rid)

    rig.collector._overwrite_check = check  # type: ignore[method-assign]
    rig.collector._advance_scanned = advance  # type: ignore[method-assign]
    rig.steps()
    assert order[0] == "check@5" and order.index("advance->9000") > order.index("check@5")
    assert order[-1] == "advance->9000" and "check@5" in order


def test_hueco_tambien_bajo_contrapresion() -> None:
    rig = Rig(bookmark=BM_XML.replace("RecordId='5'", "RecordId='45'"))
    rig.sink.reject_obs = 10**9
    rig.evt.events.append(svc_event(50))
    rig.evt.oldest = FakeHandle(40, 7036, P_SCM)  # anterior al retenido: sin pérdida
    rig.steps(2)
    assert rig.collector._held is not None and rig.collector._held.record_id == 50
    assert not [o for o in rig.collector._pending if o.event_id == TAMPER_LOG_GAP]
    rig.evt.oldest = FakeHandle(60, 7036, P_SCM)  # posterior al retenido: se perdieron registros
    rig.mono.t += 6
    rig.steps(2)
    assert [o for o in rig.collector._pending if o.event_id == TAMPER_LOG_GAP]


# --- SEC-03 / SEC-04: efecto en el colector ---------------------------------------------------


def test_registro_de_arranque_anterior_marca_sin_degradar_y_se_cuenta() -> None:
    rig = Rig(validator=make_validator(spec_of("system"), boot_time=(T0 + timedelta(hours=1)).timestamp()))
    rig.evt.boot_first = FakeHandle(100, 7036, P_SCM)
    rig.evt.events.append(FakeHandle(50, 7045, P_SCM, {"ServiceName": "x"}, pid=200, user=USER_SID))
    rig.until(lambda: len(rig.sink.obs) == 1)
    assert rig.collector._validator.boot_record_id == 100
    flags, query = rig.evt.query_calls[0]
    assert "TimeCreated" in query and not flags & rig.evt.EvtQueryReverseDirection
    obs = rig.sink.obs[0]
    assert obs.source == "system" and obs.fields["WriterUnverified"] == "1"
    health = rig.collector.health()
    assert health.writer_unverified == 1 and health.state == "running"


def test_escritor_que_no_se_pudo_abrir_se_refleja_en_la_salud() -> None:
    from collectors_support import FakeProcessApi
    from tangie.collectors.validate import EventValidator, WriterResolver

    from collectors_support import Mono

    api = FakeProcessApi()
    api.fail.add(200)
    resolver = WriterResolver(
        eventlog_pid=lambda: [(100, None)], scm_pid=lambda: [(200, None)], defender_pid=lambda: [],
        boot_time=lambda: 0.0, monotonic=Mono(), process_api=api,
    )
    rig = Rig(validator=EventValidator(spec_of("system"), resolver, clock=lambda: 0.0))
    rig.steps(2)
    health = rig.collector.health()
    assert health.state == "degraded"
    assert "no se pudo abrir el proceso escritor (scm); el origen de los eventos queda sin verificar" in health.reason
    # y el evento con ese PID sale marcado, con el mismo motivo
    rig.push(FakeHandle(1, 7045, P_SCM, {"ServiceName": "x"}, pid=200, user=USER_SID))
    rig.until(lambda: len(rig.sink.obs) == 1)
    assert rig.sink.obs[0].fields["WriterUnverified"] == "1"
    api.fail.clear()  # al poder abrirlo (p. ej. tras un reinicio con privilegios) el motivo desaparece
    resolver.refresh("scm")  # el reintento de apertura lo consigue
    rig.mono.t += 700  # y el motivo "writer" del evento caduca a los 10 min
    rig.steps(2)
    assert "no se pudo abrir" not in rig.collector.health().reason


def test_defender_parado_degrada_con_el_motivo_especifico() -> None:
    prov = "Microsoft-Windows-Windows Defender"
    rig = Rig("defender", validator=make_validator(spec_of("defender"), defender_pid=None))
    rig.evt.events.append(FakeHandle(1, 5007, prov, {"Product Name": "x"}, pid=300))
    rig.until(lambda: len(rig.sink.obs) == 1)
    health = rig.collector.health()
    assert health.state == "degraded"
    assert "Defender no está en ejecución; no se puede verificar el origen" in health.reason


# --- SEC-08: el motor muestra "escritor sin verificar" --------------------------------------------


def engine_alerts(source: str, event_id: int, provider: str, fields: dict):
    obs = make_observation(source, event_id, fields, time_utc=T0, provider=provider, record_id=1)
    return make_engine().evaluate(obs)


def test_alerta_con_writer_unverified_lo_muestra_en_titulo_y_evidencia() -> None:
    plain = engine_alerts("system", 104, P_EVENTLOG, {"Channel": "Security"})
    flagged = engine_alerts("system", 104, P_EVENTLOG, {"Channel": "Security", "WriterUnverified": "1"})
    (a,), (b,) = plain, flagged
    assert not a.title.endswith("(escritor sin verificar)")
    assert b.title == a.title + " (escritor sin verificar)"
    assert b.evidence["_writer_unverified"] == "1" and b.evidence["WriterUnverified"] == "1"
    assert "_writer_unverified" not in a.evidence
    assert (a.severity, a.category, a.rule_id) == (b.severity, b.category, b.rule_id)


def test_powershell_no_cambia_el_titulo_pero_lleva_la_evidencia() -> None:
    fields = {"ScriptBlockText": "Invoke-Mimikatz", "WriterUnverified": "1"}
    (alert,) = engine_alerts("powershell", 4104, "Microsoft-Windows-PowerShell", fields)
    assert not alert.title.endswith("(escritor sin verificar)")
    assert alert.evidence["WriterUnverified"] == "1" and "_writer_unverified" not in alert.evidence


def test_defender_con_writer_unverified() -> None:
    fields = {"Product Name": "Defender", "Threat Name": "Evil", "WriterUnverified": "1"}
    alerts = engine_alerts("defender", 1116, "Microsoft-Windows-Windows Defender", fields)
    assert alerts and all(a.title.endswith("(escritor sin verificar)") for a in alerts)


def test_las_reglas_de_system_defender_y_powershell_exponen_writer_unverified() -> None:
    seen = set()
    for rule in load_shipped_ruleset().rules:
        if rule.rule.source in ("system", "defender", "powershell"):
            assert "WriterUnverified" in rule.rule.evidence_fields, rule.id
            seen.add(rule.rule.source)
    assert seen == {"system", "defender", "powershell"}


# --- SEC-09 / SEC-10 / SEC-11 -----------------------------------------------------------------------


def test_los_motivos_writer_e_internal_se_limpian() -> None:
    rig = Rig()
    rig.collector._set_reason("writer", "x")
    rig.collector._last_unverified = rig.mono.t
    rig.collector._set_reason("internal", "y")
    rig.steps()
    assert "internal" not in rig.collector._reasons  # una iteración limpia
    assert "writer" in rig.collector._reasons
    rig.mono.t += 599
    rig.steps()
    assert "writer" in rig.collector._reasons
    rig.mono.t += 2
    rig.steps()
    assert "writer" not in rig.collector._reasons and rig.collector.health().state == "running"


def test_resumen_de_falsificados_suprimidos_tras_60_segundos_de_silencio() -> None:
    rig = Rig()
    for i in range(1, FORGED_BURST + 11):
        rig.evt.events.append(svc_event(i, provider="Falso"))
    rig.until(lambda: rig.collector.health().spoofed == FORGED_BURST + 10)
    emitted = len(rig.sink.obs)
    rig.mono.t += 30
    rig.steps(2)
    assert len(rig.sink.obs) == emitted  # aún no hay silencio suficiente
    rig.mono.t += 31
    rig.steps(2)
    summary = rig.sink.obs[-1]
    assert (summary.source, summary.event_id) == ("tamper", TAMPER_FORGED_EVENT)
    assert summary.fields["Detail"] == FORGED_SUMMARY_DETAIL and summary.fields["Count"] == "10"
    rig.mono.t += 120
    rig.steps(3)
    assert len(rig.sink.obs) == emitted + 1  # una sola vez


class Tick:
    """Reloj que avanza en cada lectura (simula trabajo que consume tiempo)."""

    def __init__(self, step: float) -> None:
        self.t, self.step = 1000.0, step

    def __call__(self) -> float:
        self.t += self.step
        return self.t


def test_vaciado_con_presupuesto_de_tiempo_conserva_la_cola_y_la_senal() -> None:
    rig = Rig()
    rig.collector._mono = Tick(0.4)
    for i in range(1, 201):
        rig.evt.events.append(svc_event(i))
    rig.collector._step()
    first = len(rig.sink.obs)
    assert 0 < first < 200  # el presupuesto de 1 s cortó el vaciado
    assert rig.collector._sig.ev.is_set()  # la señal permanece activa
    for _ in range(400):
        if len(rig.sink.obs) == 200:
            break
        rig.collector._step()
    assert [o.record_id for o in rig.sink.obs] == list(range(1, 201))  # sin perder ni duplicar
    assert rig.evt.bookmarks[-1].updates[-1] == 200


# --- SEC-12 / QA-01 --------------------------------------------------------------------------------


def test_marcador_sembrado_obsoleto_cae_a_eventos_futuros() -> None:
    rig = Rig()
    rig.evt.newest = svc_event(77)
    rig.evt.subscribe_errors.append(werr(15012, "EvtSubscribe"))
    rig.steps()
    assert [c["flags"] for c in rig.evt.subscribe_calls] == [
        rig.evt.EvtSubscribeStartAfterBookmark | rig.evt.EvtSubscribeStrict,
        rig.evt.EvtSubscribeToFutureEvents,
    ]
    assert rig.collector.health().state == "running"


def test_evtnext_con_error_4317_es_cola_vacia_no_error_de_lectura() -> None:
    rig = Rig()
    rig.evt.events.append(svc_event(1))
    rig.until(lambda: len(rig.sink.obs) == 1)
    calls = len(rig.evt.subscribe_calls)
    retry_at = rig.collector._retry_at
    rig.evt.next_error = werr(4317, "EvtNext")
    rig.push()
    assert rig.steps()[0] == 0.0  # sin los 5 s de reapertura
    health = rig.collector.health()
    assert health.state == "running" and health.reason == ""
    assert len(rig.evt.subscribe_calls) == calls and rig.collector._retry_at == retry_at
    rig.push(svc_event(2))
    rig.until(lambda: len(rig.sink.obs) == 2)


# --- SEC-13: SDDL ----------------------------------------------------------------------------------


@pytest.mark.parametrize("right", ["DC", "KA", "KW", "GA", "GW", "FA", "FW"])
def test_derechos_simbolicos_de_escritura(right: str) -> None:
    assert access.parse_sddl(f"D:(A;;{right};;;WD)").non_admin_writers == ("S-1-1-0",)
    assert access.parse_sddl("D:(A;;GR;;;WD)").non_admin_writers == ()


@pytest.mark.parametrize(
    "sddl",
    [
        "O:BAG:SYD:NO_ACCESS_CONTROL", "D:NO_ACCESS_CONTROL", "D:PNO_ACCESS_CONTROL",
        "D:AINO_ACCESS_CONTROL", "O:BAG:SYD:PAINO_ACCESS_CONTROL", "D:ARNO_ACCESS_CONTROL",
    ],
)
def test_dacl_nula_es_escritura_para_todos_con_o_sin_banderas(sddl: str) -> None:
    info = access.parse_sddl(sddl)
    assert info.valid and info.non_admin_writers == ("S-1-1-0",) and info.user_writable
    assert access.evaluate(spec_of("security"), sddl).altered
    assert access.evaluate(spec_of("sysmon"), sddl).altered
    assert not access.evaluate(spec_of("system"), sddl).altered


def test_dacl_vacia_no_da_escritura_a_nadie() -> None:
    info = access.parse_sddl("O:BAG:SYD:")
    assert info.valid and info.non_admin_writers == ()


def test_sddl_sin_dacl_o_con_conversion_fallida_es_invalido() -> None:
    for sddl in ("O:BAG:SY", "S:(AU;SA;0x2;;;WD)", "D:(A;;0x2;;;NOEXISTE)", "D:(A;;0x2;;;DA)", "D:(A;;ZZ;;;WD)"):
        assert not access.parse_sddl(sddl).valid, sddl


def test_mascaras_de_escritura_con_las_ace_reales() -> None:
    assert access.parse_sddl("D:(A;;0x2;;;WD)").non_admin_writers == ("S-1-1-0",)
    assert access.parse_sddl("D:(A;;0x40000000;;;WD)").non_admin_writers == ("S-1-1-0",)  # GENERIC_WRITE
    assert access.parse_sddl("D:(A;;0x10000000;;;WD)").non_admin_writers == ("S-1-1-0",)  # GENERIC_ALL
    assert access.parse_sddl("D:(A;;0x1;;;WD)").non_admin_writers == ()  # solo lectura
    assert access.parse_sddl("D:(A;;0x4;;;WD)").non_admin_writers == ()  # borrar el registro no es escribir
    assert access.parse_sddl("D:(A;;0x80000000;;;WD)").non_admin_writers == ()  # GENERIC_READ
    assert access.parse_sddl("D:(D;;0x2;;;WD)(A;;0x1;;;WD)").non_admin_writers == ()  # denegación ignorada
    assert access.parse_sddl("D:(OA;;0x2;aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee;;WD)").non_admin_writers == ("S-1-1-0",)


@pytest.mark.parametrize(
    "sddl",
    [
        "D:(XA;;0x2;;;WD;(@User.Title==\"x\"))",  # condicional (y anidada)
        "D:(ZA;;0x2;;;WD)",
        "D:(XD;;0x2;;;WD)",
        "D:(A;;0x2;;;WD))",
        "D:((A;;0x2;;;WD)",
        "D:(A;;0x2;;;WD",
        "D:(A;;0x2)",
        "D:(A;;0x2;;;SY)(A;;0x2;;;WD",
    ],
)
def test_sddl_condicional_o_desequilibrado_es_invalido_y_falla_cerrado(sddl: str) -> None:
    assert not access.parse_sddl(sddl).valid
    assert access.evaluate(spec_of("security"), sddl).altered
    assert access.evaluate(spec_of("sysmon"), sddl).altered
    assert not access.evaluate(spec_of("system"), sddl).altered  # degrada con motivo, no alterado


def test_sddl_sacl_y_flags_no_cuentan() -> None:
    info = access.parse_sddl("O:BAG:SYD:PAI(A;;0x2;;;SY)(A;;0x3;;;BA)S:(AU;SA;0x2;;;WD)")
    assert info.valid and info.non_admin_writers == ()


def test_transicion_a_alterado_emite_tamper_12_una_sola_vez() -> None:
    rig = Rig("security")
    rig.evt.sddl = "O:BAG:SYD:(A;;0xf0005;;;SY)(A;;0x5;;;BA)"
    rig.steps(2)
    acl = lambda: [o for o in rig.sink.obs if o.source == "tamper" and o.event_id == TAMPER_CHANNEL_ACL_ALTERED]  # noqa: E731
    assert acl() == []
    rig.evt.sddl += "(A;;0x3;;;IU)"
    rig.mono.t += 61
    rig.steps(2)
    (obs,) = acl()
    assert obs.fields["Channel"] == "Security" and obs.fields["Detail"] == "permisos del canal alterados"
    assert obs.fields["Actual"] == "S-1-5-4"
    rig.mono.t += 61
    rig.steps(2)
    assert len(acl()) == 1  # sigue alterado: sin repetir
    rig.evt.sddl = "O:BAG:SYD:(A;;0xf0005;;;SY)"
    rig.mono.t += 61
    rig.steps(2)
    rig.evt.sddl = ""  # ilegible = alterado de nuevo
    rig.mono.t += 61
    rig.steps(2)
    assert len(acl()) == 2 and acl()[1].fields["Detail"] == access.UNREADABLE_REASON


def test_en_system_no_se_emite_tamper_12() -> None:
    rig = Rig()
    rig.evt.sddl = "O:BAG:SYD:(A;;0x3;;;IU)"
    rig.steps(2)
    assert not [o for o in rig.sink.obs if o.event_id == TAMPER_CHANNEL_ACL_ALTERED]


# --- SEC-14: mapa de ProcessGuid ------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["mshta.exe", "REGSVR32.EXE", "certutil.exe", "rundll32.exe", "bitsadmin.exe", "msiexec.exe"])
def test_solo_se_recuerdan_los_vigilados_renombrados(name: str) -> None:
    m = ProcessGuidMap()
    assert m.remember("{G}", name, "C:\\Users\\x\\upd.exe")
    assert not m.remember("{H}", name, "C:\\Windows\\System32\\" + name)  # no renombrado
    assert not m.remember("{I}", name, "c:/windows/system32/" + name.upper())  # barra y mayúsculas
    assert not m.remember("{J}", "chrome.exe", "C:\\x\\upd.exe")  # no vigilado
    assert len(m) == 1


def test_salud_incluye_expulsiones_y_caducidad_del_cruce() -> None:
    from tangie.collectors.channels import P_SYSMON

    rig = Rig("sysmon")
    rig.collector._enricher.guids = ProcessGuidMap(max_entries=1)
    for i in (1, 2):
        data = {"ProcessGuid": f"{{G{i}}}", "Image": f"C:\\x\\u{i}.exe", "OriginalFileName": "mshta.exe"}
        rig.evt.events.append(FakeHandle(i, 1, P_SYSMON, data, pid=5, user=USER_SID))
    rig.until(lambda: len(rig.sink.obs) == 2)
    health = rig.collector.health()
    assert health.enrich_evictions == 1 and health.enrich_expired == 0


# --- SEC-15 / SEC-16 -----------------------------------------------------------------------------------------


class _Capture:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def warning(self, msg, *args, **kw) -> None:
        self.lines.append(msg % args if args else msg)


def test_registro_con_tope_de_10_por_minuto_y_resumen() -> None:
    cap = _Capture()
    now = [0.0]
    limited = RateLimitedLog(cap, per_minute=10, monotonic=lambda: now[0])  # type: ignore[arg-type]
    for i in range(25):
        limited.warning("fallo %d", i)
    assert len(cap.lines) == 10 and limited.suppressed == 15
    now[0] = 61.0
    limited.warning("otra vez")
    assert cap.lines[-2] == "15 mensajes de aviso suprimidos por límite de ritmo."
    assert cap.lines[-1] == "otra vez" and len(cap.lines) == 12


def test_los_avisos_del_lector_llevan_tope() -> None:
    from collectors_support import FakeContexts, FakeEvt, make_renderer

    renderer = make_renderer(spec_of("system"), FakeEvt(), FakeContexts())
    for i in range(40):
        renderer.render(FakeHandle(i, 7045, P_SCM, fail_system=True, xml=None))
    assert renderer.render_errors == 40 and renderer.parse_errors == 40
    assert renderer.warnings_suppressed >= 40  # 80 avisos posibles, como mucho 10 por minuto


@pytest.fixture(scope="module")
def sample_tool():
    path = spec_path = __import__("pathlib").Path(__file__).resolve().parent.parent / "tools" / "sample_events.py"
    spec = importlib.util.spec_from_file_location("sample_events_tool", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert spec_path.exists()
    return module


def test_herramienta_escapa_control_y_bidi(sample_tool) -> None:
    evil = "a\x1b[31mrojo\x00\u202eolleh\u2066x\u2029y\ud800z\n"
    out = sample_tool._safe(evil)
    assert all(ord(c) >= 0x20 and c not in "\u202e\u2066\u2029\x7f" for c in out)
    assert "\\u001b" in out and "\\u202e" in out and "\\u2066" in out and "\\u2029" in out
    assert "\\u000a" in out and "\\ud800" in out
    assert sample_tool._safe("normal ñ ü") == "normal ñ ü"
    assert "\\u" in sample_tool._show("Image", "C:\\a\x07.exe", False)
    assert "\x1b" not in sample_tool._show("Path", "\x1b[2J" + "x" * 100, True)
    assert sample_tool._show("CommandLine", "x\x1b", False).startswith("<2 caracteres")
    assert any(spec.source for spec in CHANNELS)
