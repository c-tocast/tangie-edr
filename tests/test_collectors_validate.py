"""Validación de proveedor y proceso escritor (anti-falsificación)."""

from __future__ import annotations

from datetime import timedelta

import pytest
from collectors_support import (
    T0, USER_SID, FakeContexts, FakeEvt, FakeHandle, FakeProcessApi, Mono, make_renderer,
    make_validator, spec_of,
)

from tangie.collectors.channels import P_EVENTLOG, P_SCM, P_SECURITY, P_SYSMON
from tangie.collectors.validate import BOOT_MARGIN_SECONDS, WriterResolver, find_scm_pid, query_eventlog_pid


def check(source: str, handle: FakeHandle, **kw):
    spec = spec_of(source)
    rendered = make_renderer(spec, FakeEvt(), FakeContexts()).render(handle)
    return make_validator(spec, **kw).check(rendered)


def test_proveedor_correcto_pasa() -> None:
    assert check("sysmon", FakeHandle(1, 1, P_SYSMON, user=USER_SID)).ok
    assert check("security", FakeHandle(1, 4624, P_SECURITY)).ok
    assert check("system", FakeHandle(1, 7036, P_SCM, pid=200)).ok


@pytest.mark.parametrize(
    ("source", "event_id", "provider"),
    [
        ("sysmon", 1, "Microsoft-Windows-Sysmon-Falso"),
        ("sysmon", 1, "microsoft-windows-sysmon"),  # la lista es exacta
        ("sysmon", 1, ""),
        ("security", 4624, P_EVENTLOG),  # proveedor válido del canal pero no de ese evento
        ("security", 1102, P_SECURITY),
        ("system", 7045, P_EVENTLOG),
        ("system", 104, P_SCM),
        ("defender", 1116, "Otro"),
        ("powershell", 4104, "Microsoft-Windows-PowerShell-Falso"),
    ],
)
def test_proveedor_incorrecto_es_falsificado(source: str, event_id: int, provider: str) -> None:
    verdict = check(source, FakeHandle(1, event_id, provider))
    assert not verdict.ok
    assert verdict.actual == (provider or "(sin nombre)") and verdict.expected


@pytest.mark.parametrize(
    ("event_id", "provider", "good_pid"),
    [(7045, P_SCM, 200), (104, P_EVENTLOG, 100)],
)
def test_escritor_esperado_por_pid(event_id: int, provider: str, good_pid: int) -> None:
    assert check("system", FakeHandle(1, event_id, provider, pid=good_pid, user=USER_SID)).ok
    bad = check("system", FakeHandle(1, event_id, provider, pid=4242, user=USER_SID))
    assert not bad.ok and bad.actual == "PID 4242" and str(good_pid) in bad.expected


@pytest.mark.parametrize(("event_id", "provider"), [(7045, P_SCM), (104, P_EVENTLOG)])
def test_usuario_system_no_prueba_el_origen(event_id: int, provider: str) -> None:
    forged = check("system", FakeHandle(1, event_id, provider, pid=4242, user="S-1-5-18"))
    assert not forged.ok and not forged.unverified
    good_pid = 200 if event_id == 7045 else 100
    ok = check("system", FakeHandle(1, event_id, provider, pid=good_pid, user="S-1-5-18"))
    assert ok.ok and not ok.unverified


@pytest.mark.parametrize("event_id", [7036, 7040, 7034, 7031, 7045])
def test_todo_evento_del_scm_exige_services_exe(event_id: int) -> None:
    assert check("system", FakeHandle(1, event_id, P_SCM, pid=200, user=USER_SID)).ok
    bad = check("system", FakeHandle(1, event_id, P_SCM, pid=4242, user="S-1-5-18"))
    assert not bad.ok and "services.exe" in bad.expected
    assert check("system", FakeHandle(1, event_id, P_SCM, user=USER_SID), scm_pid=None).unverified


@pytest.mark.parametrize("event_id", [1116, 1117, 1118, 1119, 5001, 5007, 5010, 5012, 5013])
def test_todo_evento_de_defender_exige_el_proceso_de_windefend(event_id: int) -> None:
    prov = "Microsoft-Windows-Windows Defender"
    ok = check("defender", FakeHandle(1, event_id, prov, pid=300, user=USER_SID))
    assert ok.ok and not ok.unverified
    bad = check("defender", FakeHandle(1, event_id, prov, pid=4242, user="S-1-5-18"))
    assert not bad.ok and "WinDefend" in bad.expected and bad.actual == "PID 4242"
    # WinDefend no corre / no resoluble: sin verificar, nunca OK limpio
    unresolved = check("defender", FakeHandle(1, event_id, prov, pid=300), defender_pid=None)
    assert unresolved.ok and unresolved.unverified and not unresolved.inherent
    missing = FakeHandle(1, event_id, prov)
    missing.pid = None  # type: ignore[assignment]
    assert check("defender", missing).unverified


PROV_DEF = "Microsoft-Windows-Windows Defender"


def resolver_of(*, eventlog=None, scm=None, defender=None, boot=0.0, wall=None):
    from tangie.collectors.validate import WriterResolver

    kw = {"wall": wall} if wall is not None else {}
    return WriterResolver(
        eventlog_pid=lambda: eventlog, scm_pid=lambda: scm, defender_pid=lambda: defender,
        boot_time=lambda: boot, monotonic=Mono(), process_api=FakeProcessApi(), **kw,
    )


def validate_event(source: str, handle: FakeHandle, resolver, *, boot_rid=None, observed_from=0.0):
    from tangie.collectors.validate import EventValidator

    spec = spec_of(source)
    # observed_from: instante en que el validador empezó a vigilar (0 = desde siempre)
    validator = EventValidator(spec, resolver, clock=lambda: observed_from)
    validator.set_boot_record_id(boot_rid)
    rendered = make_renderer(spec, FakeEvt(), FakeContexts()).render(handle)
    return validator.check(rendered)


def test_defender_instancia_anterior_solo_es_no_verificable_si_la_hora_es_anterior_a_la_actual() -> None:
    created = (T0 + timedelta(hours=1)).timestamp()
    resolver = resolver_of(defender=[(300, created)])
    older = FakeHandle(1, 5007, PROV_DEF, pid=4540, user=USER_SID, time_utc=T0)
    # el validador empezó a vigilar DESPUÉS del evento y antes de crearse el MsMpEng.exe actual
    started = (T0 + timedelta(minutes=30)).timestamp()
    v = validate_event("defender", older, resolver, observed_from=started)
    assert v.ok and v.unverified and v.quiet  # un MsMpEng.exe previo (reinicio por actualización)
    later = FakeHandle(2, 5007, PROV_DEF, pid=4540, user=USER_SID, time_utc=T0 + timedelta(hours=2))
    assert not validate_event("defender", later, resolver).ok  # posterior: el PID debería ser 300
    good = FakeHandle(3, 5007, PROV_DEF, pid=300, user=USER_SID, time_utc=T0 + timedelta(hours=2))
    v = validate_event("defender", good, resolver)
    assert v.ok and not v.unverified


def test_defender_parado_es_no_verificado_con_motivo_de_degradacion() -> None:
    from tangie.collectors.validate import DEFENDER_DOWN_REASON

    v = validate_event("defender", FakeHandle(1, 5007, PROV_DEF, pid=300, time_utc=T0), resolver_of(defender=[]))
    assert v.ok and v.unverified and not v.quiet
    assert v.reason == DEFENDER_DOWN_REASON == "Defender no está en ejecución; no se puede verificar el origen"


def test_defender_acepta_los_pid_de_los_tres_servicios() -> None:
    resolver = resolver_of(defender=[(300, None), (301, None), (302, None)])
    for pid in (300, 301, 302):
        v = validate_event("defender", FakeHandle(1, 5007, PROV_DEF, pid=pid, time_utc=T0), resolver)
        assert v.ok and not v.unverified
    assert not validate_event("defender", FakeHandle(1, 5007, PROV_DEF, pid=303, time_utc=T0), resolver).ok


def test_query_defender_instances_consulta_los_tres_servicios(monkeypatch) -> None:
    from tangie.collectors import validate as v

    asked: list[str] = []

    def fake(name: str, *, quiet: bool = False):
        asked.append(name)
        return {"WinDefend": (10, 1.0), "MDCoreSvc": (12, 3.0)}.get(name)

    monkeypatch.setattr(v, "query_service_instance", fake)
    assert v.query_defender_instances() == [(10, 1.0), (12, 3.0)]  # WdNisSvc no existe
    assert asked == ["WinDefend", "WdNisSvc", "MDCoreSvc"]


def test_arranque_anterior_por_record_id_nunca_es_ok_limpio() -> None:
    boot = (T0 + timedelta(hours=1)).timestamp()
    resolver = resolver_of(scm=[(200, None)], boot=boot)
    old = FakeHandle(50, 7045, P_SCM, pid=200, user=USER_SID, time_utc=T0)
    v = validate_event("system", old, resolver, boot_rid=100)
    assert v.ok and v.unverified and v.quiet  # aunque el PID coincida numéricamente
    # N1: se exige registro anterior Y hora anterior al arranque
    late = FakeHandle(50, 7045, P_SCM, pid=200, user=USER_SID, time_utc=T0 + timedelta(hours=2))
    v = validate_event("system", late, resolver, boot_rid=100)  # registro bajo, pero hora posterior
    assert v.ok and not v.unverified
    new = FakeHandle(150, 7045, P_SCM, pid=200, user=USER_SID, time_utc=T0)
    v = validate_event("system", new, resolver, boot_rid=100)  # registro alto, hora anterior
    assert v.ok and not v.unverified  # discrepancia entre ambos datos: se valida por PID
    bad = FakeHandle(150, 7045, P_SCM, pid=4242, user=USER_SID, time_utc=T0 + timedelta(hours=2))
    assert not validate_event("system", bad, resolver, boot_rid=100).ok  # y el PID falso no pasa
    # sin record id de arranque se decide por la hora
    assert validate_event("system", old, resolver).unverified


def test_dentro_del_margen_de_arranque_la_discrepancia_es_no_verificada_no_falsificada() -> None:
    # services.exe actual se creó DESPUÉS del evento: ninguna instancia conocida lo cubre
    resolver = resolver_of(scm=[(200, T0.timestamp() + 5)], boot=T0.timestamp() - 30)
    bad = FakeHandle(1, 7045, P_SCM, pid=4242, user=USER_SID, time_utc=T0)
    v = validate_event("system", bad, resolver)
    assert v.ok and v.unverified
    good = FakeHandle(2, 7045, P_SCM, pid=200, user=USER_SID, time_utc=T0 + timedelta(seconds=10))
    v = validate_event("system", good, resolver)
    assert v.ok and not v.unverified
    resolver = resolver_of(scm=[(200, T0.timestamp() + 5)], boot=T0.timestamp() - 3600)  # fuera del margen
    v = validate_event("system", bad, resolver, observed_from=T0.timestamp() + 3600)
    assert v.ok and v.unverified  # anterior a la creación y a la vigilancia: no atribuible
    resolver = resolver_of(scm=[(200, T0.timestamp() - 600)], boot=T0.timestamp() - 3600)
    assert not validate_event("system", bad, resolver).ok  # la instancia cubría el momento


def test_instancia_retirada_que_cubria_el_momento_hace_falsificado_al_otro_pid() -> None:
    from tangie.collectors.validate import WriterResolver

    current = [[(100, T0.timestamp() - 1000)]]
    now = [T0.timestamp() + 500]
    api = FakeProcessApi()
    resolver = WriterResolver(
        eventlog_pid=lambda: [(1, None)], scm_pid=lambda: current[0], defender_pid=lambda: [],
        boot_time=lambda: 0.0, monotonic=Mono(), wall=lambda: now[0], process_api=api,
    )
    resolver.refresh("scm")
    api.exits[100] = T0.timestamp() + 100  # el escritor terminó poco después del evento
    current[0] = [(300, T0.timestamp() + 200)]
    resolver.refresh("scm")
    assert resolver.covered("scm", T0.timestamp())  # lo cubría la instancia retirada
    forged = FakeHandle(1, 7045, P_SCM, pid=4242, user=USER_SID, time_utc=T0)
    from tangie.collectors.validate import EventValidator

    validator = EventValidator(spec_of("system"), resolver, clock=lambda: 0.0)
    rendered = make_renderer(spec_of("system"), FakeEvt(), FakeContexts()).render(forged)
    verdict = validator.check(rendered)
    assert not verdict.ok and not verdict.unverified
    genuine = FakeHandle(2, 7045, P_SCM, pid=100, user=USER_SID, time_utc=T0)
    assert validator.check(make_renderer(spec_of("system"), FakeEvt(), FakeContexts()).render(genuine)).ok


def test_exit_time_exacto_y_pid_reutilizado_tras_la_salida() -> None:
    from tangie.collectors.validate import WriterResolver

    start = T0.timestamp() - 1000
    current = [[(100, start)]]
    api = FakeProcessApi()
    resolver = WriterResolver(
        eventlog_pid=lambda: [], scm_pid=lambda: current[0], defender_pid=lambda: [],
        boot_time=lambda: 0.0, monotonic=Mono(), wall=lambda: T0.timestamp() + 10_000,
        process_api=api,
    )
    resolver.refresh("scm")
    exit_at = T0.timestamp() + 50.0
    assert resolver.match("scm", 100, T0.timestamp() + 40) == "ok"
    api.exits[100] = exit_at  # el identificador se señala: hora de salida exacta
    assert resolver.match("scm", 100, T0.timestamp() + 40) == "ok"  # escribió antes de salir
    # tras la salida, un evento con ese PID es de OTRO proceso (PID reutilizado): no es "ok"
    assert resolver.match("scm", 100, exit_at + 1) == "none"
    assert api.closed  # el identificador se liberó al retirar
    assert resolver.pids("scm") == (100,)


def test_proceso_que_no_se_puede_abrir_nunca_da_ok() -> None:
    from tangie.collectors.validate import EventValidator, WriterResolver

    api = FakeProcessApi()
    api.fail.add(200)
    resolver = WriterResolver(
        eventlog_pid=lambda: [(100, None)], scm_pid=lambda: [(200, None)], defender_pid=lambda: [],
        boot_time=lambda: 0.0, monotonic=Mono(), process_api=api,
    )
    assert resolver.match("scm", 200, T0.timestamp(), refresh=True) == "unopened"
    validator = EventValidator(spec_of("system"), resolver)
    event = FakeHandle(1, 7045, P_SCM, pid=200, user=USER_SID, time_utc=T0)
    v = validator.check(make_renderer(spec_of("system"), FakeEvt(), FakeContexts()).render(event))
    assert v.ok and v.unverified  # nunca un OK limpio
    assert resolver.match("eventlog", 100, T0.timestamp()) == "ok"  # los demás escritores no se ven afectados


def test_pid_reutilizado_entre_la_consulta_y_la_apertura_se_descarta() -> None:
    from tangie.collectors.validate import WriterResolver

    api = FakeProcessApi()
    api.created[200] = 9999.0  # el proceso abierto no es el que se consultó (creado en otro momento)
    resolver = WriterResolver(
        eventlog_pid=lambda: [], scm_pid=lambda: [(200, 1000.0)], defender_pid=lambda: [],
        boot_time=lambda: 0.0, monotonic=Mono(), process_api=api,
    )
    assert resolver.match("scm", 200, 1500.0, refresh=True) == "unopened"
    assert api.closed


def test_close_libera_todos_los_identificadores() -> None:
    from tangie.collectors.validate import WriterResolver

    api = FakeProcessApi()
    resolver = WriterResolver(
        eventlog_pid=lambda: [(1, None)], scm_pid=lambda: [(2, None)], defender_pid=lambda: [(3, None), (4, None)],
        boot_time=lambda: 0.0, monotonic=Mono(), process_api=api,
    )
    for kind in ("eventlog", "scm", "defender"):
        resolver.refresh(kind)
    assert len(api.opened) == 4 and not api.closed
    resolver.close()
    assert len(api.closed) == 4
    resolver.close()  # idempotente
    assert len(api.closed) == 4


def test_instancias_reales_se_abren_sin_elevacion() -> None:
    import psutil

    from tangie.collectors.validate import (
        Win32ProcessApi, find_scm_instance, query_defender_instances, query_eventlog_instance,
    )

    api = Win32ProcessApi()
    found: list[int] = []
    denied: list[str] = []
    for name, getter in (
        ("EventLog", query_eventlog_instance), ("services.exe", find_scm_instance),
        ("WinDefend", query_defender_instances),
    ):
        result = getter()
        for pid, created in (result if isinstance(result, list) else ([result] if result else [])):
            try:
                handle = api.open(pid)
            except Exception as exc:  # noqa: BLE001 - acceso denegado (p. ej. EventLog sin elevar)
                denied.append(f"{name} ({pid}): {exc}")
                continue
            try:
                assert api.exit_time(handle) is None  # sigue vivo
                started = api.creation_time(handle)
                assert started is not None and created is not None and abs(started - created) < 2.0
                found.append(pid)
            finally:
                api.close(handle)
    from tangie.common.privileges import is_elevated

    if is_elevated():
        assert denied == [], denied  # con privilegios (como LocalSystem) TODAS deben abrirse
    if not found:
        pytest.skip(f"No se pudo abrir ninguna instancia sin privilegios: {denied}")
    assert all(psutil.pid_exists(p) for p in found)
    # Lo que no se abre (el svchost de EventLog sin elevar) queda "unopened": nunca un OK limpio.
    print("no abiertas sin elevación:", denied)


def test_reutilizacion_de_pid_el_escritor_anterior_ya_no_vale() -> None:
    now = [2000.0]
    current = [[(100, 1000.0)]]
    from tangie.collectors.validate import WriterResolver

    resolver = WriterResolver(
        eventlog_pid=lambda: [(1, None)], scm_pid=lambda: current[0], defender_pid=lambda: [],
        boot_time=lambda: 0.0, monotonic=Mono(), wall=lambda: now[0], process_api=FakeProcessApi(),
    )
    assert resolver.match("scm", 100, 1500.0, refresh=True) == "ok"
    assert resolver.match("scm", 100, 500.0) == "mismatch"  # antes de crearse
    now[0] = 5000.0
    current[0] = [(200, 4900.0)]  # otro proceso ocupa su lugar: el anterior se retira en 5000
    assert resolver.match("scm", 200, 5100.0, refresh=True) == "ok"
    assert resolver.match("scm", 100, 3000.0) == "ok"  # mientras vivía
    assert resolver.match("scm", 100, 6000.0) == "mismatch"  # PID reutilizado después: no pasa
    assert resolver.match("scm", 200, 4000.0) == "mismatch"  # antes de existir el nuevo
    assert resolver.active("scm") == (200,)
    assert resolver.pids("scm") == (100, 200)


def test_pid_reutilizado_se_detecta_aunque_el_pid_numerico_coincida() -> None:
    from tangie.collectors.validate import WriterResolver

    now = [10_000.0]
    current = [[(100, 9000.0)]]
    resolver = WriterResolver(
        eventlog_pid=lambda: [(9, None)], scm_pid=lambda: current[0], defender_pid=lambda: [],
        boot_time=lambda: 0.0, monotonic=Mono(), wall=lambda: now[0], process_api=FakeProcessApi(),
    )
    resolver.refresh("scm")
    current[0] = [(100, 9500.0)]  # mismo PID, otro proceso (creación distinta)
    now[0] = 10_100.0
    resolver.refresh("scm")
    assert resolver.match("scm", 100, 9200.0) == "ok"  # el primero
    assert resolver.match("scm", 100, 9700.0) == "ok"  # el segundo
    assert resolver.match("scm", 100, 9100.0) == "ok"
    assert resolver.match("scm", 100, 8000.0) == "mismatch"


def test_services_exe_es_el_padre_del_servicio_eventlog() -> None:
    from tangie.collectors.validate import find_scm_instance

    class Proc:
        def __init__(self, pid, exe, created, parent=None):
            self.pid, self._exe, self._created, self._parent = pid, exe, created, parent

        def exe(self):
            return self._exe

        def create_time(self):
            return self._created

        def parent(self):
            return self._parent

    sys32 = "C:\\Windows\\System32"
    scm = Proc(1440, "c:\\windows\\SYSTEM32\\services.exe", 100.0)
    svc = Proc(2664, "svchost.exe", 150.0, scm)
    kw = {"eventlog": lambda: (2664, 150.0), "system_dir": lambda: sys32}
    assert find_scm_instance(process=lambda pid: svc, **kw) == (1440, 100.0)
    fake_exe = Proc(1440, "C:\\Users\\x\\services.exe", 100.0)
    svc.parent = lambda: fake_exe  # type: ignore[method-assign]
    assert find_scm_instance(process=lambda pid: svc, **kw) is None  # ruta distinta de System32
    late_parent = Proc(1440, "C:\\Windows\\System32\\services.exe", 200.0)
    svc.parent = lambda: late_parent  # type: ignore[method-assign]
    assert find_scm_instance(process=lambda pid: svc, **kw) is None  # creado después del hijo
    svc.parent = lambda: None  # type: ignore[method-assign]
    assert find_scm_instance(process=lambda pid: svc, **kw) is None
    assert find_scm_instance(eventlog=lambda: None) is None


def test_el_validador_resuelve_los_escritores_al_construirse() -> None:
    from tangie.collectors.validate import EventValidator, WriterResolver

    calls = {"eventlog": 0, "scm": 0, "defender": 0}

    def make(kind):
        def look():
            calls[kind] += 1
            return [(7, None)]
        return look

    resolver = WriterResolver(
        eventlog_pid=make("eventlog"), scm_pid=make("scm"), defender_pid=make("defender"),
        boot_time=lambda: 0.0, monotonic=Mono(), process_api=FakeProcessApi(),
    )
    EventValidator(spec_of("system"), resolver)
    assert calls == {"eventlog": 1, "scm": 1, "defender": 0}
    EventValidator(spec_of("defender"), resolver)
    assert calls["defender"] == 1
    EventValidator(spec_of("sysmon"), resolver)  # sin comprobación de escritor: no consulta nada
    assert calls == {"eventlog": 1, "scm": 1, "defender": 1}


def test_powershell_4104_es_inverificable_por_naturaleza() -> None:
    v = check("powershell", FakeHandle(1, 4104, "Microsoft-Windows-PowerShell", pid=300))
    assert v.ok and v.unverified and v.inherent
    assert not check("powershell", FakeHandle(1, 4104, "Falso")).ok  # el proveedor se sigue comprobando


def test_usuario_system_con_pid_irresoluble_sigue_sin_verificar() -> None:
    verdict = check("system", FakeHandle(1, 7045, P_SCM, pid=4242, user="S-1-5-18"), scm_pid=None)
    assert verdict.ok and verdict.unverified  # nunca un OK limpio


def test_eventos_anteriores_al_arranque_no_se_validan_por_pid() -> None:
    boot = (T0 + timedelta(hours=1)).timestamp()
    old = FakeHandle(1, 7045, P_SCM, pid=4242, user=USER_SID, time_utc=T0)
    previous = check("system", old, boot_time=boot)
    assert previous.ok and previous.unverified  # nunca un OK limpio
    margin = T0.timestamp() - BOOT_MARGIN_SECONDS - 1  # arranque 61 s antes: ya aplica el PID
    assert not check("system", old, boot_time=margin).ok
    # (la discrepancia dentro del margen de arranque se prueba con instancias que tienen hora de
    # creación; con la hora desconocida la instancia "cubre" cualquier momento y es falsificado)
    inside = check("system", old, boot_time=T0.timestamp() - 30)
    assert inside.ok and inside.unverified  # margen de arranque: no se concluye


def test_proveedor_se_comprueba_aunque_el_evento_sea_antiguo() -> None:
    boot = (T0 + timedelta(hours=1)).timestamp()
    assert not check("system", FakeHandle(1, 7045, "Falso", time_utc=T0), boot_time=boot).ok


def test_escritor_no_resoluble_se_acepta_pero_se_marca() -> None:
    verdict = check("system", FakeHandle(1, 7045, P_SCM, pid=4242, user=USER_SID), scm_pid=None)
    assert verdict.ok and verdict.unverified


def test_pid_ausente_se_acepta_marcado() -> None:
    h = FakeHandle(1, 7045, P_SCM, user=USER_SID)
    h.pid = None  # type: ignore[assignment]
    # el doble devuelve (None, 0) si el pid es None
    spec = spec_of("system")
    rendered = make_renderer(spec, FakeEvt(), FakeContexts()).render(h)
    rendered.process_id = None
    verdict = make_validator(spec).check(rendered)
    assert verdict.ok and verdict.unverified


def test_reinicio_del_servicio_recuerda_pids_y_reconsulta() -> None:
    pids = [100]
    mono = Mono()
    resolver = WriterResolver(
        eventlog_pid=lambda: pids[-1], scm_pid=lambda: 200, boot_time=lambda: 0.0, monotonic=mono,
        process_api=FakeProcessApi(),
    )
    assert resolver.pids("eventlog") == (100,)
    pids.append(555)  # EventLog reiniciado: el PID nuevo se aprende con la reconsulta
    mono.t += 1
    assert resolver.pids("eventlog") == (100,)  # caché de 30 s
    assert resolver.pids("eventlog", refresh=True) == (100, 555)
    mono.t += 100
    assert resolver.pids("eventlog") == (100, 555)  # los anteriores siguen siendo válidos


def test_validator_reconsulta_ante_discrepancia() -> None:
    pids = [100]
    spec = spec_of("system")
    resolver = WriterResolver(
        eventlog_pid=lambda: pids[-1], scm_pid=lambda: 200, boot_time=lambda: 0.0, monotonic=Mono(),
        process_api=FakeProcessApi(),
    )
    from tangie.collectors.validate import EventValidator

    validator = EventValidator(spec, resolver, clock=lambda: 0.0)
    renderer = make_renderer(spec, FakeEvt(), FakeContexts())
    first = renderer.render(FakeHandle(1, 104, P_EVENTLOG, pid=100, user=USER_SID))
    assert validator.check(first).ok
    pids.append(777)
    after_restart = renderer.render(FakeHandle(2, 104, P_EVENTLOG, pid=777, user=USER_SID))
    assert validator.check(after_restart).ok
    assert not validator.check(renderer.render(FakeHandle(3, 104, P_EVENTLOG, pid=1, user=USER_SID))).ok


def test_evento_sin_propiedades_del_sistema_no_se_valida() -> None:
    spec = spec_of("system")
    rendered = make_renderer(spec, FakeEvt(), FakeContexts()).render(
        FakeHandle(1, 7045, "Falso", fail_system=True, xml=None)
    )
    assert not rendered.system_ok
    assert make_validator(spec).check(rendered).ok


# --- resolución real en esta máquina --------------------------------------------------------


def test_pids_reales_de_eventlog_y_services_exe() -> None:
    import psutil

    pid = query_eventlog_pid()
    assert pid is not None and psutil.pid_exists(pid)
    scm = find_scm_pid()
    assert scm is not None
    assert psutil.Process(scm).name().casefold() == "services.exe"


# --- C-01: Defender tiene tres servicios; los antiguos no deben dar falsificados ---------------------

BOOT = T0.timestamp() - 36_000  # WdNisSvc vive desde el arranque (10 h antes)
MS_CREATED = (T0 + timedelta(hours=1)).timestamp()  # MsMpEng.exe actual (tras actualizar la plataforma)


def defender_resolver():
    return resolver_of(defender=[(300, MS_CREATED), (301, BOOT + 5)], boot=BOOT)


def test_evento_de_un_msmpeng_anterior_no_visto_es_no_verificado_no_falsificado() -> None:
    old = FakeHandle(1, 5007, PROV_DEF, pid=4540, user=USER_SID, time_utc=T0 + timedelta(minutes=30))
    # WdNisSvc (301) vive desde el arranque y "cubre" el momento, pero el validador empezó después
    # del evento y antes de crearse el MsMpEng.exe actual: pudo escribirlo una instancia no vista.
    started = (T0 + timedelta(hours=2)).timestamp()
    v = validate_event("defender", old, defender_resolver(), observed_from=started)
    assert v.ok and v.unverified and v.quiet


def test_mismo_instante_tras_empezar_a_vigilar_con_pid_desconocido_es_falsificado() -> None:
    event = FakeHandle(1, 5007, PROV_DEF, pid=4540, user=USER_SID, time_utc=T0 + timedelta(minutes=30))
    v = validate_event("defender", event, defender_resolver(), observed_from=T0.timestamp())
    assert not v.ok  # se vigilaba ya: un escritor nuevo se habría visto al discrepar


def test_evento_posterior_a_la_instancia_viva_mas_reciente_esta_completo() -> None:
    event = FakeHandle(1, 5007, PROV_DEF, pid=4540, user=USER_SID, time_utc=T0 + timedelta(hours=3))
    late_start = (T0 + timedelta(hours=5)).timestamp()  # el validador arrancó muy después...
    v = validate_event("defender", event, defender_resolver(), observed_from=late_start)
    assert not v.ok  # ...pero el evento es posterior a MsMpEng.exe: ya conocíamos a todos
    # un evento de MsMpEng actual sigue siendo correcto en ambos casos
    good = FakeHandle(2, 5007, PROV_DEF, pid=300, user=USER_SID, time_utc=T0 + timedelta(hours=3))
    assert validate_event("defender", good, defender_resolver(), observed_from=late_start).ok


def test_covered_ignora_las_instancias_sin_hora_de_creacion() -> None:
    from tangie.collectors.validate import WriterResolver

    api = FakeProcessApi()
    api.fail.add(300)  # sin identificador no se puede completar la hora de creación
    resolver = WriterResolver(
        eventlog_pid=lambda: [], scm_pid=lambda: [], defender_pid=lambda: [(300, None)],
        boot_time=lambda: 0.0, monotonic=Mono(), process_api=api,
    )
    resolver.refresh("defender")
    assert not resolver.covered("defender", T0.timestamp())
    assert resolver.latest_current_created("defender") is None


def test_la_hora_de_creacion_se_completa_con_el_identificador() -> None:
    from tangie.collectors.validate import WriterResolver

    api = FakeProcessApi()
    api.created[300] = 1234.0
    resolver = WriterResolver(
        eventlog_pid=lambda: [], scm_pid=lambda: [], defender_pid=lambda: [(300, None), (301, 2000.0)],
        boot_time=lambda: 0.0, monotonic=Mono(), process_api=api,
    )
    resolver.refresh("defender")
    assert resolver.covered("defender", 1500.0) and not resolver.covered("defender", 1000.0)
    assert resolver.latest_current_created("defender") == 2000.0  # el máximo entre las vivas


def test_scm_y_eventlog_mantienen_su_comportamiento_con_un_unico_escritor() -> None:
    for kind, handle_id, pid_ok in (("scm", 7045, 200), ("eventlog", 104, 100)):
        provider = P_SCM if kind == "scm" else P_EVENTLOG
        resolver = resolver_of(scm=[(200, BOOT)], eventlog=[(100, BOOT)], boot=BOOT)
        at = T0 + timedelta(hours=3)
        assert validate_event("system", FakeHandle(1, handle_id, provider, pid=pid_ok, time_utc=at), resolver).ok
        forged = FakeHandle(2, handle_id, provider, pid=4242, user="S-1-5-18", time_utc=at)
        v = validate_event("system", forged, resolver, observed_from=BOOT + 3600)
        assert not v.ok  # evento tras la vigilancia, cubierto por el único escritor: falsificado
        v = validate_event("system", forged, resolver, observed_from=at.timestamp() + 3600)
        assert not v.ok  # también posterior a la creación de la única instancia viva


def test_hora_de_creacion_desconocida_nunca_calla() -> None:
    from tangie.collectors.validate import UNKNOWN_CREATED_REASON, WriterResolver

    assert UNKNOWN_CREATED_REASON == (
        "hora de creación del proceso escritor desconocida; el origen no se puede atribuir"
    )
    api = FakeProcessApi()
    api.fail.add(301)  # sin identificador no se completa la hora de creación
    resolver = WriterResolver(
        eventlog_pid=lambda: [], scm_pid=lambda: [], defender_pid=lambda: [(300, MS_CREATED), (301, None)],
        boot_time=lambda: BOOT, monotonic=Mono(), process_api=api,
    )
    event = FakeHandle(1, 5007, PROV_DEF, pid=4540, user=USER_SID, time_utc=T0 + timedelta(minutes=30))
    v = validate_event("defender", event, resolver, observed_from=(T0 + timedelta(hours=2)).timestamp())
    assert v.ok and v.unverified and not v.quiet and v.reason == UNKNOWN_CREATED_REASON
    # con todas las horas conocidas ese mismo caso es el residuo documentado: silencioso
    v = validate_event("defender", event, defender_resolver(), observed_from=(T0 + timedelta(hours=2)).timestamp())
    assert v.ok and v.unverified and v.quiet and v.reason == ""
    # el margen de arranque y el arranque anterior siguen siendo silenciosos aunque falten horas
    inside = FakeHandle(2, 5007, PROV_DEF, pid=4540, user=USER_SID, time_utc=datetime_from(BOOT + 10))
    v = validate_event("defender", inside, resolver, observed_from=(T0 + timedelta(hours=2)).timestamp())
    assert v.ok and v.unverified and v.quiet


def datetime_from(epoch: float):
    from datetime import datetime, timezone

    return datetime.fromtimestamp(epoch, timezone.utc)


def test_hora_desconocida_degrada_el_colector_y_se_cuenta() -> None:
    from collectors_support import FakeProcessApi as Api
    from test_collectors_evtlog import Rig

    from tangie.collectors.validate import EventValidator, WriterResolver

    api = Api()
    api.fail.add(301)
    resolver = WriterResolver(
        eventlog_pid=lambda: [], scm_pid=lambda: [], defender_pid=lambda: [(300, MS_CREATED), (301, None)],
        boot_time=lambda: BOOT, monotonic=Mono(), process_api=api,
    )
    validator = EventValidator(
        spec_of("defender"), resolver, clock=lambda: (T0 + timedelta(hours=2)).timestamp()
    )
    rig = Rig("defender", validator=validator)
    rig.evt.events.append(
        FakeHandle(1, 5007, PROV_DEF, {"Product Name": "x"}, pid=4540, user=USER_SID, time_utc=T0 + timedelta(minutes=30))
    )
    rig.until(lambda: len(rig.sink.obs) == 1)
    health = rig.collector.health()
    assert rig.sink.obs[0].fields["WriterUnverified"] == "1"
    assert health.writer_unverified == 1 and health.state == "degraded"
    assert "hora de creación del proceso escritor desconocida" in health.reason
