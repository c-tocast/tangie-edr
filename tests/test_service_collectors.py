"""Cambios de H1g en los colectores: SeBackupPrivilege acotado al hilo, ``learned`` y ``build_collectors``."""

from __future__ import annotations

import threading
from typing import Any

import pytest
import win32api
import win32con
import win32security

from tangie.collectors import persistence as pers
from tangie.collectors.base import CollectorHealth
from tangie.collectors.evtlog import build_collectors
from tangie.collectors.netinventory import NetInventoryCollector
from tangie.collectors.persistence import PersistenceCollector
from tangie.collectors.synthetic import BoundedCaller
from tangie.common import privileges
from tangie.common.config import CollectorsConfig, TangieConfig

SETTINGS = {  # los orígenes de los canales de Windows
    "sysmon", "security", "system", "defender", "powershell",
}


def _in_thread(fn, timeout: float = 20.0) -> Any:
    out: list[Any] = []
    err: list[BaseException] = []

    def target() -> None:
        try:
            out.append(fn())
        except BaseException as exc:  # noqa: BLE001
            err.append(exc)

    t = threading.Thread(target=target)
    t.start()
    t.join(timeout)
    assert not t.is_alive()
    if err:
        raise err[0]
    return out[0]


def _enabled(token: Any, name: str) -> bool | None:
    luid = win32security.LookupPrivilegeValue(None, name)
    for value, attrs in win32security.GetTokenInformation(token, win32security.TokenPrivileges):
        if value == luid:
            return bool(attrs & win32con.SE_PRIVILEGE_ENABLED)
    return None  # el token no lo posee


def _process_token() -> Any:
    return win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)


def _thread_token() -> Any:
    return win32security.OpenThreadToken(win32api.GetCurrentThread(), win32con.TOKEN_QUERY, True)


# ------------------------------------------------------------ privilegio por hilo
def test_el_privilegio_se_activa_solo_en_el_hilo_y_se_revierte() -> None:
    name = "SeIncreaseWorkingSetPrivilege"  # lo tienen los usuarios normales y viene desactivado
    proc = _process_token()
    before = _enabled(proc, name)
    if before is None:
        pytest.skip("el token no posee SeIncreaseWorkingSetPrivilege")

    def work() -> tuple[bool, bool | None, bool | None, bool]:
        ok = privileges.enter_thread_privilege(name)
        tok = _thread_token()
        inside = _enabled(tok, name)
        tok.Close()
        outside = _enabled(_process_token(), name)
        privileges.leave_thread_privilege()
        try:
            _thread_token().Close()
            still = True
        except win32security.error:
            still = False  # sin token de suplantación: el hilo volvió a sus privilegios normales
        return ok, inside, outside, still

    ok, inside, outside, still = _in_thread(work)
    assert ok is True and inside is True
    assert outside == before  # el token del PROCESO no cambió
    assert still is False
    assert _enabled(_process_token(), name) == before


def test_un_privilegio_que_el_token_no_tiene_devuelve_false_y_no_deja_suplantando() -> None:
    def work() -> tuple[bool, bool]:
        ok = privileges.enter_thread_privilege("SeTcbPrivilege")  # nadie sin elevar lo tiene
        try:
            _thread_token().Close()
            impersonating = True
        except win32security.error:
            impersonating = False
        return ok, impersonating

    proc = _process_token()
    if _enabled(proc, "SeTcbPrivilege") is not None:
        pytest.skip("este proceso posee SeTcbPrivilege")
    ok, impersonating = _in_thread(work)
    assert ok is False and impersonating is False


# --------------------------------------------------------- ganchos del trabajador
def test_bounded_caller_ejecuta_los_ganchos_en_el_hilo_trabajador_y_sale_al_cerrar() -> None:
    events: list[tuple[str, int]] = []
    entered, left = threading.Event(), threading.Event()

    def init() -> bool:
        events.append(("init", threading.get_ident()))
        entered.set()
        return True

    def exit_() -> None:
        events.append(("exit", threading.get_ident()))
        left.set()

    caller = BoundedCaller(name="t-hooks", persistent=True, thread_init=init, thread_exit=exit_)
    assert caller.call(lambda x: threading.get_ident(), None, timeout=5) != threading.get_ident()
    assert entered.is_set() and events[0][1] != threading.get_ident()
    caller.close()
    assert left.wait(5)
    assert [e for e, _ in events] == ["init", "exit"] and events[0][1] == events[1][1]


def test_gancho_de_fin_no_se_llama_si_el_de_inicio_devolvio_false() -> None:
    left = threading.Event()
    caller = BoundedCaller(name="t-hooks2", persistent=True, thread_init=lambda: False, thread_exit=left.set)
    caller.call(lambda x: x, 1, timeout=5)
    caller.close()
    assert not left.wait(0.3)


def test_un_gancho_que_falla_no_impide_el_trabajo(caplog: pytest.LogCaptureFixture) -> None:
    def boom() -> bool:
        raise RuntimeError("x")

    caller = BoundedCaller(name="t-hooks3", persistent=True, thread_init=boom)
    assert caller.call(lambda x: x + 1, 1, timeout=5) == 2
    caller.close()


def test_ganchos_tambien_en_los_hilos_desechables() -> None:
    seen: list[str] = []
    caller = BoundedCaller(name="t-hooks4", persistent=False, thread_init=lambda: seen.append("i") or True,
                           thread_exit=lambda: seen.append("e"))  # fmt: skip
    assert caller.call(lambda x: x, 7, timeout=5) == 7
    assert seen == ["i", "e"]


def test_el_trabajador_de_archivos_de_persistencia_usa_el_privilegio_acotado() -> None:
    snap = pers.Snapshotter(reg=object(), services=object(), tasks=object(), wmi=object(), files=object())  # type: ignore[arg-type]
    try:
        assert snap.hash_caller._thread_init is pers._enter_backup_privilege
        assert snap.hash_caller._thread_exit is privileges.leave_thread_privilege
    finally:
        snap.close()


class _Sink:
    def submit_observation(self, obs: Any) -> bool:
        return True

    def submit_bookmark(self, channel: str, xml: str) -> bool:
        return True

    def submit_record(self, record: Any) -> bool:
        return True


class _Stub:
    def __init__(self) -> None:
        self.backup: bool | None = None

    def enable_backup(self, enabled: bool) -> None:
        self.backup = enabled

    def close(self) -> None:
        return None


def _collector(monkeypatch: pytest.MonkeyPatch, entered: list[str], **kw: Any) -> PersistenceCollector:
    monkeypatch.setattr(pers, "_enter_backup_privilege", lambda: entered.append("enter") or True)
    monkeypatch.setattr(privileges, "leave_thread_privilege", lambda: entered.append("leave"))
    return PersistenceCollector(TangieConfig(), _Sink(), snapshotter=_Stub(), com=False, **kw)


def test_el_colector_revierte_el_privilegio_al_terminar_su_hilo(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    c = _collector(monkeypatch, calls)
    c._thread_init()
    assert calls == ["enter"] and c.backup_privilege is True
    c._thread_cleanup()
    c._thread_cleanup()  # idempotente
    assert calls == ["enter", "leave"]
    c.stop(0.1)


def test_un_privilegio_inyectado_no_se_revierte(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    c = _collector(monkeypatch, calls, privilege=lambda: True)
    c._thread_init()
    c._thread_cleanup()
    assert calls == []  # no es el privilegio del servicio: no se toca el hilo
    c.stop(0.1)


def test_sin_privilegio_no_hay_nada_que_revertir(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    monkeypatch.setattr(pers, "_enter_backup_privilege", lambda: False)
    monkeypatch.setattr(privileges, "leave_thread_privilege", lambda: calls.append("leave"))
    c = PersistenceCollector(TangieConfig(), _Sink(), snapshotter=_Stub(), com=False)
    c._thread_init()
    c._thread_cleanup()
    assert calls == [] and c.backup_privilege is False and "SeBackupPrivilege" in c.health().reason
    c.stop(0.1)


# ----------------------------------------------------------------- red: learned
def test_red_aprendida_no_vuelve_a_aprender_aunque_no_haya_dispositivos() -> None:
    fresh = NetInventoryCollector(TangieConfig(), _Sink(), api=object())  # type: ignore[arg-type]
    learned = NetInventoryCollector(TangieConfig(), _Sink(), api=object(), learned=True)  # type: ignore[arg-type]
    seeded = NetInventoryCollector(
        TangieConfig(), _Sink(), api=object(), known_devices={"192.168.1.2": ("aa:bb:cc:dd:ee:ff", None)}  # type: ignore[arg-type]
    )
    try:
        assert fresh.stats()["learning"] is True and "aprendiendo" in fresh.health().reason
        assert learned.stats()["learning"] is False and "aprendiendo" not in learned.health().reason
        assert seeded.stats()["learning"] is False
    finally:
        for c in (fresh, learned, seeded):
            c.stop(0.1)


# ------------------------------------------------- SEC-08: códigos estructurados
def test_sec08_los_colectores_sinteticos_exponen_codigos_no_texto() -> None:
    net = NetInventoryCollector(TangieConfig(), _Sink(), api=object())  # type: ignore[arg-type]
    try:
        assert net.health().codes == frozenset()
        net._set_reason("probe", "3 sondeos ARP no terminaron a tiempo (se abandonan)", "workers_saturated")
        net._set_reason("scope", "otro problema sin código")
        assert net.health().codes == frozenset({"workers_saturated"})
        net._clear_reason("probe")
        assert net.health().codes == frozenset()
    finally:
        net.stop(0.1)


def test_sec08_persistencia_marca_snapshot_partial_solo_si_es_por_tiempo() -> None:
    from test_collectors_persistence import Stub

    stub = Stub()
    c = PersistenceCollector(TangieConfig(), _Sink(), snapshotter=stub, com=False)
    try:
        stub.errors["wmi_subscription"] = ["WMI: presupuesto de tiempo agotado (revisión parcial)"]
        c.snapshot_cycle(("wmi_subscription",))
        assert "snapshot_partial" in c.health().codes
        stub.errors["wmi_subscription"] = ["no se pudo leer una clave"]
        c.snapshot_cycle(("wmi_subscription",))
        assert c.health().codes == frozenset() and c.health().reason  # sigue degradado, sin código
    finally:
        c.stop(0.1)


def test_sec08_evtlog_marca_writer_unverifiable() -> None:
    found = build_collectors(CollectorsConfig(), _Sink(), {}, sources={"system"})
    try:
        c = found[0]
        assert c.health().codes == frozenset()
        c._set_reason("writer_open", "no se pudo abrir el proceso escritor (eventlog)")
        assert c.health().codes == frozenset({"writer_unverifiable"})
    finally:
        for c in found:
            c.stop(0.1)


# ------------------------------------------------------- SEC-09: record_id propio
def test_sec09_los_record_id_de_las_alertas_del_colector_son_unicos_y_monotonos() -> None:
    from datetime import datetime, timezone

    from tangie.storage.records import to_ms

    clock = datetime(2026, 1, 1, tzinfo=timezone.utc)
    found = build_collectors(CollectorsConfig(), _Sink(), {}, clock=lambda: clock, sources={"system"})
    try:
        c = found[0]
        for i in range(3):
            c._emit_tamper(6, {"Detail": f"d{i}", "Channel": "System"})  # misma milésima de segundo
        ids = [o.record_id for o in c._pending]
        assert ids == [to_ms(clock), to_ms(clock) + 1, to_ms(clock) + 2]
        assert len({o.event_uid() for o in c._pending}) == 3
    finally:
        for c in found:
            c.stop(0.1)


# --------------------------------------------------------- SEC-04: validador con cerrojo
class _Api:
    """API de procesos falsa: todo abre bien y nadie termina."""

    def open(self, pid: int) -> object:
        return object()

    def creation_time(self, handle: object) -> float:
        return 1000.0

    def exit_time(self, handle: object) -> None:
        return None

    def close(self, handle: object) -> None:
        return None


def _resolver(lookup, **kw):
    from tangie.collectors.validate import WriterResolver

    return WriterResolver(
        eventlog_pid=lookup, scm_pid=lambda: None, defender_pid=lambda: None, process_api=_Api(),
        wall=lambda: 5000.0, **kw,
    )  # fmt: skip


def test_d1_una_renovacion_lenta_no_bloquea_a_una_comprobacion_con_datos_en_cache() -> None:
    import time

    from tangie.collectors.channels import CHANNELS
    from tangie.collectors.validate import EventValidator, WriterResolver

    gate, inside = threading.Event(), threading.Event()
    slow = {"on": False}

    def lookup():
        if slow["on"]:
            inside.set()
            gate.wait(10)
        return [(100, 1000.0)]

    resolver = _resolver(lookup)
    resolver.refresh("eventlog")  # llena la caché
    assert resolver.match("eventlog", 100, 2000.0) == "ok"
    spec = next(s for s in CHANNELS if s.source == "system")
    validator = EventValidator(spec, resolver=resolver)
    slow["on"] = True
    t = threading.Thread(target=resolver.refresh, args=("eventlog",))
    t.start()
    try:
        assert inside.wait(5)  # la renovación está dentro de la consulta lenta
        t0 = time.monotonic()
        assert resolver.match("eventlog", 100, 2000.0) == "ok"  # caché fresca (< 30 s): no renueva
        assert resolver.unopened("eventlog") is False and resolver.active("eventlog") == (100,)
        assert validator.unopened_kinds() == ()
        assert time.monotonic() - t0 < 1.0  # no esperó a la renovación
    finally:
        gate.set()
        t.join(10)
    assert not t.is_alive() and resolver.match("eventlog", 100, 2000.0) == "ok"
    resolver.close()
    assert hasattr(WriterResolver.close, "__wrapped__")


def test_d1_dos_renovaciones_a_la_vez_no_duplican_instancias_ni_pierden_identificadores() -> None:
    gate = threading.Event()
    calls = {"n": 0}

    def lookup():
        calls["n"] += 1
        gate.wait(5)
        return [(100, 1000.0)]

    resolver = _resolver(lookup)
    threads = [threading.Thread(target=resolver.refresh, args=("eventlog",)) for _ in range(2)]
    for t in threads:
        t.start()
    gate.set()
    for t in threads:
        t.join(10)
    assert calls["n"] == 2 and resolver.pids("eventlog") == (100,)
    assert len(resolver._inst["eventlog"]) == 1
    resolver.close()


# ------------------------------------------------------------ build_collectors
class _Validators:
    def __init__(self) -> None:
        self.asked: list[str] = []

    def get(self, channel: str) -> Any:
        self.asked.append(channel)
        return None


def test_build_collectors_filtra_por_origen_y_pide_el_validador_compartido() -> None:
    validators = _Validators()
    found = build_collectors(CollectorsConfig(), _Sink(), {}, validators=validators, sources={"security", "system"})
    try:
        assert [c.name for c in found] == ["evtlog-security", "evtlog-system"]
        assert validators.asked == ["Security", "System"]
    finally:
        for c in found:
            c.stop(0.1)


def test_build_collectors_respeta_la_configuracion_y_sin_filtros_construye_todos() -> None:
    cfg = CollectorsConfig(sysmon=False, defender=False)
    found = build_collectors(cfg, _Sink(), {})
    try:
        assert [c.name for c in found] == ["evtlog-security", "evtlog-system", "evtlog-powershell"]
    finally:
        for c in found:
            c.stop(0.1)
    none = build_collectors(CollectorsConfig(), _Sink(), {}, sources={"sysmon"} - {"sysmon"})
    assert none == []
