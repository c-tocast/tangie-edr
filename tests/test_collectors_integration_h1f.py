"""Integración H1f: escenarios del motor real con dobles (cambio de MAC de la puerta de enlace, rebote, suspensión)."""

from __future__ import annotations

import threading

import pytest

from collectors_support import make_engine
from test_collectors_netinventory import GW, MAC_GW, Env, mac
from tangie.collectors.persistence import Snapshotter, SnapshotError
from tangie.collectors.synthetic import BoundedCaller, WorkerBusy, WorkerTimeout


@pytest.fixture
def env():
    e = Env()
    yield e
    if e.collector is not None:
        e.collector.stop(1.0)


def test_cambio_de_puerta_de_enlace_es_critico_tras_rebote_de_otro_dispositivo(env: Env) -> None:
    env.api.see(1, MAC_GW)
    env.api.see(20, mac(1))
    c = env.build()
    env.scan()
    env.sink.obs.clear()
    for m in (mac(2), mac(1), mac(2), mac(1), mac(2)):  # A-B-A-B-A-B del dispositivo 20
        env.api.table = []
        env.api.see(1, MAC_GW)
        env.api.see(20, m)
        env.scan(30)
    changes = [o for o in env.sink.obs if o.fields["Ip"] == "192.168.1.20"]
    assert len(changes) == 2 and c.mac_changes_suppressed == 3  # acotado
    assert c._devices["192.168.1.20"].mac == mac(2)  # la línea base sigue a la realidad
    env.sink.obs.clear()
    env.api.table = []
    env.api.see(1, "aa:00:00:00:00:77")
    env.api.see(20, mac(2))
    env.scan(30)
    alerts = [a for o in env.sink.obs for a in make_engine().evaluate(o)]
    crit = [a for a in alerts if a.rule_id == "TG-DEV-003"]
    assert len(crit) == 1 and crit[0].severity.name == "CRITICAL" and crit[0].evidence["Ip"] == GW


def test_una_mac_con_8_ip_emite_un_solo_arp_2_con_detail_y_no_se_repite(env: Env) -> None:
    for n in range(30, 38):
        env.api.see(n, "02:de:ad:be:ef:01")
    c = env.build()
    env.scan()
    env.sink.obs.clear()
    env.scan(30)
    assert env.sink.obs == []
    assert c._many_emitted


def test_persistencia_wmi_suspendida_aparece_como_fallo_de_instantanea() -> None:
    caller = BoundedCaller(max_abandoned=1, com=True, name="qa")
    release = threading.Event()
    with pytest.raises(WorkerTimeout):
        caller.call(lambda _: release.wait(10), 0, timeout=0.05)
    with pytest.raises(WorkerBusy):
        caller.call(lambda x: x, 1, timeout=1)
    assert caller.abandoned_alive == 1 and caller.abandoned_total == 1
    snap = Snapshotter.__new__(Snapshotter)
    snap.com_caller = caller
    snap._wmi_timeout = 1.0
    with pytest.raises(SnapshotError):
        snap.wmi_subscription([])
    release.set()
