"""Inventario de red (H1f): alcance, vecinos, sondeo, nombres y diferencias, con dobles de la API."""

from __future__ import annotations

import ctypes
import threading
import time
from ipaddress import IPv4Address, IPv4Network
from typing import Any

import pytest

from collectors_support import Clock, Mono, load_shipped_ruleset, make_engine
from tangie.collectors import netinventory as ni
from tangie.collectors.base import Collector, RecordSink
from tangie.collectors.netinventory import (
    Interface,
    NetInventoryCollector,
    Neighbour,
    RatePacer,
    compute_scope,
    is_unicast_mac,
    normalize_mac,
    sanitize_hostname,
    scan_targets,
)
from tangie.collectors.synthetic import BoundedCaller, WorkerBusy, WorkerTimeout
from tangie.common.config import CollectorsConfig, NetworkConfig, TangieConfig
from tangie.detection.observation import Observation
from tangie.storage.records import DeviceRecord

GW = "192.168.1.1"
MAC_GW = "aa:00:00:00:00:01"
SENTINEL = {"10.255.255.1": ("00:11:22:33:44:55", None)}


def ip(text: str) -> IPv4Address:
    return IPv4Address(text)


def mac(n: int) -> str:
    return f"02:00:00:00:{n >> 8:02x}:{n & 255:02x}"


class Sink:
    def __init__(self) -> None:
        self.obs: list[Observation] = []
        self.records: list[DeviceRecord] = []
        self.reject_records = False

    def submit_observation(self, obs: Observation) -> bool:
        self.obs.append(obs)
        return True

    def submit_bookmark(self, channel: str, xml: str) -> bool:
        return True

    def submit_record(self, record: Any) -> bool:
        if self.reject_records:
            return False
        self.records.append(record)
        return True

    def ids(self) -> list[int]:
        return [o.event_id for o in self.obs]


class FakeNet:
    def __init__(self) -> None:
        self.ifaces = [Interface(1, "Ethernet", ip("192.168.1.10"), 24, ip(GW), "02:aa:bb:cc:dd:ee")]
        self.table: list[Neighbour] = []
        self.arp: dict[str, Any] = {}
        self.ptr: dict[str, Any] = {}
        self.iface_error: Exception | None = None
        self.table_error: Exception | None = None
        self.probed: list[tuple[str, str]] = []
        self.lookups: list[str] = []
        self.lock = threading.Lock()
        self.on_probe: Any = None

    def interfaces(self) -> list[Interface]:
        if self.iface_error is not None:
            raise self.iface_error
        return list(self.ifaces)

    def neighbours(self) -> list[Neighbour]:
        if self.table_error is not None:
            raise self.table_error
        return list(self.table)

    def send_arp(self, dest: IPv4Address, src: IPv4Address) -> str | None:
        with self.lock:
            self.probed.append((str(dest), str(src)))
        if self.on_probe is not None:
            self.on_probe(dest)
        value = self.arp.get(str(dest))
        if isinstance(value, Exception):
            raise value
        return value

    def ptr_lookup(self, addr: IPv4Address) -> str | None:
        with self.lock:
            self.lookups.append(str(addr))
        value = self.ptr.get(str(addr))
        if callable(value):
            return value()
        if isinstance(value, Exception):
            raise value
        return value

    def see(self, last: int, m: str, state: int = 5) -> None:
        self.table.append(Neighbour(ip(f"192.168.1.{last}"), m, state))


class Env:
    def __init__(self, **net: Any) -> None:
        self.api = FakeNet()
        self.sink = Sink()
        self.clock = Clock()
        self.mono = Mono(1000.0)
        self.net_kw = {"active_probe": False, "resolve_hostnames": False, **net}
        # Un dispositivo conocido fuera del alcance: desactiva el aprendizaje del primer análisis (SEC-15)
        # sin afectar a los escenarios; las pruebas de aprendizaje ponen ``known = None``.
        self.known: dict[str, tuple[str, str | None]] | None = dict(SENTINEL)
        self.collector: NetInventoryCollector | None = None

    def build(self, **kw: Any) -> NetInventoryCollector:
        cfg = TangieConfig(network=NetworkConfig(**self.net_kw))
        self.collector = NetInventoryCollector(
            cfg, self.sink, known_devices=self.known, api=self.api,
            clock=self.clock, monotonic=self.mono, **kw,
        )
        return self.collector

    def scan(self, advance: float = 300.0) -> None:
        assert self.collector is not None
        self.mono.t += advance
        self.clock.advance(advance)
        self.collector.run_cycle()


@pytest.fixture
def env():
    e = Env()
    yield e
    if e.collector is not None:
        e.collector.stop(1.0)


# --- protocolo y ciclo de vida --------------------------------------------------------------------


def test_cumple_collector_y_record_sink(env: Env) -> None:
    c = env.build()
    assert isinstance(c, Collector) and isinstance(env.sink, RecordSink) and c.name == "arp"
    assert c.health().state == "stopped"


def test_desactivado_por_configuracion() -> None:
    for net_kw, arp in (({"enabled": False}, True), ({}, False)):
        cfg = TangieConfig(network=NetworkConfig(**net_kw), collectors=CollectorsConfig(arp=arp))
        c = NetInventoryCollector(cfg, Sink(), api=FakeNet())
        c.start()  # no hace nada
        h = c.health()
        assert h.state == "stopped" and "desactivado" in h.reason
        assert c._thread is None
        c.stop(1.0)


def test_hilo_inicia_y_se_detiene_acotado(env: Env) -> None:
    env.api.see(20, mac(20))
    c = env.build(interval_seconds=60)
    c.start()
    deadline = time.monotonic() + 5
    while c.cycles < 1 and time.monotonic() < deadline:
        time.sleep(0.01)
    assert c.cycles >= 1 and c.health().state == "running"
    t0 = time.monotonic()
    c.stop(3.0)
    assert time.monotonic() - t0 < 2.5
    assert c.health().state == "stopped"
    assert env.sink.ids() == [1]
    with pytest.raises(RuntimeError):
        c.start()


def test_record_id_monotono_y_uids_unicos(env: Env) -> None:
    for n in range(20, 25):
        env.api.see(n, mac(n))
    c = env.build()
    env.scan()
    ids = [o.record_id for o in env.sink.obs]
    assert ids == sorted(ids) and len(set(ids)) == 5 and all(i is not None for i in ids)
    assert len({o.event_uid() for o in env.sink.obs}) == 5
    assert all(o.source == "arp" and o.fields["Ip"] for o in env.sink.obs)
    assert c.health().events == 5


def test_los_fallos_se_aislan(env: Env) -> None:
    c = env.build()
    env.api.iface_error = OSError("sin red")
    env.scan()
    assert "interfaces" in c._reasons and c.check_errors == 0
    env.api.iface_error = None
    env.api.table_error = OSError("tabla")
    env.scan()
    assert "neighbours" in c._reasons and "interfaces" not in c._reasons
    env.api.table_error = None
    env.scan()
    assert not c._reasons

    def boom(_: Observation) -> bool:
        raise RuntimeError("destino roto")

    env.api.see(30, mac(30))
    env.sink.submit_observation = boom  # type: ignore[method-assign]
    env.scan()
    assert "sink" in c._reasons and len(c._pending) == 1


# --- alcance --------------------------------------------------------------------------------------


def test_alcance_automatico_y_tope_de_prefijo() -> None:
    net = NetworkConfig()
    scope = compute_scope([Interface(1, "A", ip("192.168.1.10"), 24)], net)
    assert [str(n.network) for n in scope.nets] == ["192.168.1.0/24"] and not scope.notes and not scope.problems
    scope = compute_scope([Interface(1, "A", ip("10.1.2.3"), 16)], net)
    assert [str(n.network) for n in scope.nets] == ["10.1.2.0/24"]
    assert scope.nets[0].reduced_from == IPv4Network("10.1.0.0/16") and "demasiado grande" in scope.notes[0]
    scope = compute_scope([Interface(1, "A", ip("10.1.2.3"), 22)], net)
    assert [str(n.network) for n in scope.nets] == ["10.1.0.0/22"] and not scope.notes
    scope = compute_scope([Interface(1, "A", ip("10.1.2.3"), 8)], net)
    assert [str(n.network) for n in scope.nets] == ["10.1.2.0/24"]


def test_alcance_ignora_publicas_y_prefijos_sin_hosts_y_duplicados() -> None:
    ifaces = [
        Interface(1, "pub", ip("8.8.8.8"), 24),
        Interface(2, "p2p", ip("192.168.5.1"), 31),
        Interface(3, "host", ip("192.168.6.1"), 32),
        Interface(4, "a", ip("192.168.1.10"), 24),
        Interface(5, "b", ip("192.168.1.11"), 24),  # misma subred
        Interface(6, "ll", ip("169.254.1.1"), 16),
    ]
    scope = compute_scope(ifaces, NetworkConfig())
    assert [str(n.network) for n in scope.nets] == ["192.168.1.0/24"]
    assert scope.nets[0].interface_index == 4
    empty = compute_scope([Interface(1, "pub", ip("8.8.8.8"), 24)], NetworkConfig())
    assert not empty.nets and empty.problems


def test_subred_configurada_solo_si_esta_en_enlace() -> None:
    ifaces = [Interface(1, "A", ip("192.168.1.10"), 24), Interface(2, "B", ip("10.0.0.5"), 16)]
    net = NetworkConfig(subnets=["192.168.1.0/25", "192.168.7.0/24", "10.0.3.0/24"])  # type: ignore[arg-type]
    scope = compute_scope(ifaces, net)
    assert [str(n.network) for n in scope.nets] == ["192.168.1.0/25", "10.0.3.0/24"]
    assert len(scope.problems) == 1 and "192.168.7.0/24" in scope.problems[0] and "no está en enlace" in scope.problems[0]
    # la subred enrutada NO se sondea
    targets, _ = scan_targets(scope, frozenset())
    assert all(IPv4Address(t[0]) not in IPv4Network("192.168.7.0/24") for t in targets)


def test_sin_subredes_y_sin_descubrimiento_degrada() -> None:
    scope = compute_scope([Interface(1, "A", ip("192.168.1.10"), 24)], NetworkConfig(auto_discover=False))
    assert not scope.nets and scope.problems


def test_objetivos_excluyen_propias_red_y_difusion_y_respetan_el_tope() -> None:
    scope = compute_scope([Interface(1, "A", ip("192.168.1.10"), 24)], NetworkConfig())
    targets, skipped = scan_targets(scope, frozenset({ip("192.168.1.10")}))
    addrs = {str(t[0]) for t in targets}
    assert len(targets) == 253 and not skipped
    assert not addrs & {"192.168.1.0", "192.168.1.255", "192.168.1.10"}
    assert all(t[1] == ip("192.168.1.10") for t in targets)
    big = compute_scope(
        [Interface(1, "A", ip("10.0.0.1"), 22), Interface(2, "B", ip("10.1.0.1"), 22)], NetworkConfig()
    )
    targets, skipped = scan_targets(big, frozenset())
    assert len(targets) == ni.MAX_SCAN_ADDRESSES == 1024 and skipped == 2 * 1022 - 1024


def test_el_tope_de_direcciones_se_anota_en_la_salud(env: Env) -> None:
    env.net_kw["active_probe"] = True
    env.api.ifaces = [Interface(1, "A", ip("10.0.0.1"), 22), Interface(2, "B", ip("10.1.0.1"), 22)]
    c = env.build()
    c._sleep = lambda s: False  # type: ignore[method-assign]
    env.scan()
    assert len(env.api.probed) == 1024 and c.targets_capped == 2 * 1021 - 1024
    assert "1024 direcciones" in c.health().reason


def test_nota_de_subred_reducida_en_la_salud(env: Env) -> None:
    env.api.ifaces = [Interface(1, "Wi-Fi", ip("10.1.2.3"), 16, ip("10.1.0.1"))]
    c = env.build()
    env.scan()
    assert "10.1.2.0/24" in c.health().reason and not c._reasons


# --- utilidades -------------------------------------------------------------------------------------


def test_mac_validas_y_normalizacion() -> None:
    assert normalize_mac("AA-BB-CC-DD-EE-FF") == "aa:bb:cc:dd:ee:ff"
    assert normalize_mac("aabb.ccdd.eeff") == "aa:bb:cc:dd:ee:ff"
    assert normalize_mac("aa:bb") is None and normalize_mac("zz:bb:cc:dd:ee:ff") is None
    assert is_unicast_mac("02:00:00:00:00:01") and is_unicast_mac("fc:9d:05:8d:7d:37")
    for bad in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "01:00:5e:00:00:01", "33:33:00:00:00:01", "xx"):
        assert not is_unicast_mac(bad)


def test_hostname_saneado() -> None:
    assert sanitize_hostname("nas-01.lan.") == "nas-01.lan"
    assert sanitize_hostname("a\x00b\r\nc<script>") == "a?b??c?script?"
    assert len(sanitize_hostname("a" * 1000) or "") == 253
    assert sanitize_hostname("") is None and sanitize_hostname("???") is None and sanitize_hostname("ñandú") == "?and?"


def test_estructuras_ctypes_tienen_el_tamano_de_windows() -> None:
    assert ctypes.sizeof(ni._NetRow) == 88  # MIB_IPNET_ROW2 en x64
    assert ctypes.sizeof(ni._Adapter) == 216  # hasta FirstGatewayAddress
    assert ctypes.sizeof(ni._DnsRecord) == 40


# --- tabla de vecinos (pasivo) --------------------------------------------------------------------------


def test_filtrado_de_la_tabla_de_vecinos(env: Env) -> None:
    api = env.api
    api.see(20, mac(20), 5)  # alcanzable
    api.see(21, mac(21), 4)  # obsoleto
    api.see(22, mac(22), 3)  # retraso
    api.see(23, mac(23), 2)  # sondeo
    api.see(24, mac(24), 6)  # permanente
    api.see(25, mac(25), 1)  # incompleto: no
    api.see(26, mac(26), 0)  # inalcanzable: no
    api.see(27, "00:00:00:00:00:00")
    api.see(28, "ff:ff:ff:ff:ff:ff")
    api.see(29, "01:00:5e:00:00:01")
    api.see(10, mac(10))  # propia
    api.see(0, mac(100))  # dirección de red
    api.see(255, mac(101))  # difusión
    api.table.append(Neighbour(ip("192.168.9.9"), mac(102), 5))  # fuera del alcance
    c = env.build()
    env.scan()
    assert sorted(o.fields["Ip"] for o in env.sink.obs) == [f"192.168.1.{n}" for n in (20, 21, 22, 23, 24)]
    assert c.last_devices_seen == 5


# --- sondeo activo -----------------------------------------------------------------------------------------


def test_pacer_espacia_los_sondeos() -> None:
    delays: list[float] = []
    pacer = RatePacer(20, lambda: 100.0, lambda s: (delays.append(s), False)[1])
    for _ in range(5):
        assert pacer.acquire()
    assert delays == pytest.approx([0.05, 0.10, 0.15, 0.20])
    with pytest.raises(ValueError):
        RatePacer(0)


def test_pacer_interrumpible() -> None:
    pacer = RatePacer(1, lambda: 0.0, lambda s: True)
    assert pacer.acquire()  # el primero no espera
    assert not pacer.acquire()  # la espera se interrumpió: parada


def test_sondeo_activo_resultados_y_acotado(env: Env) -> None:
    env.net_kw["active_probe"] = True
    env.net_kw["probe_rate_per_second"] = 20
    active = 0
    peak = 0
    lock = threading.Lock()

    def on_probe(_: IPv4Address) -> None:
        nonlocal active, peak
        with lock:
            active += 1
            peak = max(peak, active)
        time.sleep(0.01)
        with lock:
            active -= 1

    env.api.on_probe = on_probe
    env.api.arp = {"192.168.1.20": mac(20), "192.168.1.21": "00:00:00:00:00:00", "192.168.1.22": None}
    env.api.arp["192.168.1.23"] = OSError("fallo")
    c = env.build()
    c._sleep = lambda s: False  # type: ignore[method-assign]  # sin esperas reales de ritmo
    env.scan()
    assert len(env.api.probed) == 253 and len({p[0] for p in env.api.probed}) == 253
    assert all(src == "192.168.1.10" for _, src in env.api.probed)
    assert "192.168.1.10" not in {d for d, _ in env.api.probed}
    assert 1 < peak <= 16
    assert [o.fields["Ip"] for o in env.sink.obs] == ["192.168.1.20"]  # MAC de ceros descartada
    assert c.probes_sent == 252 and c.probe_errors == 1


def test_el_sondeo_prevalece_sobre_la_tabla(env: Env) -> None:
    env.net_kw["active_probe"] = True
    env.api.see(20, mac(20))
    env.api.arp = {"192.168.1.20": mac(99)}
    c = env.build()
    c._sleep = lambda s: False  # type: ignore[method-assign]
    env.scan()
    assert env.sink.obs[0].fields["Mac"] == mac(99)


def test_el_sondeo_se_interrumpe_con_la_parada(env: Env) -> None:
    env.net_kw["active_probe"] = True
    c = env.build()
    c._sleep = lambda s: False  # type: ignore[method-assign]
    count = 0

    def on_probe(_: IPv4Address) -> None:
        nonlocal count
        count += 1
        if count == 5:
            c._win.SetEvent(c._stop_evt)

    env.api.on_probe = on_probe
    env.scan()
    assert 5 <= len(env.api.probed) < 100


def test_pasivo_sin_sondeo_no_envia_arp(env: Env) -> None:
    env.build()
    env.scan()
    assert env.api.probed == []


# --- nombres (PTR) ---------------------------------------------------------------------------------------------


def test_nombres_solo_para_dispositivos_nuevos(env: Env) -> None:
    env.net_kw["resolve_hostnames"] = True
    env.api.ptr = {"192.168.1.20": "nas.lan.", "192.168.1.21": "evil\x00<b>.lan", "192.168.1.22": OSError("dns")}
    for n in (20, 21, 22, 23):
        env.api.see(n, mac(n))
    c = env.build()
    env.scan()
    by_ip = {o.fields["Ip"]: o.fields.get("Hostname") for o in env.sink.obs}
    assert by_ip == {
        "192.168.1.20": "nas.lan",
        "192.168.1.21": "evil??b?.lan",
        "192.168.1.22": None,
        "192.168.1.23": None,
    }
    assert sorted(env.api.lookups) == [f"192.168.1.{n}" for n in (20, 21, 22, 23)]
    recs = {r.ip: r.hostname for r in env.sink.records}
    assert recs["192.168.1.20"] == "nas.lan"
    env.scan()
    assert len(env.api.lookups) == 4  # no se repiten los nombres de dispositivos ya conocidos
    assert c.lookups == 4 and c.lookups_abandoned == 0


def test_consulta_ptr_bloqueada_se_abandona_con_plazo_duro(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ni, "PTR_TIMEOUT_SECONDS", 0.2)
    env.net_kw["resolve_hostnames"] = True
    release = threading.Event()
    env.api.ptr = {"192.168.1.20": lambda: (release.wait(10), "tarde.lan")[1], "192.168.1.21": "ok.lan"}
    for n in (20, 21):
        env.api.see(n, mac(n))
    c = env.build()
    t0 = time.monotonic()
    env.scan()
    assert time.monotonic() - t0 < 3
    by_ip = {o.fields["Ip"]: o.fields.get("Hostname") for o in env.sink.obs}
    assert by_ip == {"192.168.1.20": None, "192.168.1.21": "ok.lan"}
    assert c.lookups_abandoned == 1 and c._resolver.abandoned_alive == 1
    release.set()


def test_consultas_ptr_concurrencia_maxima_4(env: Env) -> None:
    env.net_kw["resolve_hostnames"] = True
    active = 0
    peak = 0
    lock = threading.Lock()

    def slow() -> str:
        nonlocal active, peak
        with lock:
            active += 1
            peak = max(peak, active)
        time.sleep(0.03)
        with lock:
            active -= 1
        return "h.lan"

    for n in range(20, 40):
        env.api.ptr[f"192.168.1.{n}"] = slow
        env.api.see(n, mac(n))
    env.build()
    env.scan()
    assert 1 < peak <= ni.MAX_PTR_WORKERS


def test_tope_de_consultas_por_analisis(env: Env) -> None:
    env.net_kw["resolve_hostnames"] = True
    for n in range(21, 121):
        env.api.see(n, mac(n))
    c = env.build()
    env.scan()
    assert len(env.api.lookups) == ni.MAX_LOOKUPS_PER_SCAN
    assert len(env.sink.obs) == 100 and c.lookups == ni.MAX_LOOKUPS_PER_SCAN


def test_demasiados_trabajadores_abandonados_suspende_las_consultas(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ni, "PTR_TIMEOUT_SECONDS", 0.05)
    env.net_kw["resolve_hostnames"] = True
    release = threading.Event()
    for n in range(20, 30):
        env.api.ptr[f"192.168.1.{n}"] = lambda: (release.wait(10), None)[1]
        env.api.see(n, mac(n))
    c = env.build(resolver=BoundedCaller(max_abandoned=2, name="t"))
    env.scan()
    assert c.lookups_abandoned == 4 and "lookups" in c._reasons  # 4 simultáneas; el resto, rechazadas
    assert len(env.sink.obs) == 10  # los dispositivos se notifican igualmente
    release.set()


# --- diferencias -------------------------------------------------------------------------------------------------


def test_dispositivo_nuevo_una_vez_y_registros(env: Env) -> None:
    env.api.see(20, mac(20))
    env.api.see(1, MAC_GW)
    c = env.build()
    env.scan()
    assert env.sink.ids() == [1, 1]
    first = {o.fields["Ip"]: o.fields for o in env.sink.obs}
    assert first[GW]["IsGateway"] == "true" and first["192.168.1.20"]["IsGateway"] == "false"
    assert first["192.168.1.20"]["Mac"] == mac(20) and "Hostname" not in first["192.168.1.20"]
    assert {r.ip for r in env.sink.records} == {GW, "192.168.1.20"}
    assert all(r.seen_utc == env.clock.now for r in env.sink.records)
    env.scan()  # (los upserts se repiten en cada análisis)
    assert env.sink.ids() == [1, 1] and len(env.sink.records) == 4  # upserts cada análisis
    assert c.health().events == 2


def test_cambio_de_mac_de_dispositivo_y_de_puerta_de_enlace(env: Env) -> None:
    env.api.see(1, MAC_GW)
    env.api.see(20, mac(20))
    env.build()
    env.scan()
    env.sink.obs.clear()
    env.api.table = []
    env.api.see(1, "aa:00:00:00:00:99")
    env.api.see(20, mac(21))
    env.scan()
    changes = {o.fields["Ip"]: o for o in env.sink.obs}
    assert [o.event_id for o in env.sink.obs] == [2, 2]
    assert env.sink.obs[0].fields["Ip"] == GW  # la puerta de enlace va primero (prioridad)
    assert changes[GW].fields["IsGateway"] == "true" and changes[GW].fields["PreviousMac"] == MAC_GW
    assert changes["192.168.1.20"].fields["IsGateway"] == "false"
    assert changes["192.168.1.20"].fields["PreviousMac"] == mac(20)
    env.sink.obs.clear()
    env.scan()
    assert env.sink.obs == []  # la línea base sigue a la realidad


def test_linea_base_del_almacenamiento(env: Env) -> None:
    env.known = {
        "192.168.1.20": ("AA-BB-CC-DD-EE-01", "nas"),
        "192.168.1.21": ("02:00:00:00:00:15", None),
        "999.1.1.1": ("02:00:00:00:00:16", None),
        "192.168.1.22": ("basura", None),
        "fe80::1": ("02:00:00:00:00:17", None),
    }
    env.api.see(20, "aa:bb:cc:dd:ee:01")  # igual
    env.api.see(21, "02:00:00:00:99:99")  # cambió
    env.api.see(22, mac(22))  # nuevo (la entrada conocida era inválida)
    c = env.build()
    assert c.known_skipped == 3
    env.scan()
    assert sorted((o.event_id, o.fields["Ip"]) for o in env.sink.obs) == [(1, "192.168.1.22"), (2, "192.168.1.21")]
    recs = {r.ip: r for r in env.sink.records}
    assert recs["192.168.1.20"].hostname == "nas"


def test_una_mac_con_muchas_ip_es_un_unico_arp_2(env: Env) -> None:
    for n in range(20, 29):  # 9 IP con la misma MAC
        env.api.see(n, "02:de:ad:be:ef:01")
    env.api.see(40, mac(40))
    env.build()
    env.scan()
    many = [o for o in env.sink.obs if o.event_id == 2]
    assert len(many) == 1
    f = many[0].fields
    assert f["Mac"] == "02:de:ad:be:ef:01" and f["Ip"] == "192.168.1.20" and f["IsGateway"] == "false"
    assert "9 direcciones IP" in f["Detail"] and "suplantación ARP" in f["Detail"] and "PreviousMac" not in f
    assert sum(1 for o in env.sink.obs if o.event_id == 1) == 10
    env.sink.obs.clear()
    env.scan(60)  # mismo conjunto de IP: no se repite
    env.scan(7000)  # ni aunque pase el tiempo (SEC-08)
    assert env.sink.obs == []
    env.api.table = [n for n in env.api.table if str(n.ip) != "192.168.1.28"]
    env.scan(60)  # el conjunto se reduce: no se repite
    assert env.sink.obs == []
    env.api.see(29, "02:de:ad:be:ef:01")  # el conjunto crece: se repite
    env.scan(60)
    assert [o.event_id for o in env.sink.obs if "Detail" in o.fields] == [2]


def test_con_menos_de_8_ip_por_mac_no_hay_aviso(env: Env) -> None:
    for n in range(20, 27):
        env.api.see(n, "02:de:ad:be:ef:01")
    env.build()
    env.scan()
    assert env.sink.ids() == [1] * 7


def test_mac_de_la_puerta_de_enlace_con_muchas_ip_lo_indica(env: Env) -> None:
    env.api.see(1, MAC_GW)
    for n in range(20, 28):
        env.api.see(n, MAC_GW)
    env.build()
    env.scan()
    many = [o for o in env.sink.obs if o.event_id == 2]
    assert len(many) == 1 and "puerta de enlace" in many[0].fields["Detail"]
    assert many[0].fields["IsGateway"] == "false"


def test_dispositivo_desaparecido_una_sola_vez(env: Env) -> None:
    env.api.see(20, mac(20))
    env.api.see(21, mac(21))
    env.build(device_gone_seconds=86400)
    env.scan()
    env.sink.obs.clear()
    env.api.table = []
    env.api.see(21, mac(21))
    env.scan(3600)
    assert env.sink.obs == []
    env.scan(86400)  # 20 lleva más de 24 h sin verse; 21 sigue visto
    env.api.table = []
    env.api.see(21, mac(21))
    env.scan(10)
    gone = [o for o in env.sink.obs if o.event_id == 3]
    assert [o.fields["Ip"] for o in gone] == ["192.168.1.20"] and gone[0].fields["Mac"] == mac(20)
    env.scan(86400)
    env.api.table = []
    env.api.see(21, mac(21))
    env.scan(86400)
    assert sum(1 for o in env.sink.obs if o.event_id == 3) == 1
    # reaparece: no es nuevo; si vuelve a desaparecer se informa de nuevo
    env.api.see(20, mac(20))
    env.scan(10)
    assert not [o for o in env.sink.obs if o.event_id == 1]
    env.api.table = []
    env.api.see(21, mac(21))
    env.scan(86400 + 10)
    assert sum(1 for o in env.sink.obs if o.event_id == 3) == 2


def test_no_se_declaran_desaparecidos_los_de_otra_red(env: Env) -> None:
    env.known = {"192.168.77.5": (mac(5), None)}  # otra red: fuera del alcance actual
    env.api.see(20, mac(20))
    env.build()
    env.scan(10)
    env.scan(86400 * 3)
    assert not [o for o in env.sink.obs if o.event_id == 3]


def test_sin_interfaces_utiles_no_hay_desaparecidos(env: Env) -> None:
    env.known = {"192.168.1.5": (mac(5), None)}
    c = env.build()
    env.api.ifaces = []
    env.scan(86400 * 3)
    assert env.sink.obs == [] and "scope" in c._reasons


def test_limite_de_cambios_de_mac_por_ip(env: Env) -> None:
    env.api.see(20, mac(1))
    c = env.build()
    env.scan()
    env.sink.obs.clear()

    def flip(m: str, advance: float = 30.0) -> None:
        env.api.table = []
        env.api.see(20, m)
        env.scan(advance)

    flip(mac(2))  # A -> B: se notifica
    flip(mac(1))  # B -> A: otra MAC distinta de las ya notificadas: se notifica
    flip(mac(2))  # A -> B otra vez dentro de la ventana: se suprime
    flip(mac(1))
    assert [o.fields["Mac"] for o in env.sink.obs] == [mac(2), mac(1)]
    assert c.mac_changes_suppressed == 2
    flip(mac(2), 700)  # ventana nueva: se notifica
    assert [o.fields["Mac"] for o in env.sink.obs] == [mac(2), mac(1), mac(2)]


def test_desbordamiento_de_observaciones_se_cuenta_y_se_reintenta(env: Env) -> None:
    env.api.ifaces = [Interface(1, "A", ip("10.0.0.1"), 22, ip("10.0.0.254"))]
    for n in range(300):
        env.api.table.append(Neighbour(ip(f"10.0.{1 + n // 250}.{n % 250 + 1}"), mac(n), 5))
    c = env.build()
    env.scan()
    assert len(env.sink.obs) == ni.MAX_OBS_PER_SCAN == 256
    assert c.overflow_dropped == 44 and "44 cambios" in c.health().reason
    assert len(c._devices) == 1 + 256 and len(env.sink.records) == 256  # (+1: el centinela conocido)
    env.scan()
    assert len(env.sink.obs) == 300 and len(c._devices) == 1 + 300 and "overflow" not in c._notes
    assert len({o.fields["Ip"] for o in env.sink.obs}) == 300  # ninguno se duplicó ni se perdió


def test_tope_de_dispositivos(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ni, "MAX_DEVICES", 3)
    for n in range(20, 26):
        env.api.see(n, mac(n))
    c = env.build()
    env.scan()
    assert len(c._devices) == 3 and c.device_cap_hits == 4 and len(env.sink.obs) == 2  # (centinela + 2)
    assert "inventario lleno" in c.health().reason


def test_contrapresion_de_registros_y_observaciones(env: Env) -> None:
    env.api.see(20, mac(20))
    env.api.see(21, mac(21))
    env.sink.reject_records = True
    c = env.build()
    env.scan()
    assert env.sink.records == [] and c.record_backpressure == 1 and len(env.sink.obs) == 2
    env.sink.reject_records = False
    env.scan()
    assert len(env.sink.records) == 2

    calls = {"n": 0}
    orig = env.sink.submit_observation

    def reject_once(obs: Observation) -> bool:
        calls["n"] += 1
        return False if calls["n"] == 1 else orig(obs)

    env.sink.submit_observation = reject_once  # type: ignore[method-assign]
    env.api.see(22, mac(22))
    n_before = len(env.sink.obs)
    env.scan()
    assert len(env.sink.obs) == n_before and len(c._pending) == 1 and c.health().backpressure_waits == 1
    env.scan()
    assert len(env.sink.obs) == n_before + 1 and not c._pending


def test_la_cola_local_descarta_la_mas_antigua(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    from tangie.collectors import synthetic

    monkeypatch.setattr(synthetic, "MAX_PENDING", 3)
    env.sink.submit_observation = lambda obs: False  # type: ignore[method-assign]
    for n in range(20, 26):
        env.api.see(n, mac(n))
    c = env.build()
    env.scan()
    assert len(c._pending) == 3 and c.health().synthetic_dropped == 3


def test_stats_y_salud(env: Env) -> None:
    env.api.see(20, mac(20))
    c = env.build()
    env.scan()
    s = c.stats()
    assert s["devices"] == 2 and s["subnets"] == 1 and s["interfaces"] == 1 and s["scans"] == 1
    for key in ("probes_sent", "lookups_abandoned", "overflow_dropped", "device_cap_hits", "stale_dropped",
                "mac_changes_capped", "final_states", "learning"):
        assert key in s


# --- de principio a fin con el motor real ------------------------------------------------------------------------------


def test_motor_real_tg_dev_001_002_003(env: Env) -> None:
    engine = make_engine()
    env.api.see(1, MAC_GW)
    env.api.see(20, mac(20))
    env.build()
    env.scan()
    alerts = [a for o in env.sink.obs for a in engine.evaluate(o)]
    assert {a.rule_id for a in alerts} == {"TG-DEV-001"} and alerts
    env.sink.obs.clear()
    env.api.table = []
    env.api.see(1, "aa:00:00:00:00:99")
    env.api.see(20, "00:0c:29:00:00:21")  # MAC global (no aleatoria)
    env.api.see(21, mac(21))  # dispositivo nuevo
    env.scan()
    env.api.table = [n for n in env.api.table if str(n.ip) != "192.168.1.21"]
    env.api.see(21, mac(22))  # cambia a otra MAC aleatoria: Media
    env.scan()
    alerts = [a for o in env.sink.obs for a in engine.evaluate(o)]
    by_rule = {a.rule_id: a for a in alerts}
    assert sorted(by_rule) == ["TG-DEV-001", "TG-DEV-002", "TG-DEV-003", "TG-DEV-004"]
    assert by_rule["TG-DEV-003"].severity.name == "CRITICAL" and by_rule["TG-DEV-003"].evidence["Ip"] == GW
    assert by_rule["TG-DEV-002"].evidence["PreviousMac"] == mac(20) and by_rule["TG-DEV-002"].severity.name == "HIGH"
    assert by_rule["TG-DEV-004"].severity.name == "MEDIUM" and by_rule["TG-DEV-004"].evidence["MacRandom"] == "true"
    # la nota de muchas IP también llega a TG-DEV-002 con el campo Detail
    for n in range(30, 40):
        env.api.see(n, "00:de:ad:be:ef:01")
    env.sink.obs.clear()
    env.scan()
    fresh = make_engine()
    many = [a for o in env.sink.obs if o.event_id == 2 for a in fresh.evaluate(o)]
    assert [a.rule_id for a in many] == ["TG-DEV-002"] and "suplantación" in many[0].evidence["Detail"]


def test_reglas_cargan_sin_rechazos() -> None:
    ruleset = load_shipped_ruleset()
    assert {"TG-DEV-001", "TG-DEV-002", "TG-DEV-003", "TG-DEV-004", "TG-PER-011", "TG-PER-012", "TG-PER-013"} <= set(
        ruleset.by_id
    )


# --- endurecimiento H1f ------------------------------------------------------------------------------------


def test_aprendizaje_en_el_primer_analisis_sin_dispositivos_conocidos(env: Env) -> None:
    env.known = None
    for n in (20, 21):
        env.api.see(n, mac(n))
    c = env.build()
    assert "aprendiendo" in c.health().reason and c.stats()["learning"] is True
    env.scan()
    assert env.sink.obs == [] and {r.ip for r in env.sink.records} == {"192.168.1.20", "192.168.1.21"}
    assert "aprendiendo" not in c.health().reason and c.stats()["learning"] is False
    env.api.see(22, mac(22))
    env.scan()
    assert [(o.event_id, o.fields["Ip"]) for o in env.sink.obs] == [(1, "192.168.1.22")]
    assert env.sink.obs[0].fields["MacRandom"] == "true"


def test_sin_alcance_no_termina_el_aprendizaje(env: Env) -> None:
    env.known = None
    env.api.ifaces = []
    c = env.build()
    env.scan()
    assert c.stats()["learning"] is True
    env.api.ifaces = FakeNet().ifaces
    env.api.see(20, mac(20))
    env.scan()
    assert env.sink.obs == [] and c.stats()["learning"] is False


def test_mac_aleatoria_por_bit_local() -> None:
    assert ni.is_random_mac("02:00:00:00:00:01") and ni.is_random_mac("DA-A1-19-00-00-01")
    assert not ni.is_random_mac("00:0c:29:00:00:01") and not ni.is_random_mac("fc:9d:05:8d:7d:37")
    assert not ni.is_random_mac("basura")


def test_cambios_de_la_puerta_de_enlace_nunca_se_limitan(env: Env) -> None:
    env.api.see(1, MAC_GW)
    c = env.build()
    env.scan()
    env.sink.obs.clear()
    for m in ("aa:00:00:00:00:02", MAC_GW, "aa:00:00:00:00:02", MAC_GW, "aa:00:00:00:00:03"):
        env.api.table = []
        env.api.see(1, m)
        env.scan(30)
    assert [o.fields["Mac"] for o in env.sink.obs] == ["aa:00:00:00:00:02", MAC_GW, "aa:00:00:00:00:02", MAC_GW, "aa:00:00:00:00:03"]
    assert all(o.fields["IsGateway"] == "true" for o in env.sink.obs) and c.mac_changes_suppressed == 0


def test_estado_final_tras_rafaga_suprimida(env: Env) -> None:
    env.api.see(20, mac(1))
    c = env.build()
    env.scan()
    env.sink.obs.clear()
    for m in (mac(2), mac(1), mac(2), mac(1), mac(2)):  # B, A notificados; B, A, B suprimidos
        env.api.table = []
        env.api.see(20, m)
        env.scan(30)
    assert [o.fields["Mac"] for o in env.sink.obs] == [mac(2), mac(1)]
    assert c.mac_changes_suppressed == 3
    env.scan(30)  # la ventana sigue abierta: nada
    assert len(env.sink.obs) == 2
    env.scan(700)  # cerrada: se informa el estado final (B) frente a lo último notificado (A)
    final = env.sink.obs[-1]
    assert final.fields["Mac"] == mac(2) and final.fields["PreviousMac"] == mac(1)
    assert final.fields["Detail"] == "estado final tras ráfaga suprimida" and c.final_states == 1
    env.scan(700)
    assert len(env.sink.obs) == 3  # una sola vez


def test_rafaga_que_vuelve_a_la_mac_notificada_no_emite_estado_final(env: Env) -> None:
    env.api.see(20, mac(1))
    c = env.build()
    env.scan()
    env.sink.obs.clear()
    for m in (mac(2), mac(1), mac(2), mac(1)):
        env.api.table = []
        env.api.see(20, m)
        env.scan(30)
    env.scan(700)
    assert [o.fields["Mac"] for o in env.sink.obs] == [mac(2), mac(1)] and c.final_states == 0


def test_tope_de_16_cambios_de_mac_por_analisis_con_resumen(env: Env) -> None:
    env.api.see(1, MAC_GW)
    for n in range(20, 50):
        env.api.see(n, mac(n))
    c = env.build()
    env.scan()
    env.sink.obs.clear()
    env.api.table = []
    env.api.see(1, "aa:00:00:00:00:99")
    for n in range(20, 50):
        env.api.see(n, mac(n + 1000))
    env.scan()
    changes = [o for o in env.sink.obs if "PreviousMac" in o.fields]
    summary = [o for o in env.sink.obs if "cambiaron de MAC" in o.fields.get("Detail", "")]
    assert len(changes) == ni.MAX_MAC_CHANGES_PER_SCAN == 16 and changes[0].fields["Ip"] == GW
    assert len(summary) == 1 and summary[0].fields["Detail"].startswith("15 IP cambiaron de MAC")
    assert c.mac_changes_capped == 15
    env.sink.obs.clear()
    env.scan()  # la línea base ya sigue a la realidad: no se repite nada
    assert env.sink.obs == []


def test_entrada_stale_sin_respuesta_al_sondeo_se_descarta(env: Env) -> None:
    env.net_kw["active_probe"] = True
    env.api.see(20, mac(20), 4)  # Stale, no responde
    env.api.see(21, mac(21), 4)  # Stale, responde
    env.api.see(22, mac(22), 5)  # Reachable, no responde: se conserva
    env.api.arp = {"192.168.1.21": mac(21)}
    c = env.build()
    c._sleep = lambda s: False  # type: ignore[method-assign]
    env.scan()
    assert sorted(o.fields["Ip"] for o in env.sink.obs) == ["192.168.1.21", "192.168.1.22"]
    assert c.stale_dropped == 1


def test_sin_sondeo_las_entradas_stale_cuentan(env: Env) -> None:
    env.api.see(20, mac(20), 4)
    env.build()
    env.scan()
    assert [o.fields["Ip"] for o in env.sink.obs] == ["192.168.1.20"]


def test_sondeo_pasado_el_plazo_deja_de_sacar_trabajo(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ni, "_PROBE_JOIN_SLACK_SECONDS", 0.2)
    monkeypatch.setattr(ni, "_PROBE_LATENCY_ALLOWANCE", 0.0)
    env.net_kw["active_probe"] = True
    env.net_kw["probe_rate_per_second"] = 20
    env.api.ifaces = [Interface(1, "A", ip("192.168.1.10"), 26, ip(GW))]  # 61 objetivos: plazo 3,25 s
    c = env.build()
    c._sleep = lambda s: False  # type: ignore[method-assign]
    env.api.on_probe = lambda _: time.sleep(2.0)  # 16 trabajadores: 2 tandas antes del plazo
    t0 = time.monotonic()
    env.scan()
    elapsed = time.monotonic() - t0
    time.sleep(2.5)  # los trabajadores en curso terminan su sondeo y NO sacan más
    probed = len(env.api.probed)
    time.sleep(2.2)
    assert len(env.api.probed) == probed <= 32 and elapsed < 6
    assert c.probes_abandoned >= 1 and "probe" in c._reasons


# --- BoundedCaller -----------------------------------------------------------------------------------------------------


def test_bounded_caller_resultado_error_y_plazo() -> None:
    caller = BoundedCaller(max_abandoned=2, name="t")
    assert caller.call(lambda x: x * 2, 21, timeout=2) == 42
    with pytest.raises(ValueError):
        caller.call(lambda x: (_ for _ in ()).throw(ValueError("x")), 0, timeout=2)
    release = threading.Event()
    t0 = time.monotonic()
    with pytest.raises(WorkerTimeout):
        caller.call(lambda _: release.wait(10), 0, timeout=0.1)
    assert time.monotonic() - t0 < 2 and caller.abandoned_total == 1 and caller.abandoned_alive == 1
    with pytest.raises(WorkerTimeout):
        caller.call(lambda _: release.wait(10), 0, timeout=0.1)
    with pytest.raises(WorkerBusy):
        caller.call(lambda x: x, 1, timeout=1)
    release.set()
    deadline = time.monotonic() + 3
    while caller.abandoned_alive and time.monotonic() < deadline:
        time.sleep(0.01)
    assert caller.abandoned_alive == 0 and caller.call(lambda x: x, 7, timeout=1) == 7


def test_bounded_caller_abandona_al_pedir_la_parada() -> None:
    for persistent in (False, True):
        caller = BoundedCaller(name="t", persistent=persistent)
        release = threading.Event()
        stop = threading.Event()
        threading.Timer(0.3, stop.set).start()
        t0 = time.monotonic()
        with pytest.raises(WorkerTimeout):
            caller.call(lambda _: release.wait(10), 0, timeout=30, stop=stop.is_set)
        assert time.monotonic() - t0 < 1.5 and caller.abandoned_total == 1
        release.set()
        caller.close()


def test_bounded_caller_trabajador_que_termino_justo_en_el_plazo_sale(monkeypatch: pytest.MonkeyPatch) -> None:
    """SEC-A (determinista): el trabajo termina y el hilo vuelve a ``queue.get()`` ANTES de que el llamador lo
    abandone; sin el centinela quedaría vivo para siempre y contaría como abandonado (WorkerBusy permanente)."""
    from tangie.collectors import synthetic

    caller = BoundedCaller(name="t", persistent=True, max_abandoned=1)
    assert caller.call(lambda x: x, 1, timeout=5) == 1
    worker = caller._worker
    assert worker is not None
    job = synthetic._Job(None)
    job.worker = worker
    job.done.set()
    caller._abandon(job)  # el llamador "llega tarde": el trabajador ya está libre esperando trabajo
    worker.thread.join(2.0)
    assert not worker.thread.is_alive() and caller.abandoned_alive == 0 and caller.abandoned_total == 1
    assert caller.call(lambda x: x * 2, 4, timeout=5) == 8  # nunca queda en WorkerBusy
    caller.close()


def test_bounded_caller_close_despierta_a_los_retirados() -> None:
    caller = BoundedCaller(name="t", persistent=True, max_abandoned=4)
    release = threading.Event()
    with pytest.raises(WorkerTimeout):
        caller.call(lambda _: release.wait(10), 0, timeout=0.1)
    retired = caller._retired[0]
    caller.close()
    release.set()
    retired.thread.join(2.0)
    assert not retired.thread.is_alive() and caller.abandoned_alive == 0


def test_bounded_caller_map_con_parada() -> None:
    caller = BoundedCaller(name="t")
    stop = threading.Event()
    seen: list[int] = []

    def fn(x: int) -> int:
        seen.append(x)
        if x == 3:
            stop.set()
        time.sleep(0.01)
        return x

    out = caller.map(fn, range(50), timeout=1, concurrency=2, stop=stop.is_set)
    assert 0 < len(out) < 50 and all(err is None for _, _, err in out)
