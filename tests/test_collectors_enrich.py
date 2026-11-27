"""Cruce por ProcessGuid de Sysmon (OriginalFileName en eventos 3)."""

from __future__ import annotations

import threading

import pywintypes
from collectors_support import (
    USER_SID, Clock, FakeEvt, FakeHandle, FakeSink, FakeWin, Mono, make_engine, make_renderer,
    make_validator, spec_of,
)

from tangie.collectors.channels import P_SYSMON
from tangie.collectors.enrich import MAX_ENTRIES, TTL_SECONDS, ProcessGuidMap, SysmonEnricher
from tangie.collectors.evtlog import EventLogCollector

G1 = "{AAAAAAAA-0000-0000-0000-000000000001}"
G2 = "{AAAAAAAA-0000-0000-0000-000000000002}"
UPD = "C:\\Users\\x\\AppData\\Local\\Temp\\upd.exe"


def test_une_evento_3_con_el_original_file_name_del_evento_1() -> None:
    enricher = SysmonEnricher()
    enricher.apply(1, {"ProcessGuid": G1, "OriginalFileName": "mshta.exe", "Image": UPD})
    net = {"ProcessGuid": G1, "Image": UPD}
    enricher.apply(3, net)
    assert net["OriginalFileName"] == "mshta.exe"
    other = {"ProcessGuid": G2, "Image": UPD}
    enricher.apply(3, other)
    assert "OriginalFileName" not in other


def test_no_sobrescribe_ni_acepta_valores_vacios() -> None:
    enricher = SysmonEnricher()
    enricher.apply(1, {"ProcessGuid": G1, "OriginalFileName": "-", "Image": UPD})
    enricher.apply(1, {"ProcessGuid": G2, "OriginalFileName": "", "Image": UPD})
    assert len(enricher.guids) == 0
    enricher.apply(1, {"ProcessGuid": G1, "OriginalFileName": "mshta.exe", "Image": UPD})
    fields = {"ProcessGuid": G1, "Image": UPD, "OriginalFileName": "ya-viene"}
    enricher.apply(3, fields)
    assert fields["OriginalFileName"] == "ya-viene"


def test_guid_sin_distinguir_mayusculas() -> None:
    enricher = SysmonEnricher()
    enricher.apply(1, {"ProcessGuid": G1.lower(), "OriginalFileName": "certutil.exe", "Image": "C:\\a.exe"})
    net = {"ProcessGuid": G1, "Image": "c:\\A.EXE"}
    enricher.apply(3, net)
    assert net["OriginalFileName"] == "certutil.exe"


def test_image_distinta_no_se_enriquece() -> None:
    m = ProcessGuidMap()
    m.remember(G1, "mshta.exe", UPD)
    assert m.original_name(G1, "C:\\otra.exe") is None
    assert m.mismatches == 1
    assert m.original_name(G1, UPD) == "mshta.exe"


def test_lru_acotado_y_expulsiones_contadas() -> None:
    m = ProcessGuidMap(max_entries=3)
    for i in range(5):
        m.remember(f"G{i}", "mshta.exe", f"C:\\{i}.exe")
    assert len(m) == 3 and m.evictions == 2
    assert m.original_name("G0") is None and m.original_name("G4") == "mshta.exe"
    m.original_name("G2")  # G2 pasa a ser el más reciente
    m.remember("G5", "mshta.exe", "C:\\5.exe")
    assert m.original_name("G3") is None and m.original_name("G2") == "mshta.exe"
    assert MAX_ENTRIES == 50_000


def test_ttl_de_24_horas() -> None:
    mono = Mono(0.0)
    m = ProcessGuidMap(monotonic=mono)
    m.remember(G1, "mshta.exe", UPD)
    mono.t = TTL_SECONDS - 1
    assert m.original_name(G1) == "mshta.exe"
    mono.t = TTL_SECONDS + 1
    assert m.original_name(G1) is None and m.expired == 1 and len(m) == 0
    assert TTL_SECONDS == 24 * 3600


def test_valores_enormes_se_acotan() -> None:
    m = ProcessGuidMap()
    assert not m.remember("x" * 100, "mshta.exe", "C:\\a.exe")  # guid demasiado largo: se ignora
    assert len(m) == 0
    assert m.remember(G1, "mshta.exe", "C:\\" + "a" * 5000)
    assert m.original_name(G1) is not None
    assert not m.remember(G2, "n" * 5000, "C:\\a.exe")  # nombre enorme: no está vigilado


# --- de extremo a extremo -------------------------------------------------------------------------


def sysmon_events() -> list[FakeHandle]:
    proc = {
        "ProcessGuid": (pywintypes.IID(G1), 15), "ProcessId": (4000, 8), "Image": UPD,
        "OriginalFileName": "mshta.exe", "CommandLine": UPD + " x", "User": "PC\\x",
    }
    net = {
        "ProcessGuid": (pywintypes.IID(G1), 15), "ProcessId": (4000, 8), "Image": UPD,
        "Initiated": (True, 13), "DestinationIp": "93.184.216.34", "DestinationPort": (443, 6),
        "User": "PC\\x",
    }
    return [
        FakeHandle(1, 1, P_SYSMON, proc, user=USER_SID),
        FakeHandle(2, 3, P_SYSMON, net, user=USER_SID),
    ]


def run(events: list[FakeHandle]) -> list:
    spec = spec_of("sysmon")
    evt = FakeEvt(spec.channel)
    sink = FakeSink()
    collector = EventLogCollector(
        spec, sink, clock=Clock(), evt=evt, win=FakeWin(), renderer=make_renderer(spec, evt),
        validator=make_validator(spec), monotonic=Mono(), wait_ms=1,
    )
    collector._thread = threading.current_thread()
    evt.events.extend(events)
    for _ in range(20):
        collector._step()
        if len(sink.obs) >= len(events):
            break
    assert len(sink.obs) == len(events)
    return sink.obs


def test_mshta_renombrado_con_conexion_dispara_tg_net_002() -> None:
    obs = run(sysmon_events())
    assert obs[1].fields["OriginalFileName"] == "mshta.exe"
    assert obs[1].fields["ProcessGuid"] == G1 and obs[1].fields["Initiated"] == "true"
    engine = make_engine()
    assert "TG-NET-002" in [a.rule_id for a in engine.evaluate(obs[1])]


def test_sin_el_evento_1_la_conexion_renombrada_no_se_identifica() -> None:
    obs = run(sysmon_events()[1:])
    assert "OriginalFileName" not in obs[0].fields
    assert "TG-NET-002" not in [a.rule_id for a in make_engine().evaluate(obs[0])]


def test_msiexec_renombrado_dispara_tg_net_004() -> None:
    events = sysmon_events()
    events[0].data["OriginalFileName"] = "msiexec.exe"
    obs = run(events)
    ids = [a.rule_id for a in make_engine().evaluate(obs[1])]
    assert "TG-NET-004" in ids and "TG-NET-002" not in ids
