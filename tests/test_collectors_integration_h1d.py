"""Integración de H1d: colectores + motor real de detección con las reglas incluidas."""

from __future__ import annotations

import threading

import pytest
from collectors_support import (
    USER_SID, FakeEvt, FakeHandle, FakeSink, FakeWin, Clock, Mono, load_shipped_ruleset,
    make_renderer, make_validator, spec_of,
)

from tangie.collectors import access
from tangie.collectors.channels import P_SCM
from tangie.collectors.enrich import ProcessGuidMap, SysmonEnricher
from tangie.collectors.evtlog import FORGED_BURST, EventLogCollector
from tangie.collectors.scriptblocks import ScriptBlockTracker
from tangie.common.config import DetectionConfig
from tangie.detection.engine import DetectionEngine
from tangie.detection.fields import TAMPER_FORGED_EVENT

PS = "Microsoft-Windows-PowerShell"
SYSMON = "Microsoft-Windows-Sysmon"


class Rig:
    def __init__(self, source: str, **kw) -> None:
        self.spec = spec_of(source)
        self.evt = FakeEvt(self.spec.channel)
        self.sink = FakeSink()
        self.win = FakeWin()
        self.mono = Mono()
        self.collector = EventLogCollector(
            self.spec, self.sink, clock=Clock(), evt=self.evt, win=self.win,
            renderer=make_renderer(self.spec, self.evt), validator=make_validator(self.spec),
            monotonic=self.mono, wait_ms=1, **kw,
        )
        self.collector._thread = threading.current_thread()

    def until(self, pred, limit: int = 60) -> None:
        for _ in range(limit):
            if pred():
                return
            self.collector._step()
        assert pred()


@pytest.fixture(scope="module")
def ruleset():
    return load_shipped_ruleset()


def engine(ruleset) -> DetectionEngine:
    return DetectionEngine(ruleset, DetectionConfig())


def fire(eng: DetectionEngine, sink: FakeSink) -> set[str]:
    out: set[str] = set()
    for obs in sink.obs:
        out |= {a.rule_id for a in eng.evaluate(obs)}
    return out


def ps_event(rid: int, number: int, total: int, text: str, block: str = "B1") -> FakeHandle:
    data = {"ScriptBlockText": text, "ScriptBlockId": block, "MessageNumber": str(number),
            "MessageTotal": str(total)}
    return FakeHandle(rid, 4104, PS, data, pid=4321, user=USER_SID)


def test_marcador_partido_en_dos_fragmentos_dispara_tg_pws_001(ruleset) -> None:
    rig = Rig("powershell")
    rig.evt.events.append(ps_event(1, 1, 2, "x" * 300 + "Invoke-Mimi"))
    rig.evt.events.append(ps_event(2, 2, 2, "katz -DumpCreds"))
    rig.until(lambda: len(rig.sink.obs) == 2)
    assert "TG-PWS-001" in fire(engine(ruleset), rig.sink)
    # Sin unión (cada fragmento por separado) no habría coincidencia:
    solo = Rig("powershell")
    solo.evt.events.append(ps_event(3, 1, 1, "Invoke-Mimi"))
    solo.evt.events.append(ps_event(4, 1, 1, "katz"))
    solo.until(lambda: len(solo.sink.obs) == 2)
    assert "TG-PWS-001" not in fire(engine(ruleset), solo.sink)


def test_fragmentos_de_bloques_distintos_no_se_unen(ruleset) -> None:
    rig = Rig("powershell")
    rig.evt.events.append(ps_event(1, 1, 2, "Invoke-Mimi", block="A"))
    rig.evt.events.append(ps_event(2, 2, 2, "katz", block="B"))
    rig.until(lambda: len(rig.sink.obs) == 2)
    assert "TG-PWS-001" not in fire(engine(ruleset), rig.sink)


def test_limites_de_scriptblocks_se_cuentan() -> None:
    now = [0.0]
    t = ScriptBlockTracker(max_blocks=4, ttl_seconds=10, monotonic=lambda: now[0])
    for i in range(10):
        t.join(f"id{i}", "1", "2", "a")
    assert len(t) == 4 and t.evictions == 6
    now[0] = 11.0
    t.join("new", "1", "2", "a")
    assert t.expired == 4 and len(t) == 1
    for total in ("101", "0", "abc", "-1", "٣", ""):
        t.join("r", "1", total, "a")
    assert t.rejected == 6
    big = ScriptBlockTracker(max_chars=1000)
    out = ""
    for n in range(1, 5):
        out = big.join("big", str(n), "9", "z" * 400)
    assert big.oversize == 1 and out == "z" * 400
    assert len(big) == 1


def test_tracker_a_256_bloques_por_defecto() -> None:
    t = ScriptBlockTracker()
    for i in range(300):
        t.join(f"i{i}", "1", "3", "a")
    assert len(t) == 256 and t.evictions == 44


def sysmon_events(image: str, guid: str = "{AAAA-1}"):
    p1 = FakeHandle(1, 1, SYSMON, {
        "ProcessGuid": guid, "Image": image, "OriginalFileName": "MSHTA.EXE",
        "CommandLine": image, "ProcessId": "10", "UtcTime": "2026-01-01 12:00:00.000",
    }, pid=5, user=USER_SID)
    p3 = FakeHandle(2, 3, SYSMON, {
        "ProcessGuid": guid, "Image": image, "Initiated": "true", "DestinationIp": "8.8.8.8",
        "DestinationPort": "443", "ProcessId": "10", "Protocol": "tcp",
    }, pid=5, user=USER_SID)
    return p1, p3


def test_sysmon_renombrado_dispara_tg_net_002_por_enriquecimiento(ruleset) -> None:
    rig = Rig("sysmon")
    for h in sysmon_events("C:\\Users\\x\\upd.exe"):
        rig.evt.events.append(h)
    rig.until(lambda: len(rig.sink.obs) == 2)
    assert rig.sink.obs[1].fields["OriginalFileName"] == "MSHTA.EXE"
    ids = fire(engine(ruleset), rig.sink)
    assert "TG-NET-002" in ids


def test_sysmon_3_sin_evento_1_no_se_enriquece(ruleset) -> None:
    rig = Rig("sysmon")
    rig.evt.events.append(sysmon_events("C:\\Users\\x\\upd.exe")[1])
    rig.until(lambda: len(rig.sink.obs) == 1)
    assert "OriginalFileName" not in rig.sink.obs[0].fields
    assert "TG-NET-002" not in fire(engine(ruleset), rig.sink)


def test_sysmon_3_con_image_distinta_no_se_enriquece() -> None:
    e = SysmonEnricher()
    e.apply(1, {"ProcessGuid": "{G}", "Image": "C:\\a.exe", "OriginalFileName": "mshta.exe"})
    f = {"ProcessGuid": "{G}", "Image": "C:\\b.exe"}
    e.apply(3, f)
    assert "OriginalFileName" not in f and e.guids.mismatches == 1


def test_lru_y_ttl_del_mapa_de_guids() -> None:
    now = [0.0]
    m = ProcessGuidMap(max_entries=3, ttl_seconds=5, monotonic=lambda: now[0])
    # Cambio intencionado (SEC-14): solo se recuerdan los binarios vigilados renombrados.
    for i in range(5):
        m.remember(f"G{i}", "mshta.exe", "C:\\x.exe")
    assert len(m) == 3 and m.evictions == 2
    assert m.original_name("G0") is None and m.original_name("G4") == "mshta.exe"
    now[0] = 6.0
    assert m.original_name("G4") is None and m.expired == 1
    for bad in ("", "-", "x.exe"):
        m.remember("Gz", bad, "i")
    m.remember("G" * 65, "mshta.exe", "i")
    m.remember("Gm", "mshta.exe", "C:\\Windows\\System32\\mshta.exe")  # no renombrado
    assert len(m) == 2


def test_falsificados_en_avalancha_se_limitan_y_el_conteo_aparece() -> None:
    rig = Rig("system")
    data = {"ServiceName": "x", "ImagePath": "C:\\x.exe"}
    total = FORGED_BURST + 30
    for i in range(total):
        rig.evt.events.append(FakeHandle(i + 1, 7045, P_SCM, data, pid=4242, user="S-1-5-18"))
    rig.until(lambda: rig.collector.health().spoofed == total)
    assert len(rig.sink.obs) == FORGED_BURST
    assert all((o.source, o.event_id) == ("tamper", TAMPER_FORGED_EVENT) for o in rig.sink.obs)
    rig.mono.t += 100.0  # recarga de fichas
    rig.evt.events.append(FakeHandle(999, 7045, P_SCM, data, pid=4242, user="S-1-5-18"))
    rig.win.SetEvent(rig.collector._sig)
    rig.until(lambda: len(rig.sink.obs) == FORGED_BURST + 1)
    assert rig.sink.obs[-1].fields["Count"] == "30"
    assert rig.collector.health().events == 0


def test_contrapresion_larga_no_salta_ni_duplica_eventos() -> None:
    rig = Rig("system", backoff_start=0.0, backoff_max=0.0)
    for i in range(1, 11):
        rig.evt.events.append(FakeHandle(i, 7036, P_SCM, {"param1": f"S{i}", "param2": "running"}, pid=200))
    rig.sink.reject_obs = 37
    rig.until(lambda: len(rig.sink.obs) == 10, limit=300)
    assert [o.record_id for o in rig.sink.obs] == list(range(1, 11))
    assert rig.collector.health().backpressure_waits >= 1
    # el marcador solo se entrega con eventos ya aceptados
    seen = 0
    for kind, val in rig.sink.log:
        if kind == "obs":
            seen += 1
        else:
            import re
            rid = int(re.search(r"RecordId='(\d+)'", val).group(1))
            assert rid <= seen


@pytest.mark.parametrize(
    "sddl,writers,reach,valid",
    [
        ("", (), (), False),
        ("garbage", (), (), False),
        ("O:BAG:SYD:(A;;0x2;;;WD)", ("S-1-1-0",), ("S-1-1-0",), True),
        ("O:BAG:SYD:(A;;GA;;;AU)", ("S-1-5-11",), ("S-1-5-11",), True),
        ("O:BAG:SYD:(A;;0x1;;;WD)", (), (), True),
        ("O:BAG:SYD:(D;;0x2;;;WD)(A;;0x2;;;SY)(A;;0x2;;;BA)", (), (), True),
        ("O:BAG:SYD:(A;;0x2;;;S-1-5-80-123)", (), (), True),
        ("O:BAG:SYD:(A;;0x2;;;S-1-5-21-1-2-3-1001)", ("S-1-5-21-1-2-3-1001",), (), True),
        ("D:" + "(A;;0x2;;;WD)" * 5000, (), (), False),
        ("O:BAG:SYD:(A;;0xZZ;;;WD)", (), (), False),  # cambio intencionado (N3): lo rechaza Windows
        ("O:BAG:SYD:(A;;0x2;;;WD", (), (), False),  # cambio intencionado (SEC-13): fallo seguro
    ],
)
def test_sddl_casos(sddl, writers, reach, valid) -> None:
    r = access.parse_sddl(sddl)
    assert r.valid is valid
    assert r.non_admin_writers == writers and r.user_reachable == reach


def test_security_y_sysmon_escribibles_son_alterados_y_sddl_ilegible_tambien() -> None:
    writable = "O:BAG:SYD:(A;;0x2;;;AU)"
    for src in ("security", "sysmon"):
        r = access.evaluate(spec_of(src), writable)
        assert r.altered and r.reason
        assert access.evaluate(spec_of(src), "").altered
        assert not access.evaluate(spec_of(src), "O:BAG:SYD:(A;;0x2;;;SY)(A;;0x3;;;BA)").altered
    for src in ("system", "powershell", "defender"):
        r = access.evaluate(spec_of(src), writable)
        assert not r.altered and r.user_writable
        assert access.evaluate(spec_of(src), "").reason == access.UNREADABLE_REASON
