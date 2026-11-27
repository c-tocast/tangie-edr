"""Tabla de canales: consultas, cobertura de reglas y nombres de campo."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET

import pytest
from collectors_support import load_shipped_ruleset

from tangie.collectors.channels import (
    CHANNELS, MAX_IDS_PER_SELECT, ChannelSpec, EventSpec, FieldSpec, build_query,
    spec_for_source,
)
from tangie.detection.fields import known_fields

REQUIRED_IDS = {
    "sysmon": {1, 3, 4, 6, 7, 8, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 25, 26, 255},
    "security": {4624, 4625, 4648, 4672, 4697, 4698, 4719, 4720, 4732, 1100, 1102, 4616},
    "system": {104, 7045, 7036, 7040, 7034, 7031},
    "defender": {1116, 1117, 1118, 1119, 5001, 5007, 5010, 5012, 5013},
    "powershell": {4104},
}
CHANNEL_PATHS = {
    "sysmon": "Microsoft-Windows-Sysmon/Operational",
    "security": "Security",
    "system": "System",
    "defender": "Microsoft-Windows-Windows Defender/Operational",
    "powershell": "Microsoft-Windows-PowerShell/Operational",
}


def test_tabla_cubre_los_eventos_pedidos() -> None:
    assert {s.source for s in CHANNELS} == set(REQUIRED_IDS)
    for spec in CHANNELS:
        assert set(spec.event_ids) == REQUIRED_IDS[spec.source], spec.source
        assert spec.channel == CHANNEL_PATHS[spec.source]
        assert len(spec.event_ids) == len(set(spec.event_ids))
        assert spec.providers


@pytest.mark.parametrize("spec", CHANNELS, ids=lambda s: s.source)
def test_consulta_es_xml_valido_con_selects_acotados(spec: ChannelSpec) -> None:
    for query in (spec.query(), spec.query(min_record_id=123456)):
        root = ET.fromstring(query)
        assert root.tag == "QueryList"
        selects = list(root.iter("Select"))
        assert selects
        seen: list[int] = []
        for select in selects:
            assert select.get("Path") == spec.channel
            ids = [int(i) for i in re.findall(r"EventID=(\d+)", select.text or "")]
            assert 0 < len(ids) <= MAX_IDS_PER_SELECT
            seen += ids
        assert sorted(seen) == sorted(spec.event_ids)
    assert "EventRecordID>123456" in ET.fromstring(spec.query(min_record_id=123456)).find(".//Select").text


def test_sysmon_se_divide_en_dos_select() -> None:
    root = ET.fromstring(spec_for_source("sysmon").query())
    assert len(list(root.iter("Select"))) == 2


def test_build_query_valida_entradas() -> None:
    with pytest.raises(ValueError):
        build_query("System", ())
    with pytest.raises(ValueError):
        build_query("System", (1,), min_record_id=-1)
    root = ET.fromstring(build_query('Canal "raro" <&>', tuple(range(1, 46))))
    assert [len(re.findall("EventID", s.text)) for s in root.iter("Select")] == [20, 20, 5]
    assert next(root.iter("Select")).get("Path") == 'Canal "raro" <&>'


def test_cada_regla_tiene_un_canal_que_la_alimenta() -> None:
    ruleset = load_shipped_ruleset()
    index = ruleset.index()
    covered = {(s.source, e) for s in CHANNELS for e in s.event_ids}
    synthetic = {"arp", "persistence", "tamper"}
    missing = [k for k in index if k[0] not in synthetic and k not in covered]
    assert missing == []
    assert any(k[0] in synthetic for k in index)  # el índice sí incluye las sintéticas


def test_campos_extraidos_existen_en_fields_py() -> None:
    for spec in CHANNELS:
        known = known_fields(spec.source)
        for event in spec.events:
            for f in event.fields:
                assert f.name in known, (spec.source, event.event_id, f.name)
            names = [f.name for f in event.fields]
            assert len(names) == len(set(names)), (spec.source, event.event_id)


def test_cada_campo_que_usan_las_reglas_se_extrae() -> None:
    ruleset = load_shipped_ruleset()
    checked = 0
    # añadidos por el colector, no extraídos del evento
    added = {
        "powershell": {"ScriptBlockJoined", "WriterUnverified"},
        "sysmon": {"OriginalFileName"},
        "system": {"WriterUnverified"},
        "defender": {"WriterUnverified"},
    }
    for rule in ruleset.rules:
        spec = rule.rule
        if spec.source in ("arp", "persistence", "tamper"):
            continue
        names = set(spec.evidence_fields)
        for matchers in rule.selections.values():
            names |= {m.field for m in matchers}
        if spec.correlation is not None:
            names |= set(spec.correlation.group_by)
        channel = spec_for_source(spec.source)
        extracted = set(added.get(spec.source, set()))
        for eid in spec.event_ids:
            extracted |= {f.name for f in channel.event(eid).fields}
        assert names <= extracted, (rule.id, names - extracted)
        checked += 1
    assert checked >= 40


def test_rutas_xpath_de_datos_y_userdata() -> None:
    assert FieldSpec("X", "data", "CommandLine").xpath == "Event/EventData/Data[@Name='CommandLine']"
    assert FieldSpec("X", "user", "Channel", "LogFileCleared").xpath == "Event/UserData/LogFileCleared/Channel"
    system = spec_for_source("system")
    paths = system.event(104).xpaths
    assert "Event/UserData/LogFileCleared/Channel" in paths
    assert system.event(7036).xpaths[0] == "Event/EventData/Data[@Name='param1']"
    assert spec_for_source("security").event(1102).xpaths[1] == "Event/UserData/LogFileCleared/SubjectUserName"
    assert "Event/EventData/Data[@Name='Threat Name']" in spec_for_source("defender").event(1116).xpaths
    assert spec_for_source("sysmon").event(10).fields[2].xpath.endswith("Data[@Name='SourceProcessGUID']")


def test_fieldspec_rechaza_rutas_peligrosas() -> None:
    with pytest.raises(ValueError):
        FieldSpec("X", "data", "a'] | //*[@x='")
    with pytest.raises(ValueError):
        FieldSpec("X", "user", "k")


def test_proveedores_y_escritores() -> None:
    system = spec_for_source("system")
    assert system.allowed_providers(7045) == ("Service Control Manager",)
    assert system.allowed_providers(104) == ("Microsoft-Windows-Eventlog",)
    assert system.event(104).writer == "eventlog" and system.event(7045).writer == "scm"
    for event_id in (7036, 7040, 7034, 7031):
        assert system.event(event_id).writer == "scm"
    defender = spec_for_source("defender")
    assert {e.writer for e in defender.events} == {"defender"}
    assert spec_for_source("powershell").event(4104).writer == "host"
    for source in ("sysmon", "security"):  # canales solo para administradores: sin comprobación de PID
        assert {e.writer for e in spec_for_source(source).events} == {None}
    security = spec_for_source("security")
    assert security.allowed_providers(1102) == ("Microsoft-Windows-Eventlog",)
    assert security.allowed_providers(4624) == ("Microsoft-Windows-Security-Auditing",)
    assert spec_for_source("defender").providers == ("Microsoft-Windows-Windows Defender",)
    assert spec_for_source("powershell").providers == ("Microsoft-Windows-PowerShell",)
    assert spec_for_source("sysmon").providers == ("Microsoft-Windows-Sysmon",)
    assert spec_for_source("nada") is None


def test_eventspec_sin_campos() -> None:
    assert EventSpec(1100).xpaths == ()
