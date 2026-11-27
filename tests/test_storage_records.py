"""Pruebas de tangie.storage.records."""

from datetime import datetime, timedelta, timezone

import pytest

from storage_support import HASH, NOW, make_event
from tangie.common.models import Category, Severity
from tangie.storage.records import (
    AlertRecord,
    BookmarkRecord,
    DeviceRecord,
    EventRecord,
    PersistenceRecord,
    to_ms,
)

BASE = dict(
    rule_id="TG-PRO-001", title="t", category=Category.RED, severity=Severity.HIGH,
    group_key_hash=HASH, first_seen=NOW, last_seen=NOW,
)


@pytest.mark.parametrize(
    "cambio",
    [
        dict(rule_id="tg-pro-001"), dict(rule_id="TG-PRO-0011"), dict(rule_id="TG-P-001"),
        dict(rule_id="TG-PRO-001\n"), dict(rule_id=5), dict(title=""), dict(title=5),
        dict(category="nope"), dict(category=3), dict(severity=True), dict(severity=9),
        dict(severity="HIGH"), dict(group_key_hash="ab"), dict(group_key_hash="g" * 64),
        dict(mitre_technique="T12"), dict(mitre_technique="T1059.1"), dict(mitre_technique="t1059"),
        dict(event_id="ABC"), dict(event_id="a" * 31), dict(is_tamper=1), dict(is_tamper=None),
        dict(first_seen=NOW.replace(tzinfo=None)), dict(last_seen="ayer"),
        dict(last_seen=NOW - timedelta(seconds=1)), dict(evidence=[("a", "b")]),
        dict(evidence={str(i): "x" for i in range(65)}),
    ],
)
def test_alert_record_rechaza(cambio) -> None:
    with pytest.raises(ValueError):
        AlertRecord(**{**BASE, **cambio})


def test_alert_record_valido_y_saneado() -> None:
    a = AlertRecord(
        **{
            **BASE,
            "title": "t" * 500,
            "mitre_tactic": "x" * 40,
            "recommendation": "r\x00" * 3000,
            "mitre_technique": "T1059.001",
            "group_key_hash": HASH.upper(),
            "evidence": {"k\x00": "v\ud800" + "z" * 5000},
            "last_seen": datetime(2026, 6, 1, 14, tzinfo=timezone(timedelta(hours=2))),
        }
    )
    assert len(a.title) == 200 and len(a.mitre_tactic) == 16 and len(a.recommendation) <= 2000
    assert a.group_key_hash == HASH and a.last_seen.utcoffset() == timedelta(0)
    ((k, v),) = a.evidence.items()
    assert k == "k" and "\ud800" not in v and len(v) == 4096
    with pytest.raises(TypeError):
        a.evidence["x"] = "y"
    with pytest.raises(AttributeError):
        a.title = "otro"


def test_event_record() -> None:
    ev = make_event(channel="Sec", record_id=3)
    assert ev.channel == "Sec" and ev.record_id == 3
    for kw in (
        dict(record_id=3),
        dict(channel="Sec", record_id=-1),
        dict(channel="Sec", record_id=True),
        dict(channel="", record_id=1),
        dict(channel="S", record_id=2**63),
    ):
        with pytest.raises(ValueError):
            EventRecord(ev.event, **kw)
    with pytest.raises(ValueError):
        EventRecord("no es un evento")
    assert to_ms(NOW) == int(NOW.timestamp() * 1000)


@pytest.mark.parametrize(
    "mac,esperado",
    [
        ("AA-BB-CC-DD-EE-FF", "aa:bb:cc:dd:ee:ff"),
        ("aabb.ccdd.eeff", "aa:bb:cc:dd:ee:ff"),
        ("aabbccddeeff", "aa:bb:cc:dd:ee:ff"),
        ("AA:BB:CC:DD:EE:FF", "aa:bb:cc:dd:ee:ff"),
    ],
)
def test_device_mac(mac, esperado) -> None:
    assert DeviceRecord("192.168.0.1", mac).mac == esperado


@pytest.mark.parametrize(
    "kw",
    [
        dict(ip="999.1.1.1"), dict(ip="x"), dict(ip=5), dict(ip="fe80::1%eth0"),
        dict(ip="1.1.1.1; DROP"), dict(mac="aa:bb"), dict(mac="gg:bb:cc:dd:ee:ff"),
        dict(mac=None), dict(mac="a" * 100), dict(hostname=5),
        dict(seen_utc=NOW.replace(tzinfo=None)),
    ],
)
def test_device_rechaza(kw) -> None:
    base = dict(ip="192.168.0.1", mac="aa:bb:cc:dd:ee:ff")
    with pytest.raises(ValueError):
        DeviceRecord(**{**base, **kw})


def test_device_hostname() -> None:
    assert DeviceRecord("10.0.0.1", "aa:bb:cc:dd:ee:ff", "h" * 400).hostname == "h" * 252 + "…"
    assert DeviceRecord("10.0.0.1", "aa:bb:cc:dd:ee:ff", "  \x00 ").hostname is None
    assert DeviceRecord("::1", "aa:bb:cc:dd:ee:ff").ip == "::1"


@pytest.mark.parametrize(
    "kw",
    [
        dict(kind="otro"), dict(kind=None), dict(key=""), dict(key=5),
        dict(value_sha256="12"), dict(data=5), dict(seen_utc=NOW.replace(tzinfo=None)),
    ],
)
def test_persistence_rechaza(kw) -> None:
    base = dict(kind="run_key", key="k", value_sha256="a" * 64)
    with pytest.raises(ValueError):
        PersistenceRecord(**{**base, **kw})


def test_persistence_limites() -> None:
    p = PersistenceRecord("wmi_subscription", "k" * 2000, "A" * 64, "d" * 20000)
    assert len(p.key) == 1024 and len(p.data) == 16384 and p.value_sha256 == "a" * 64


def test_bookmark() -> None:
    xml = "<BookmarkList>\r\n <b/>\r\n</BookmarkList>"
    assert BookmarkRecord("Sec", xml).bookmark_xml.startswith("<Book")
    for ch, body in (
        ("", "<a/>"), ("S", ""), ("S", 5), ("S", "x" * 65537), (5, "<a/>"), ("S", "\x00\x01"),
    ):
        with pytest.raises(ValueError):
            BookmarkRecord(ch, body)
    assert len(BookmarkRecord("c" * 300, "x" * 65536).bookmark_xml) == 65536
    assert len(BookmarkRecord("c" * 300, "x").channel) == 256


def test_details_de_evento_acotados_a_64_kib() -> None:
    grandes = {f"k{i}": "v" * 4000 for i in range(30)}  # ~120 KB
    rec = make_event(details=grandes)
    total = sum(len(k) + len(v) for k, v in rec.event.details.items())
    assert total <= 65536
    assert rec.event.details["_truncated"] == "1"
    assert rec.event.details["k0"].endswith("…")
    assert rec.event.event_id == make_event(details=grandes, event_id=rec.event.event_id).event.event_id


def test_details_pequenos_no_se_tocan() -> None:
    rec = make_event(details={"a": "b" * 100})
    assert dict(rec.event.details) == {"a": "b" * 100}


def test_details_con_64_entradas_grandes_conservan_el_tope_de_entradas() -> None:
    rec = make_event(details={f"k{i}": "v" * 4000 for i in range(64)})
    assert len(rec.event.details) <= 64 and rec.event.details["_truncated"] == "1"
    assert sum(len(k) + len(v) for k, v in rec.event.details.items()) <= 65536


def test_evidencia_de_alerta_acotada_a_64_kib() -> None:
    from tangie.storage.records import AlertRecord

    a = AlertRecord(**{**BASE, "evidence": {f"k{i}": "v" * 4000 for i in range(30)}})
    assert sum(len(k) + len(v) for k, v in a.evidence.items()) <= 65536
    assert a.evidence["_truncated"] == "1" and a.evidence["k0"].endswith("…")
    pequena = AlertRecord(**{**BASE, "evidence": {"a": "b"}})
    assert dict(pequena.evidence) == {"a": "b"}
    llena = AlertRecord(**{**BASE, "evidence": {f"k{i}": "v" * 4000 for i in range(64)}})
    assert len(llena.evidence) <= 64 and llena.evidence["_truncated"] == "1"
