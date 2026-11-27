"""Pruebas de render: conversión de valores, propiedades del sistema y XML de respaldo."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
import pywintypes
from collectors_support import (
    T0, USER_SID, FakeContexts, FakeEvt, FakeHandle, make_renderer, sid, spec_of,
)

from tangie.collectors import render as render_mod
from tangie.collectors.channels import P_EVENTLOG, P_SCM, P_SYSMON
from tangie.collectors.render import (
    MAX_XML_CHARS, DoctypeRejected, parse_event_xml, to_text,
)

NS = "http://schemas.microsoft.com/win/2004/08/events/event"
GUID = "{555908D1-A6D7-4695-8E1E-26931D2012F4}"


def event_xml(*, event_id: int = 7045, body: str = "", doctype: str = "", prov: str = P_SCM) -> str:
    return (
        f"{doctype}<Event xmlns='{NS}'><System><Provider Name='{prov}' Guid='{GUID}'/>"
        f"<EventID Qualifiers='16384'>{event_id}</EventID>"
        "<TimeCreated SystemTime='2026-01-01T12:00:00.1234567Z'/><EventRecordID>9</EventRecordID>"
        "<Execution ProcessID='200' ThreadID='1'/><Channel>System</Channel>"
        f"<Security UserID='S-1-5-18'/></System>{body}</Event>"
    )


EVENT_DATA = (
    "<EventData><Data Name='ServiceName'>svc</Data><Data Name='ImagePath'>C:\\x.exe</Data>"
    "<Data Name='ServiceType'>user mode service</Data></EventData>"
)


# --- tabla de conversión -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "vtype", "expected"),
    [
        (42, 8, "42"),
        (-7, 7, "-7"),
        (2**63, 10, str(2**63)),
        (True, 13, "true"),
        (False, 13, "false"),
        (1.5, 12, "1.5"),
        ("texto ñ", 1, "texto ñ"),
        ("", 1, ""),
        ("0x8080000000000000", 21, "0x8080000000000000"),
        (b"\x01\xab\xff", 14, "01ABFF"),
        (bytearray(b"\x00\x10"), 14, "0010"),
        (None, 0, None),
        (None, 1, None),
        ("ignorado", 0, None),
        ((1, 2, 3), 8 | 0x80, "1;2;3"),
        (("a", "b"), 1 | 0x80, "a;b"),
    ],
)
def test_conversion_de_valores(value, vtype, expected) -> None:
    assert to_text(value, vtype) == expected


def test_conversion_de_guid_sid_y_fechas() -> None:
    assert to_text(pywintypes.IID(GUID.lower()), 15) == GUID
    assert to_text(sid("S-1-5-18"), 19) == "S-1-5-18"
    assert to_text(sid(USER_SID), 19) == USER_SID
    aware = datetime(2026, 11, 17, 22, 54, 43, 503000, tzinfo=timezone.utc)
    assert to_text(aware, 17) == "2026-11-17T22:54:43.503000Z"
    plus2 = timezone(timedelta(hours=2))
    assert to_text(datetime(2026, 1, 1, 14, 0, 0, tzinfo=plus2), 18) == "2026-01-01T12:00:00.000000Z"
    assert to_text(datetime(2026, 1, 1, 12, 0, 0), 17) == "2026-01-01T12:00:00.000000Z"  # ingenua = UTC


def test_binario_enorme_se_acota_antes_de_convertir() -> None:
    text = to_text(b"\xaa" * 1_000_000, 14)
    assert text == "AA" * render_mod.MAX_BINARY_BYTES


# --- propiedades del sistema y valores -------------------------------------------------------


def render(handle: FakeHandle, source: str = "system"):
    evt = FakeEvt()
    contexts = FakeContexts()
    renderer = make_renderer(spec_of(source), evt, contexts)
    return renderer, renderer.render(handle), contexts


def test_proveedor_por_nombre_y_propiedades_del_sistema() -> None:
    h = FakeHandle(9, 7045, P_SCM, {"ServiceName": "svc"}, pid=200, user=USER_SID, time_utc=T0)
    _, out, _ = render(h)
    assert out.provider == P_SCM  # el NOMBRE, no el GUID
    assert (out.event_id, out.record_id, out.process_id, out.user_sid) == (7045, 9, 200, USER_SID)
    assert out.time_utc == T0 and out.system_ok and not out.render_error


def test_campos_tipados_por_valores_sin_analizar_xml(monkeypatch) -> None:
    monkeypatch.setattr(render_mod, "parse_event_xml", lambda xml: pytest.fail("XML en la ruta rápida"))
    data = {
        "ProcessGuid": (pywintypes.IID(GUID), 15),
        "ProcessId": (4321, 8),
        "Initiated": (True, 13),
        "DestinationPortName": (b"\x01\x02", 14),
        "Image": "C:\\Windows\\x.exe",
        "UtcTime": (T0, 17),
    }
    _, out, _ = render(FakeHandle(1, 3, P_SYSMON, data), "sysmon")
    assert out.fields["ProcessGuid"] == GUID
    assert out.fields["ProcessId"] == "4321"
    assert out.fields["Initiated"] == "true"
    assert out.fields["DestinationPortName"] == "0102"
    assert out.fields["UtcTime"] == "2026-01-01T12:00:00.000000Z"
    assert "User" not in out.fields  # ausente (None) = campo omitido


def test_contexto_de_valores_se_crea_una_vez_con_rutas_xpath() -> None:
    evt = FakeEvt()
    contexts = FakeContexts()
    renderer = make_renderer(spec_of("system"), evt, contexts)
    for rid in (1, 2, 3):
        renderer.render(FakeHandle(rid, 7045, P_SCM, {"ServiceName": "s"}))
    assert len(contexts.created) == 1
    assert contexts.created[0][0] == "Event/EventData/Data[@Name='ServiceName']"
    renderer.render(FakeHandle(4, 104, P_EVENTLOG, {"Channel": "Security"}))
    assert "Event/UserData/LogFileCleared/Channel" in contexts.created[1]
    renderer.close()
    assert len(contexts.closed) == 2


# --- XML de respaldo --------------------------------------------------------------------------


def test_respaldo_xml_cuando_falla_la_lectura_de_valores() -> None:
    h = FakeHandle(9, 7045, P_SCM, fail_values=True, xml=event_xml(body=EVENT_DATA))
    renderer, out, _ = render(h)
    assert out.fields == {"ServiceName": "svc", "ImagePath": "C:\\x.exe", "ServiceType": "user mode service"}
    assert not out.render_error
    assert renderer.render_errors == 1 and renderer.parse_errors == 0


def test_respaldo_xml_con_userdata() -> None:
    body = (
        "<UserData><LogFileCleared xmlns='http://manifests.microsoft.com/win/2004/08/windows/eventlog'>"
        "<SubjectUserName>admin</SubjectUserName><Channel>Security</Channel></LogFileCleared></UserData>"
    )
    h = FakeHandle(9, 104, P_EVENTLOG, fail_values=True, xml=event_xml(event_id=104, body=body, prov=P_EVENTLOG))
    _, out, _ = render(h)
    assert out.fields == {"SubjectUserName": "admin", "Channel": "Security"}


def test_respaldo_rechaza_doctype_y_emite_igual_con_error_de_lectura() -> None:
    evil = '<!DOCTYPE e [<!ENTITY x "AAAA">]>'
    h = FakeHandle(9, 7045, P_SCM, fail_values=True, xml=event_xml(body=EVENT_DATA, doctype=evil))
    renderer, out, _ = render(h)
    assert renderer.parse_errors == 1
    assert out.render_error and out.fields == {"RenderError": "1"}
    assert out.provider == P_SCM and out.event_id == 7045 and out.record_id == 9  # sistema intacto


def test_caracter_de_control_no_descarta_el_evento() -> None:
    body = "<EventData><Data Name='ServiceName'>a&#x1;b</Data></EventData>"
    h = FakeHandle(9, 7045, P_SCM, fail_values=True, xml=event_xml(body=body))
    renderer, out, _ = render(h)
    assert renderer.parse_errors == 1 and renderer.render_errors == 1
    assert out.fields == {"RenderError": "1"} and out.render_error
    assert out.event_id == 7045 and out.provider == P_SCM


def test_xml_mayor_de_1_mib_no_se_analiza() -> None:
    big = event_xml(body="<EventData><Data Name='ServiceName'>" + "a" * MAX_XML_CHARS + "</Data></EventData>")
    h = FakeHandle(9, 7045, P_SCM, fail_values=True, xml=big)
    renderer, out, _ = render(h)
    assert renderer.parse_errors == 1 and out.render_error


def test_xml_no_legible_tambien_se_cuenta() -> None:
    h = FakeHandle(9, 7045, P_SCM, fail_values=True, xml=None)  # EvtRender del XML falla
    renderer, out, _ = render(h)
    assert renderer.parse_errors == 1 and out.fields == {"RenderError": "1"}


def test_parse_event_xml_rechaza_doctype_y_entidades() -> None:
    with pytest.raises(DoctypeRejected):
        parse_event_xml('<!DOCTYPE a [<!ENTITY b "c">]><a>&b;</a>')
    with pytest.raises(DoctypeRejected):
        parse_event_xml('<!DOCTYPE a SYSTEM "file:///c:/windows/win.ini"><a/>')
    laughs = (
        '<!DOCTYPE l [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">]><l>&b;</l>'
    )
    with pytest.raises(DoctypeRejected):
        parse_event_xml(laughs)
    assert parse_event_xml("<a><b>1</b></a>").tag == "a"


def test_propiedades_del_sistema_ilegibles_se_recuperan_del_xml() -> None:
    h = FakeHandle(9, 7045, P_SCM, fail_system=True, xml=event_xml(body=EVENT_DATA))
    renderer, out, _ = render(h)
    assert out.system_ok and out.provider == P_SCM and out.event_id == 7045
    assert out.record_id == 9 and out.process_id == 200 and out.user_sid == "S-1-5-18"
    assert out.time_utc == datetime(2026, 1, 1, 12, 0, 0, 123456, tzinfo=timezone.utc)
    assert out.fields["ServiceName"] == "svc" and not out.render_error
    assert renderer.render_errors == 1


def test_todo_ilegible_se_emite_con_error_de_lectura() -> None:
    h = FakeHandle(9, 7045, P_SCM, fail_system=True, xml=None)
    renderer, out, _ = render(h)
    assert not out.system_ok and out.render_error and out.fields == {"RenderError": "1"}
    assert out.time_utc is not None  # el reloj del colector
    assert renderer.parse_errors == 1


def test_evento_no_previsto_en_la_tabla_se_emite_con_error_de_lectura() -> None:
    _, out, _ = render(FakeHandle(1, 9999, P_SCM))
    assert out.render_error and out.fields == {"RenderError": "1"} and out.event_id == 9999


def test_evento_sin_campos_no_crea_contexto() -> None:
    _, out, contexts = render(FakeHandle(1, 1100, P_EVENTLOG), "security")
    assert out.fields == {} and contexts.created == []
