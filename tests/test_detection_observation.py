"""Pruebas de observation, normalize, fields y categorize."""

from __future__ import annotations

import hashlib
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from tangie.common.models import Category
from tangie.detection.categorize import describe
from tangie.detection.fields import KNOWN_FIELDS, field_cap
from tangie.detection.normalize import match_view
from tangie.detection.observation import SOURCES, Observation, make_observation

_T = datetime(2026, 3, 4, 5, 6, 7, 123456, tzinfo=timezone.utc)


def _obs(fields=None, **kw) -> Observation:
    base = dict(
        source="sysmon", channel="ch", provider="pv", event_id=1, record_id=7, time_utc=_T,
        fields=fields or {"Image": "C:\\a.exe"},
    )
    base.update(kw)
    return Observation(**base)


def test_limites_por_campo_y_truncado() -> None:
    big = "A" * 40000
    obs = _obs({"CommandLine": big, "ScriptBlockText": "B" * 70000, "Image": "C" * 40000,
                "Details": "D" * 20000, "DestinationHostname": "h" * 300, "RuleName": "r" * 9000})
    assert len(obs.fields["CommandLine"]) == 32768
    assert len(obs.fields["ScriptBlockText"]) == 65536
    assert len(obs.fields["Image"]) == 32767
    assert len(obs.fields["Details"]) == 16384
    assert len(obs.fields["DestinationHostname"]) == 253
    assert len(obs.fields["RuleName"]) == 8192
    assert obs.truncated == {"CommandLine", "ScriptBlockText", "Image", "Details",
                             "DestinationHostname", "RuleName"}
    assert obs.raw_len("CommandLine") == 40000
    assert obs.raw_sha256("CommandLine") == hashlib.sha256(big.encode()).hexdigest()


def test_campo_sin_truncar() -> None:
    obs = _obs()
    assert obs.truncated == frozenset()
    assert obs.raw_len("Image") == len("C:\\a.exe")
    assert obs.raw_sha256("Image") is None
    assert obs.raw_len("Nada") is None
    assert field_cap("Desconocido") == 8192


def test_sustitutos_aislados_se_reparan_una_vez() -> None:
    obs = _obs({"CommandLine": "a\ud800b\udfffc"})
    assert obs.fields["CommandLine"] == "a\ufffdb\ufffdc"
    obs2 = _obs(dict(obs.fields))
    assert obs2.fields["CommandLine"] == obs.fields["CommandLine"]


def test_nombres_de_campo_invalidos_se_descartan() -> None:
    obs = _obs({"Image": "x", "1Bad": "y", "a-b": "z", "": "w", "N" * 65: "v", "OK name": "k"})
    assert set(obs.fields) == {"Image", "OK name"}
    assert obs.dropped_fields == 4


def test_maximo_256_campos() -> None:
    obs = _obs({f"F{i}": "x" for i in range(300)})
    assert len(obs.fields) == 256 and obs.dropped_fields == 44


@pytest.mark.parametrize(
    "kw",
    [
        {"source": "otro"},
        {"event_id": -1},
        {"event_id": 65536},
        {"event_id": True},
        {"record_id": -1},
        {"record_id": "1"},
        {"time_utc": datetime(2026, 1, 1)},
        {"fields": {"Image": 5}},
        {"fields": [("a", "b")]},
        {"channel": 3},
    ],
)
def test_entradas_invalidas(kw) -> None:
    with pytest.raises(ValueError):
        _obs(**kw)


def test_fecha_extrema_se_acepta() -> None:
    far = datetime(9999, 12, 31, tzinfo=timezone.utc)
    assert _obs(time_utc=far).event_uid()
    assert _obs(time_utc=datetime(1, 1, 2, tzinfo=timezone.utc)).event_uid()


def test_event_uid_determinista_y_sensible_a_cada_componente() -> None:
    base = _obs()
    uid = base.event_uid()
    assert uid == _obs().event_uid()
    assert len(uid) == 32 and all(c in "0123456789abcdef" for c in uid)
    variants = [
        _obs(source="security"), _obs(channel="c2"), _obs(provider="p2"), _obs(record_id=8),
        _obs(record_id=None), _obs(time_utc=_T + timedelta(microseconds=1)), _obs(event_id=2),
    ]
    uids = {v.event_uid() for v in variants} | {uid}
    assert len(uids) == len(variants) + 1
    assert _obs({"Image": "otro"}).event_uid() == uid  # los campos no intervienen
    other_zone = _T.astimezone(timezone(timedelta(hours=5)))
    assert _obs(time_utc=other_zone).event_uid() == uid


def test_make_observation_y_fuentes() -> None:
    obs = make_observation("arp", 1, {"Ip": "1.1.1.1"}, time_utc=_T, record_id=1)
    assert obs.source in SOURCES and obs.channel == "" and obs.record_id == 1
    assert set(KNOWN_FIELDS) == set(SOURCES)


@pytest.mark.parametrize("source", ["arp", "persistence", "tamper"])
def test_origenes_sinteticos_exigen_record_id(source) -> None:
    with pytest.raises(ValueError):
        make_observation(source, 1, {}, time_utc=_T)
    assert make_observation(source, 1, {}, time_utc=_T, record_id=0).record_id == 0


def test_event_uid_con_prefijo_de_longitud() -> None:
    # Con el formato antiguo "a|b" + "c" y "a" + "b|c" colisionaban.
    assert _obs(channel="a|b", provider="c").event_uid() != _obs(channel="a", provider="b|c").event_uid()
    assert _obs(channel="ab", provider="").event_uid() != _obs(channel="a", provider="b").event_uid()


def test_se_acota_antes_de_reparar_y_el_hash_es_del_valor_completo() -> None:
    raw = "\ud800" * 100000 + "x"
    obs = _obs({"Image": raw})
    assert len(obs.fields["Image"]) == 32767 and obs.fields["Image"] == "�" * 32767
    assert obs.raw_len("Image") == 100001
    assert obs.raw_sha256("Image") == hashlib.sha256(raw.encode("utf-8", "surrogatepass")).hexdigest()


def test_dropped_fields_en_la_observacion() -> None:
    assert _obs({"Image": "x", "1mal": "y"}).dropped_fields == 1


# --- normalize ---------------------------------------------------------------


def test_vista_quita_formato_unifica_guiones_y_comillas() -> None:
    assert match_view("CommandLine", "A\u200bB\u00adC") == "abc"
    for dash in ("\u2010", "\u2011", "\u2012", "\u2013", "\u2014", "\u2015", "\u2212",
                 "\ufe58", "\ufe63", "\uff0d"):
        assert match_view("CommandLine", f"x{dash}enc") == "x-enc"
    assert match_view("Details", "\u2018a\u2019 \u201cb\u201d") == "'a' \"b\""
    assert match_view("CommandLine", "\u2018a\u2019 \u201cb\u201d") == "'a' b"  # vista argv
    assert match_view("Details", "A  B") == "a  b"  # fuera de líneas de comandos no se colapsa nada


def test_vista_argv_de_lineas_de_comandos() -> None:
    assert match_view("CommandLine", 'p^owershell  -e"nc"   "X Y"') == "powershell -enc x y"
    assert match_view("ParentCommandLine", "a\t\tb\n c") == "a b c"
    # No se recorta: los valores ' user' o 'iwr ' conservan su límite de palabra.
    assert match_view("CommandLine", '  vssadmin "delete" shadows ') == " vssadmin delete shadows "
    assert match_view("CommandLine", "net use z: \\\\x /user:bob").count(" user") == 0
    assert match_view("CommandLine", "net user bob").endswith(" user bob")
    assert match_view("CommandLine", "x ^ y", cased=True) == "x y"
    assert match_view("ScriptBlockText", 'a "b"  c') == 'a "b"  c'  # sin vista argv


def test_vista_de_powershell() -> None:
    assert match_view("ScriptBlockText", "a`msi`Utils") == "amsiutils"
    assert match_view("ScriptBlockText", "'ams'+'iUtils'") == "'amsiutils'"
    assert match_view("ScriptBlockText", '"ams" + "iUtils"') == '"amsiutils"'
    assert match_view("CommandLine", "'ams'+'iUtils'") == "'amsiutils'"
    assert match_view("ScriptBlockText", "'a' + $b + 'c'") == "'a' + $b + 'c'"


def test_plegado_unicode_en_campos_que_no_son_ruta() -> None:
    assert match_view("CommandLine", "\u0131\u0130\u017f\u212a") == "iisk"
    assert match_view("CommandLine", "\u0131\u0130\u017f\u212a", cased=True) == "iIsK"
    assert match_view("CommandLine", "\uff56\uff53\uff53\uff01\uff5e") == "vss!~"
    assert match_view("CommandLine", "e\u0301\u200b") == "e"
    assert match_view("Details", "caf\u00e9") == "cafe"


def test_las_rutas_no_se_pliegan() -> None:
    base = "C:\\Windows\\System32\\csrss.exe"
    assert match_view("Image", base) == "c:\\windows\\system32\\csrss.exe"
    for evil in (
        "C:\\Windows\\System32\\csrs\u0301s.exe",
        "C:\\Windows\\System32\\\uff43srss.exe",
        "C:\\Windows\\System32\\csr\u200bss.exe",
        "C:\\Windows\\\u212aystem32\\csrss.exe",
        "C:\\Windows\\System32\\csrss\u0130.exe",
        "C:\\Windows\\System32\\\u00e9csrss.exe",
    ):
        view = match_view("Image", evil)
        assert view != match_view("Image", base) and not view.isascii()
    # Únicos plegados permitidos: U+0131 -> i y U+017F -> s (NTFS los trata como I y S).
    assert match_view("Image", "C:\\Windows\\System32\\m\u017fhta.exe") == "c:\\windows\\system32\\mshta.exe"
    assert match_view("Image", "C:\\Windows\\System32\\cs\u0131rss.exe") == "c:\\windows\\system32\\csirss.exe"
    assert match_view("Image", "C:\\Windows\\System32\\\u0131.exe", cased=True) == "C:\\Windows\\System32\\\u0131.exe"
    assert match_view("Image", "\\\\?\\C:\\A\u200b.exe") == "c:\\a\u200b.exe"
    assert match_view("Image", "C:\\\u0130.exe") == "c:\\\u0130.exe"  # sin casefold ni plegado


def test_vista_nodiacritics() -> None:
    from tangie.detection.normalize import fold_diacritics

    assert fold_diacritics("Svch\u00f3st.EXE") == "svchost.exe"
    assert fold_diacritics("expl\u006f\u0301rer") == "explorer"
    assert fold_diacritics("plain") == "plain" and fold_diacritics("STRASSE\u00df") == "strassess"
    obs = _obs({"Image": "C:\\Users\\x\\Svch\u00f3st.exe", "CommandLine": "a\u00e9b"})
    assert obs.view("Image") == "c:\\users\\x\\svch\u00f3st.exe"  # las rutas no se pliegan
    assert obs.view("Image", nodiacritics=True) == "c:\\users\\x\\svchost.exe"
    assert obs.view("Image", nodiacritics=True) is obs.view("Image", nodiacritics=True)  # en caché
    assert obs.view("CommandLine", nodiacritics=True) == "aeb"


def test_toda_letra_admitida_se_pliega_a_ascii() -> None:
    """Cada letra que TG-PRC-012 admite (Latín-1 y Extendido-A sin ı, ĸ, ſ, ×, ÷)
    debe plegarse a ASCII con ``nodiacritics``; si no, sería un disfraz invisible
    para TG-PRC-012 y TG-PRC-013 a la vez."""
    from tangie.detection.normalize import fold_diacritics

    rangos = [(0xC0, 0xD6), (0xD8, 0xF6), (0xF8, 0x130), (0x132, 0x137), (0x139, 0x17E)]
    sin_plegar = [
        hex(cp) for a, b in rangos for cp in range(a, b + 1)
        if not fold_diacritics(chr(cp)).isascii()
    ]
    assert sin_plegar == []
    assert fold_diacritics("dŀlhost.exe") == "dllhost.exe"
    assert fold_diacritics("svc​hóst.exe") == "svchost.exe"  # Cf eliminado


def test_vista_cased_y_casefold() -> None:
    assert match_view("CommandLine", "AbC", cased=True) == "AbC"
    assert match_view("CommandLine", "STRASSE\u00df") == "strassess"


def test_vista_de_rutas() -> None:
    assert match_view("Image", "\\\\?\\C:\\Win/Sys\\A.EXE") == "c:\\win\\sys\\a.exe"
    assert match_view("Image", "\\??\\C:\\a.exe") == "c:\\a.exe"
    assert match_view("Image", "\\\\?\\UNC\\srv\\s\\a.exe") == "\\\\srv\\s\\a.exe"
    assert match_view("CommandLine", "C:/a/b") == "c:/a/b"  # no es campo de ruta


def test_vista_cacheada_por_observacion() -> None:
    obs = _obs({"Image": "C:\\A.exe"})
    assert obs.view("Image") is obs.view("Image")
    assert obs.view("Image", cased=True) == "C:\\A.exe"
    assert obs.view("Ausente") == ""
    assert replace(obs).view("Image") == "c:\\a.exe"


# --- categorize --------------------------------------------------------------


def test_describe() -> None:
    assert describe(_obs()).category is Category.PROCESOS
    assert describe(_obs(event_id=22)).category is Category.RED
    assert describe(_obs(event_id=13)).category is Category.PERSISTENCIA
    assert describe(_obs(source="security", event_id=4625)).category is Category.IDENTIDAD
    assert describe(_obs(source="defender", event_id=1116)).category is Category.MALWARE
    assert describe(_obs(source="powershell", event_id=4104)).category is Category.SCRIPTS
    assert describe(_obs(source="tamper", event_id=3)).category is Category.MANIPULACION
    assert describe(_obs(source="arp", event_id=1)).category is Category.DISPOSITIVOS
    assert describe(_obs(source="persistence", event_id=2)).category is Category.PERSISTENCIA
    unknown = describe(_obs(source="system", event_id=9999))
    assert unknown.category is Category.SISTEMA and "9999" in unknown.title_es
    assert describe(_obs(source="tamper", event_id=99)).category is Category.MANIPULACION
    assert describe(_obs()).title_es == "Proceso creado"
