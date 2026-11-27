"""Pruebas estáticas de tangie/resources/sysmon/tangie-sysmon.xml (sin tocar Sysmon)."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from tangie.sysmon import SYSMON_SCHEMA_VERSION
from tangie.sysmon.configxml import SysmonXmlError, parse_sysmon_xml

XML_PATH = Path(__file__).resolve().parent.parent / "tangie" / "resources" / "sysmon" / "tangie-sysmon.xml"
_USER_WRITABLE = ("\\users\\", "\\temp\\", "\\programdata\\", "\\appdata\\", "\\downloads\\", "\\public\\")
_TECHNIQUE_RE = re.compile(r"technique_id=T\d{4}(\.\d{3})?,technique_name=\S.*")
# Elementos de filtrado válidos según el esquema 4.91 impreso por Sysmon64.exe -s (rulename).
_RULE_NAMES = frozenset(
    {
        "ProcessCreate", "FileCreateTime", "NetworkConnect", "ProcessTerminate", "DriverLoad",
        "ImageLoad", "CreateRemoteThread", "RawAccessRead", "ProcessAccess", "FileCreate",
        "RegistryEvent", "FileCreateStreamHash", "PipeEvent", "WmiEvent", "DnsQuery",
        "FileDelete", "ClipboardChange", "ProcessTampering", "FileDeleteDetected",
        "FileBlockExecutable", "FileBlockShredding", "FileExecutableDetected",
    }
)  # fmt: skip


@pytest.fixture(scope="module")
def root() -> ET.Element:
    return ET.fromstring(XML_PATH.read_bytes())


def _events(root: ET.Element) -> list[ET.Element]:
    filtering = root.find("EventFiltering")
    assert filtering is not None
    out: list[ET.Element] = []
    for group in filtering.findall("RuleGroup"):
        out.extend(list(group))
    return out


def _by_name(root: ET.Element, tag: str, onmatch: str | None = None) -> list[ET.Element]:
    return [e for e in _events(root) if e.tag == tag and (onmatch is None or e.get("onmatch") == onmatch)]


def _leaves(event: ET.Element) -> list[ET.Element]:
    """Filtros con ``condition``, incluidos los anidados en ``Rule``."""
    return [e for e in event.iter() if e is not event and e.get("condition") is not None]


def _values(event: ET.Element) -> list[str]:
    return [(leaf.text or "") for leaf in _leaves(event)]


def _is_disabled(root: ET.Element, tag: str) -> bool:
    events = _by_name(root, tag)
    return all(e.get("onmatch") == "include" and len(list(e)) == 0 for e in events)


def test_xml_se_analiza_sin_doctype_y_con_el_esquema_registrado(root: ET.Element) -> None:
    raw = XML_PATH.read_bytes()
    assert b"<!DOCTYPE" not in raw.upper() and b"<!ENTITY" not in raw.upper()
    assert root.tag == "Sysmon"
    assert root.get("schemaversion") == SYSMON_SCHEMA_VERSION == "4.91"
    assert parse_sysmon_xml(raw).get("schemaversion") == SYSMON_SCHEMA_VERSION


def test_xml_solo_ascii_sin_bom_ni_declaracion() -> None:
    raw = XML_PATH.read_bytes()
    raw.decode("ascii")
    assert not raw.startswith(b"\xef\xbb\xbf")


def test_elementos_de_filtrado_existen_en_el_esquema(root: ET.Element) -> None:
    assert {e.tag for e in _events(root)} <= _RULE_NAMES
    for event in _events(root):
        assert event.get("onmatch") in ("include", "exclude"), event.tag


def test_tipos_de_evento_requeridos_presentes(root: ET.Element) -> None:
    present = {e.tag for e in _events(root)}
    required = {
        "ProcessCreate", "NetworkConnect", "DriverLoad", "CreateRemoteThread", "ProcessAccess",
        "FileCreate", "RegistryEvent", "FileCreateStreamHash", "PipeEvent", "WmiEvent",
        "DnsQuery", "ProcessTampering", "FileDeleteDetected",
    }  # fmt: skip
    assert required <= present


def test_algoritmos_de_hash_sin_md5(root: ET.Element) -> None:
    text = (root.findtext("HashAlgorithms") or "").lower()
    assert text == "sha256,imphash"
    assert "md5" not in text and "sha1" not in text
    assert root.find("CheckRevocation") is not None


def test_sin_archivado_ni_portapapeles_ni_archivedirectory(root: ET.Element) -> None:
    assert root.find("ArchiveDirectory") is None
    assert root.find("CaptureClipboard") is None
    assert _is_disabled(root, "ClipboardChange")
    assert _is_disabled(root, "ImageLoad")
    assert _is_disabled(root, "FileDelete")  # evento 23 (archivado) ausente o sin reglas
    assert _by_name(root, "FileDeleteDetected", "include")  # evento 26 presente


def test_eventos_desactivados_explicitamente_no_registran_nada(root: ET.Element) -> None:
    for tag in ("FileCreateTime", "ProcessTerminate", "RawAccessRead", "FileBlockExecutable",
                "FileBlockShredding"):  # fmt: skip
        assert _is_disabled(root, tag), tag


def test_filedelete_23_desactivado_de_forma_explicita_en_su_propio_grupo(root: ET.Element) -> None:
    groups = [g for g in root.find("EventFiltering").findall("RuleGroup") if g.find("FileDelete") is not None]  # type: ignore[union-attr]
    assert len(groups) == 1 and len(list(groups[0])) == 1
    (event,) = list(groups[0])
    assert event.get("onmatch") == "include" and len(list(event)) == 0


def test_filexecutabledetected_29_activo_fuera_de_carpetas_del_sistema(root: ET.Element) -> None:
    (event,) = _by_name(root, "FileExecutableDetected", "include")
    (rule,) = list(event)
    assert rule.tag == "Rule" and rule.get("groupRelation") == "and"
    conditions = {(c.tag, c.get("condition"), c.text) for c in rule}
    for folder in ("C:\\Windows\\WinSxS\\", "C:\\Windows\\SoftwareDistribution\\", "C:\\Windows\\servicing\\",
                   "C:\\Program Files\\", "C:\\Program Files (x86)\\"):  # fmt: skip
        assert ("TargetFilename", "not begin with", folder) in conditions
    assert len(conditions) == 5


def test_ninguna_exclusion_solo_por_commandline_ni_startmodule(root: ET.Element) -> None:
    for event in _events(root):
        if event.get("onmatch") != "exclude":
            continue
        for leaf in _leaves(event):
            assert leaf.tag not in ("CommandLine", "ParentCommandLine"), event.tag
            assert leaf.tag not in ("StartModule", "StartFunction"), event.tag


def test_driverload_sin_exclusiones_con_contains(root: ET.Element) -> None:
    for event in _by_name(root, "DriverLoad"):
        assert event.get("onmatch") == "exclude"
        for leaf in _leaves(event):
            assert "contains" not in leaf.get("condition", ""), leaf.tag


# Excepciones documentadas en la cabecera del XML (condición, valor), por etiqueta.
_DOCUMENTED_EXCLUDES = {
    ("TargetFilename", "end with", ".lnk"),
    ("TargetFilename", "contains", "\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\"),
    ("TargetFilename", "begin with", "C:\\ProgramData\\Tangie-EDR\\data\\"),
    ("QueryName", "end with", ".arpa"),
}


def test_exclusiones_solo_is_o_excepciones_documentadas_nunca_rutas_de_usuario(root: ET.Element) -> None:
    for event in _events(root):
        if event.get("onmatch") != "exclude":
            continue
        for leaf in _leaves(event):
            condition, value = leaf.get("condition", ""), (leaf.text or "")
            if (leaf.tag, condition, value) in _DOCUMENTED_EXCLUDES:
                continue
            assert condition in ("is", "is any"), (event.tag, leaf.tag, condition)
            low = value.lower()
            assert not any(part in low for part in _USER_WRITABLE), value
            assert "appcontainer" not in low and "windowsapps" not in low, value
            if leaf.tag in ("Image", "ParentImage", "SourceImage", "TargetImage"):
                assert re.match(r"^[a-z]:\\(windows\\system32\\|program files( \(x86\))?\\)", low), value


def test_las_excepciones_documentadas_solo_aparecen_en_reglas_y_acotadas(root: ET.Element) -> None:
    """Las excepciones con rutas escribibles solo valen dentro de una regla Y con un segundo campo fijo."""
    for event in _events(root):
        if event.get("onmatch") != "exclude":
            continue
        for rule in event.findall("Rule"):
            assert rule.get("groupRelation") == "and"
        for leaf in event:
            if leaf.tag in ("TargetFilename", "QueryName"):
                raise AssertionError(f"{event.tag}: exclusión suelta sobre {leaf.tag}")
    recent = [
        r for ev in _by_name(root, "FileCreate", "exclude") + _by_name(root, "FileDeleteDetected", "exclude")
        for r in ev.findall("Rule")
    ]
    assert len(recent) == 4
    for rule in recent:
        texts = {(c.tag, c.get("condition"), c.text) for c in rule}
        assert texts in (
            {("TargetFilename", "end with", ".lnk"),
             ("TargetFilename", "contains", "\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\")},
            {("Image", "is", "C:\\Program Files\\Tangie-EDR\\TangieService.exe"),
             ("TargetFilename", "begin with", "C:\\ProgramData\\Tangie-EDR\\data\\")},
        )  # fmt: skip
    (dns,) = _by_name(root, "DnsQuery")
    (dns_rule,) = list(dns)
    assert {(c.tag, c.get("condition"), c.text) for c in dns_rule} == {
        ("Image", "is", "C:\\Windows\\System32\\svchost.exe"), ("QueryName", "end with", ".arpa"),
    }  # fmt: skip


def test_extensiones_siempre_con_end_with(root: ET.Element) -> None:
    """``.js`` con ``contains`` coincidiría con ``.json``: toda extensión usa ``end with``."""
    checked = 0
    for event in _events(root):
        for leaf in _leaves(event):
            value = leaf.text or ""
            if re.fullmatch(r"\.[A-Za-z0-9-]{1,10}(:Zone\.Identifier)?", value):
                assert leaf.get("condition") == "end with", (event.tag, value, leaf.get("condition"))
                checked += 1
            elif value.startswith(".") and leaf.get("condition") in ("contains", "contains any", "begin with"):
                raise AssertionError((event.tag, value))
    assert checked > 60
    assert "contains any\">.exe;" not in XML_PATH.read_text("ascii")


def test_processcreate_registra_todo_o_solo_pares_imagen_padre(root: ET.Element) -> None:
    (event,) = _by_name(root, "ProcessCreate")
    assert event.get("onmatch") == "exclude"
    for child in event:
        assert child.tag == "Rule" and child.get("groupRelation") == "and"
        tags = sorted(c.tag for c in child)
        assert tags == ["Image", "ParentImage"]
        for sub in child:
            assert sub.get("condition") == "is"


def test_networkconnect_excluye_loopback_y_rutas_de_program_files(root: ET.Element) -> None:
    (event,) = _by_name(root, "NetworkConnect")
    assert event.get("onmatch") == "exclude"
    ips = {(leaf.text or "") for leaf in event if leaf.tag == "DestinationIp"}
    assert {"127.0.0.1", "::1"} <= ips
    images = [(leaf.text or "") for leaf in event if leaf.tag == "Image"]
    assert images
    for path in images:
        assert path.lower().startswith("c:\\program files"), path
        assert path.lower().endswith(".exe")
        assert "svchost" not in path.lower()


def test_processaccess_incluye_todo_acceso_a_procesos_criticos_y_excluye_solo_sin_lectura(root: ET.Element) -> None:
    (inc,) = _by_name(root, "ProcessAccess", "include")
    assert inc.findall("Rule") == []  # sin filtro de GrantedAccess: se registra TODO acceso
    assert inc.find("GrantedAccess") is None
    targets = {(t.get("condition"), t.text) for t in inc.findall("TargetImage")}
    assert targets == {
        ("is", "C:\\Windows\\System32\\lsass.exe"), ("is", "C:\\Windows\\System32\\winlogon.exe"),
        ("is", "C:\\Windows\\System32\\csrss.exe"), ("end with", "\\TangieService.exe"),
    }  # fmt: skip
    trace = inc.find("CallTrace")
    assert trace is not None and trace.get("condition") == "contains" and trace.text == "UNKNOWN"
    # winlogon no es "LSASS Memory": la anotación debe ser otra
    winlogon = next(t for t in inc.findall("TargetImage") if t.text.endswith("winlogon.exe"))
    assert "T1003.001" not in winlogon.get("name", "")
    assert "T1003.001" in next(t for t in inc.findall("TargetImage") if t.text.endswith("lsass.exe")).get("name", "")
    # las exclusiones van en un RuleGroup aparte
    groups = [g for g in root.find("EventFiltering").findall("RuleGroup") if g.find("ProcessAccess") is not None]  # type: ignore[union-attr]
    assert len(groups) == 2 and all(len(list(g)) == 1 for g in groups)
    (exc,) = _by_name(root, "ProcessAccess", "exclude")
    masks = exc.find("GrantedAccess")
    assert masks is not None and masks.get("condition") == "is any"
    assert masks.text == "0x1000;0x1400;0x100000;0x101000;0x2000"
    for mask in masks.text.split(";"):
        assert int(mask, 16) & 0x10 == 0  # PROCESS_VM_READ nunca se excluye
    (rule,) = exc.findall("Rule")
    assert rule.get("groupRelation") == "and"
    assert {(c.tag, c.get("condition"), c.text) for c in rule} == {
        ("SourceImage", "is", "C:\\Windows\\System32\\svchost.exe"),
        ("TargetImage", "is", "C:\\Windows\\System32\\lsass.exe"),
        ("GrantedAccess", "is any", "0x1410;0x1010"),
    }  # fmt: skip
    assert "msmpeng" not in XML_PATH.read_text("ascii").lower().split("<sysmon", 1)[1]


def test_createremotethread_sin_exclusiones_por_modulo(root: ET.Element) -> None:
    (event,) = _by_name(root, "CreateRemoteThread")
    assert event.get("onmatch") == "exclude"
    assert "kernel32" not in ET.tostring(event, encoding="unicode").lower()


def test_filecreate_cubre_rutas_de_usuario_inicio_tareas_perfiles_y_tangie(root: ET.Element) -> None:
    (event,) = _by_name(root, "FileCreate", "include")
    text = " ".join(_values(event)).lower()
    for needle in ("\\users\\", "\\temp\\", "\\programdata\\", "\\startup\\", "\\system32\\tasks\\",
                   "profile.ps1", "c:\\program files\\tangie-edr\\", "c:\\programdata\\tangie-edr\\",
                   ".exe", ".ps1", ".lnk", ".dll", ".iso", ".img", ".vhd", ".vhdx", ".chm", ".xll", ".url",
                   ".library-ms", ".appx", ".msix", ".pif", ".psd1"):  # fmt: skip
        assert needle in text, needle
    assert "\\tangie-edr\\" not in " ".join(
        (leaf.text or "").lower() for leaf in _leaves(event) if leaf.get("condition") == "contains"
    )  # las carpetas de Tangie se anclan con "begin with"
    # regla independiente de la carpeta: ejecutable fuera de Windows y Program Files
    independent = {
        rule.find("TargetFilename[@condition='end with']").text  # type: ignore[union-attr]
        for rule in event.findall("Rule")
        if rule.find("TargetFilename[@condition='contains any']") is None
    }
    assert independent == {".exe", ".dll", ".scr", ".sys"}
    for rule in event.findall("Rule"):
        if rule.find("TargetFilename[@condition='contains any']") is None:
            nots = sorted(c.text for c in rule if c.get("condition") == "not begin with")
            assert nots == ["C:\\Program Files (x86)\\", "C:\\Program Files\\", "C:\\Windows\\"]


def test_registro_cubre_las_claves_pedidas(root: ET.Element) -> None:
    (event,) = _by_name(root, "RegistryEvent", "include")
    text = " ".join(_values(event)).lower()
    for needle in (
        "currentversion\\run", "policies\\explorer\\run", "image file execution options", "\\debugger",
        "\\globalflag", "silentprocessexit", "winlogon\\shell", "winlogon\\userinit", "winlogon\\notify",
        "\\imagepath", "\\servicedll", "\\start", "userinitmprlogonscript", "command processor\\autorun",
        "currentversion\\windows\\load", "currentversion\\windows\\run", "user shell folders\\startup",
        "windows defender\\exclusions", "disableantispyware", "real-time protection", "autologger",
        "appinit_dlls", "security packages", "notification packages", "runasppl", "services\\sysmondrv\\",
        "services\\tangieservice\\", "classes\\clsid\\", "\\inprocserver32", "\\localserver32", "\\treatas",
        "ms-settings\\shell\\open\\command", "mscfile\\shell\\open\\command", "exefile\\shell\\open\\command",
        "folder\\shell\\open\\command", "delegateexecute", "policies\\system\\enablelua",
        "consentpromptbehavioradmin", "wdigest\\uselogoncredential", "\\microsoft\\office\\", "\\addins\\",
        "office test\\special\\perf", "winevt\\channels\\microsoft-windows-sysmon/operational",
    ):  # fmt: skip
        assert needle in text, needle
    hku = [r for r in event.findall("Rule") if r.find("TargetObject[@condition='begin with']") is not None]
    assert len(hku) == 1 and all(r.find("TargetObject[@condition='begin with']").text == "HKU\\" for r in hku)  # type: ignore[union-attr]


def _leaf_matches(leaf: ET.Element, value: str) -> bool:
    """Emula las condiciones de Sysmon usadas aquí (sin distinguir mayúsculas)."""
    text, low = (leaf.text or "").lower(), value.lower()
    condition = leaf.get("condition")
    if condition == "begin with":
        return low.startswith(text)
    if condition == "not begin with":
        return not low.startswith(text)
    if condition == "end with":
        return low.endswith(text)
    if condition == "contains":
        return text in low
    if condition == "contains any":
        return any(part in low for part in text.split(";"))
    if condition == "is":
        return low == text
    raise AssertionError(condition)


def _registry_matches(root: ET.Element, target: str) -> list[str]:
    """Nombres (``name``) de las reglas de inclusión de RegistryEvent que coinciden con ``target``."""
    (event,) = _by_name(root, "RegistryEvent", "include")
    hits: list[str] = []
    for child in event:
        if child.tag == "Rule":
            ok = all(_leaf_matches(c, target) for c in child)
        else:
            ok = _leaf_matches(child, target)
        if ok:
            hits.append(child.get("name", ""))
    return hits


_SID = "S-1-5-21-1111111111-2222222222-3333333333-1001"


@pytest.mark.parametrize(
    "target",
    [
        f"HKU\\{_SID}_Classes\\CLSID\\{{00000000-0000-0000-0000-000000000001}}\\InprocServer32\\(Default)",
        f"HKU\\{_SID}\\Software\\Classes\\CLSID\\{{00000000-0000-0000-0000-000000000001}}\\InprocServer32\\(Default)",
        f"HKU\\{_SID}_Classes\\CLSID\\{{00000000-0000-0000-0000-000000000001}}\\LocalServer32\\(Default)",
        f"HKU\\{_SID}_Classes\\CLSID\\{{00000000-0000-0000-0000-000000000001}}\\TreatAs\\(Default)",
        f"HKU\\{_SID}\\Software\\Classes\\CLSID\\{{00000000-0000-0000-0000-000000000001}}\\TreatAs",
    ],
)
def test_secuestro_com_coincide_con_hku_classes_en_ambas_formas(root: ET.Element, target: str) -> None:
    assert any("T1546.015" in name for name in _registry_matches(root, target)), target


@pytest.mark.parametrize(
    "target",
    [
        f"HKU\\{_SID}_Classes\\ms-settings\\shell\\open\\command\\(Default)",
        f"HKU\\{_SID}\\Software\\Classes\\ms-settings\\shell\\open\\command\\DelegateExecute",
        f"HKU\\{_SID}_Classes\\mscfile\\shell\\open\\command\\(Default)",
        f"HKU\\{_SID}_Classes\\exefile\\shell\\open\\command\\(Default)",
        f"HKU\\{_SID}\\Software\\Classes\\Folder\\shell\\open\\command\\(Default)",
        "HKLM\\SOFTWARE\\Classes\\ms-settings\\shell\\open\\command\\(Default)",
    ],
)
def test_manejadores_uac_coinciden_con_hku_classes_en_ambas_formas(root: ET.Element, target: str) -> None:
    assert any("T1548.002" in name for name in _registry_matches(root, target)), target


@pytest.mark.parametrize(
    "target",
    [
        f"HKU\\{_SID}_Classes\\CLSID\\{{x}}\\Version\\(Default)",  # no es un servidor COM
        f"HKLM\\SOFTWARE\\Classes\\CLSID\\{{x}}\\InprocServer32\\(Default)",  # HKLM: lo cubre Windows, no HKU
        f"HKU\\{_SID}_Classes\\txtfile\\shell\\open\\command\\(Default)",
    ],
)
def test_com_y_uac_no_coinciden_con_claves_ajenas(root: ET.Element, target: str) -> None:
    names = _registry_matches(root, target)
    assert not any("T1546.015" in n or "T1548.002" in n for n in names), (target, names)


def test_streamhash_pipes_dns_y_borrados(root: ET.Element) -> None:
    (stream,) = _by_name(root, "FileCreateStreamHash", "include")
    assert "zoneid" in " ".join(_values(stream)).lower()
    (pipes,) = _by_name(root, "PipeEvent")
    assert pipes.get("onmatch") == "include"
    pipe_text = " ".join(_values(pipes)).lower()
    for needle in ("psexesvc", "\\msse-", "\\postex_", "\\status_", "\\msagent_"):
        assert needle in pipe_text, needle
    (dns,) = _by_name(root, "DnsQuery")
    assert dns.get("onmatch") == "exclude" and len(list(dns)) == 1
    (deleted,) = _by_name(root, "FileDeleteDetected", "include")
    deleted_text = " ".join(_values(deleted)).lower()
    for needle in ("c:\\program files\\tangie-edr\\", "c:\\programdata\\tangie-edr\\", ".evtx", "\\users\\", ".ps1"):
        assert needle in deleted_text, needle
    for tag in ("WmiEvent", "ProcessTampering"):
        (ev,) = _by_name(root, tag)
        assert ev.get("onmatch") == "exclude" and len(list(ev)) == 0, tag


def test_toda_regla_de_inclusion_esta_anotada_con_attack_vigente(root: ET.Element) -> None:
    seen = 0
    for event in _events(root):
        if event.get("onmatch") != "include":
            continue
        for child in event:
            name = child.get("name", "")
            assert _TECHNIQUE_RE.fullmatch(name), (event.tag, child.tag, name)
            technique = name.split(",")[0].split("=")[1]
            assert not technique.startswith("T1562") and technique != "T1070.001", name
            if "Disable or Modify Tools" in name:
                assert technique.startswith("T1685"), name
            assert "Defense Impairment:" not in name, name  # es la táctica (TA0112), no el nombre de la técnica
            seen += 1
    assert seen > 40


def test_parse_sysmon_xml_rechaza_dtd_bom_y_esquema_distinto() -> None:
    base = b'<Sysmon schemaversion="4.91"></Sysmon>'
    parse_sysmon_xml(base)
    for bad in (
        b'<!DOCTYPE x [<!ENTITY a "b">]><Sysmon schemaversion="4.91"/>',
        b"\xef\xbb\xbf" + base,
        b'<Sysmon schemaversion="4.90"/>',
        b'<Other schemaversion="4.91"/>',
        b"<Sysmon",
        b"\xff\xfe<\x00",
        b" " * (2 * 1024 * 1024),
    ):
        with pytest.raises(SysmonXmlError):
            parse_sysmon_xml(bad)
