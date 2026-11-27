"""Comprobaciones de SOLO LECTURA sobre el Sysmon real de esta máquina (se omiten si no es posible).

No se aplica ninguna configuración: lo único que se ejecuta es ``Sysmon64.exe -s`` (imprime el
esquema) y solo tras verificar el binario.
"""

from __future__ import annotations

import re
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
import pywintypes
import win32evtlog

from tangie.collectors.access import evaluate, read_channel_sddl
from tangie.collectors.channels import CHANNELS
from tangie.common import winpaths
from tangie.common.config import SysmonConfig
from tangie.common.privileges import is_elevated
from tangie.sysmon import MIN_SYSMON_VERSION, SYSMON_SCHEMA_VERSION
from tangie.sysmon.apply import decode_output
from tangie.sysmon.configstate import ConfigStateError, read_rules_fingerprint
from tangie.sysmon.locate import LocateError, SysmonInstall, locate_sysmon
from tangie.sysmon.publisher import publisher_mismatch
from tangie.sysmon.registry import RegistryError
from tangie.sysmon.verify import SysmonVerdict, verify_sysmon

XML_PATH = Path(__file__).resolve().parent.parent / "tangie" / "resources" / "sysmon" / "tangie-sysmon.xml"


@pytest.fixture(scope="module")
def install() -> SysmonInstall:
    try:
        found = locate_sysmon()
    except LocateError as exc:
        pytest.skip(f"no se pudo consultar el SCM: {exc}")
    if found is None:
        pytest.skip("Sysmon no está instalado en esta máquina")
    return found


@pytest.fixture(scope="module")
def verdict(install: SysmonInstall) -> SysmonVerdict:
    return verify_sysmon(install, SysmonConfig())


def test_localiza_sysmon_real_sin_variables_de_entorno(install: SysmonInstall) -> None:
    assert install.service_name in ("Sysmon64", "Sysmon")
    assert install.binary_path.lower().startswith(winpaths.windows_dir().lower() + "\\")
    assert install.driver_present and install.driver_state is not None


def test_verifica_sysmon_real(verdict: SysmonVerdict) -> None:
    assert re.fullmatch(r"[0-9A-F]{64}", verdict.sha256 or "")
    assert verdict.version is not None and verdict.version >= MIN_SYSMON_VERSION
    assert verdict.signature_valid
    assert verdict.trusted, verdict.reasons
    assert verdict.warnings == ("hash de Sysmon no fijado en la configuración",)  # configuración por defecto


def test_identidad_y_controlador_reales(install: SysmonInstall, verdict: SysmonVerdict) -> None:
    from tangie.sysmon.verify import identity_ok, read_version_strings

    strings = read_version_strings(install.binary_path)
    assert strings["ProductName"] == "Sysinternals Sysmon"
    assert "Sysinternals" in strings["CompanyName"]
    assert identity_ok(strings)
    assert install.driver_path is not None, install.driver_path_error
    assert verdict.driver_sha256 and re.fullmatch(r"[0-9A-F]{64}", verdict.driver_sha256)
    assert verdict.driver_signer and verdict.driver_signer.startswith("Microsoft")


def test_el_hash_fijado_del_binario_real_se_acepta_y_otro_se_rechaza(
    install: SysmonInstall, verdict: SysmonVerdict
) -> None:
    pinned = verify_sysmon(install, SysmonConfig(allowed_sha256=(verdict.sha256 or "",)))
    assert pinned.trusted and pinned.warnings == ()
    other = verify_sysmon(install, SysmonConfig(allowed_sha256=("00" * 32,)))
    assert not other.trusted


def test_registro_del_proveedor_etw_apunta_al_binario_verificado(install: SysmonInstall) -> None:
    try:
        assert publisher_mismatch(install.binary_path) is None
    except RegistryError as exc:
        pytest.skip(f"no se pudo leer el registro del proveedor: {exc}")


def test_huella_real_de_rules_requiere_elevacion() -> None:
    try:
        fingerprint = read_rules_fingerprint()
    except ConfigStateError as exc:
        if is_elevated():
            raise
        pytest.skip(f"requiere elevación para leer Parameters\\Rules: {exc}")
    assert fingerprint is None or re.fullmatch(r"[0-9A-F]{64}", fingerprint)


def test_el_canal_de_sysmon_no_es_escribible_por_no_administradores() -> None:
    spec = next(s for s in CHANNELS if s.source == "sysmon")
    try:
        sddl = read_channel_sddl(win32evtlog, spec.channel)
    except pywintypes.error as exc:
        pytest.skip(f"no se pudo leer el descriptor del canal: {exc.strerror}")
    check = evaluate(spec, sddl)
    assert not check.altered, sddl
    assert check.non_admin_writers == (), sddl
    assert not check.user_writable, sddl


def _manifest(install: SysmonInstall) -> ET.Element:
    proc = subprocess.run(
        [install.binary_path, "-s"],
        shell=False, cwd=winpaths.system_dir(), env={"SystemRoot": winpaths.windows_dir()},
        capture_output=True, stdin=subprocess.DEVNULL, timeout=30, check=False,
    )  # fmt: skip
    text = decode_output(proc.stdout)
    start, end = text.find("<manifest"), text.find("</manifest>")
    assert start >= 0 and end > start, "Sysmon no imprimió el esquema"
    return ET.fromstring(text[start : end + len("</manifest>")])


def test_esquema_del_sysmon_instalado_coincide_y_la_configuracion_lo_respeta(
    install: SysmonInstall, verdict: SysmonVerdict
) -> None:
    if not verdict.trusted:
        pytest.skip("Sysmon no es de confianza: no se ejecuta")
    manifest = _manifest(install)
    assert manifest.get("schemaversion") == SYSMON_SCHEMA_VERSION
    names: dict[str, set[str]] = {}
    for event in manifest.iter("event"):
        rule = event.get("rulename")
        if rule:
            names.setdefault(rule, set()).update(d.get("name", "").lower() for d in event.iter("data"))
    filters = manifest.find("configuration/filters")
    assert filters is not None
    conditions = set((filters.text or "").split(","))
    config = ET.fromstring(XML_PATH.read_bytes())
    filtering = config.find("EventFiltering")
    assert filtering is not None
    for group in filtering.findall("RuleGroup"):
        for event in group:
            assert event.tag in names, f"{event.tag} no existe en el esquema de Sysmon"
            for leaf in event.iter():
                if leaf is event or leaf.tag == "Rule":
                    continue
                assert leaf.tag.lower() in names[event.tag], (event.tag, leaf.tag)
                assert leaf.get("condition") in conditions, (event.tag, leaf.get("condition"))
    options = {o.get("name") for o in manifest.iter("option")}
    assert {"HashAlgorithms", "CheckRevocation", "DnsLookup"} <= options
