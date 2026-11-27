"""Análisis de SDDL de canales de eventos."""

from __future__ import annotations

import pytest
from collectors_support import FakeEvt, spec_of

from tangie.collectors import access
from tangie.collectors.access import check_channel, evaluate, parse_sddl

# SDDL reales leídos en Windows 11 (EvtChannelConfigAccess).
SYSTEM = (
    "O:BAG:SYD:(A;;0xf0007;;;SY)(A;;0x7;;;BA)(A;;0x3;;;BO)(A;;0x5;;;SO)(A;;0x1;;;IU)"
    "(A;;0x3;;;SU)(A;;0x1;;;S-1-5-3)(A;;0x2;;;S-1-5-33)(A;;0x1;;;S-1-5-32-573)"
)
SECURITY = "O:BAG:SYD:(A;;0xf0005;;;SY)(A;;0x5;;;BA)(A;;0x1;;;S-1-5-32-573)"
SYSMON = "O:BAG:SYD:(A;;0xf0007;;;SY)(A;;0x7;;;BA)(A;;0x1;;;BO)(A;;0x1;;;SO)(A;;0x1;;;S-1-5-32-573)"
POWERSHELL = (
    "O:BAG:SYD:(A;;0x2;;;S-1-15-2-1)(A;;0xf0007;;;SY)(A;;0x7;;;BA)(A;;0x7;;;SO)(A;;0x3;;;IU)"
    "(A;;0x3;;;SU)(A;;0x3;;;S-1-5-3)(A;;0x3;;;S-1-5-33)(A;;0x1;;;S-1-5-32-573)"
)
DEFENDER = (
    "O:BAG:SYD:(A;;0xf0007;;;SY)(A;;0x7;;;BA)(A;;0x3;;;BO)(A;;0x5;;;SO)(A;;0x1;;;IU)"
    "(A;;0x3;;;SU)(A;;0x1;;;S-1-5-3)(A;;0x2;;;S-1-5-33)(A;;0x1;;;S-1-5-32-573)"
)


def test_security_y_sysmon_solo_escriben_administradores() -> None:
    for sddl in (SECURITY, SYSMON):
        info = parse_sddl(sddl)
        assert info.non_admin_writers == () and info.user_reachable == () and not info.user_writable


def test_system_lo_escriben_servicios_y_otros_no_los_usuarios_interactivos() -> None:
    info = parse_sddl(SYSTEM)
    assert set(info.non_admin_writers) == {"S-1-5-32-551", "S-1-5-6", "S-1-5-33"}
    assert not info.user_writable  # IU solo lee en esta instalación


def test_powershell_operational_lo_escribe_el_usuario_interactivo() -> None:
    info = parse_sddl(POWERSHELL)
    assert info.user_writable and "S-1-5-4" in info.user_reachable
    assert "S-1-5-3" in info.user_reachable  # acceso por lotes
    assert "S-1-15-2-1" in info.non_admin_writers  # aplicaciones UWP


@pytest.mark.parametrize(
    ("sddl", "writers"),
    [
        ("D:(A;;0x1;;;WD)", ()),  # solo lectura
        ("D:(A;;0x2;;;WD)", ("S-1-1-0",)),
        ("D:(A;;0x4;;;WD)", ()),  # borrar no es escribir
        ("D:(A;;GA;;;AU)", ("S-1-5-11",)),
        ("D:(A;;GW;;;BU)", ("S-1-5-32-545",)),
        ("D:(A;;GR;;;BU)", ()),
        ("D:(A;;0x10000000;;;WD)", ("S-1-1-0",)),
        ("D:(A;;0x40000000;;;WD)", ("S-1-1-0",)),
        ("D:(D;;0x2;;;WD)", ()),  # las ACE de denegación se ignoran
        ("D:(A;;0x2;;;SY)(A;;0x2;;;BA)", ()),
        ("D:(A;;0x2;;;S-1-5-80-956008885-3418522649)", ()),  # SID de servicio (TrustedInstaller)
        ("D:(A;;0x2;;;S-1-5-21-1-2-3-512)", ()),  # Administradores del dominio (RID 512)
        ("D:(A;;0x2;;;S-1-5-21-1-2-3-513)", ("S-1-5-21-1-2-3-513",)),  # Usuarios del dominio
        ("D:(A;;0x2;;;CO)", ()),  # propietario creador
        ("D:(A;;0x2;;;LS)", ("S-1-5-19",)),
        ("D:(OA;;0x2;;;WD)", ("S-1-1-0",)),
        ("D:(A;;0x2;;;S-1-5-21-1-2-3-1001)", ("S-1-5-21-1-2-3-1001",)),
        ("D:(A;;0x2;;;s-1-5-21-1-2-3-1001)", ("S-1-5-21-1-2-3-1001",)),
        ("D:(A;;0x2;;;wd)", ("S-1-1-0",)),
        ("D:AI(A;;0x2;;;WD)S:(AU;SA;0x2;;;WD)", ("S-1-1-0",)),  # la SACL no cuenta
    ],
)
def test_casos_de_sddl(sddl: str, writers: tuple[str, ...]) -> None:
    info = parse_sddl(sddl)
    assert info.valid
    assert info.non_admin_writers == writers


def test_ace_con_guid_de_objeto() -> None:
    sddl = "D:(OA;;0x2;aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee;;WD)"
    assert parse_sddl(sddl).non_admin_writers == ("S-1-1-0",)


@pytest.mark.parametrize("sddl", ["", "basura", "O:BAG:SY", "x" * 20000, None, 5])
def test_sddl_no_valido(sddl) -> None:
    info = parse_sddl(sddl)  # type: ignore[arg-type]
    assert not info.valid and info.non_admin_writers == ()


def test_derechos_no_numericos_desconocidos_no_son_escritura() -> None:
    assert parse_sddl("D:(A;;ZZ;;;WD)").non_admin_writers == ()
    assert parse_sddl("D:(A;;;;;WD)").non_admin_writers == ()


def test_evaluate_segun_lo_esperado_del_canal() -> None:
    sec = evaluate(spec_of("security"), SECURITY)
    assert not sec.altered and not sec.user_writable and sec.reason == ""
    tampered = evaluate(spec_of("security"), SECURITY + "(A;;0x3;;;IU)")
    assert tampered.altered and tampered.reason == "permisos del canal alterados" and tampered.user_writable
    assert evaluate(spec_of("sysmon"), SYSMON.replace("(A;;0x1;;;BO)", "(A;;0x3;;;BO)")).altered
    for source, sddl in (("system", SYSTEM), ("powershell", POWERSHELL), ("defender", DEFENDER)):
        res = evaluate(spec_of(source), sddl)
        assert not res.altered, source
    assert evaluate(spec_of("powershell"), POWERSHELL).user_writable
    for sddl in ("basura", ""):  # fallo seguro
        assert evaluate(spec_of("security"), sddl).altered
        assert evaluate(spec_of("sysmon"), sddl).altered
        bad = evaluate(spec_of("system"), sddl)  # canal escribible por defecto: degradado, no alterado
        assert not bad.altered and "descriptor" in bad.reason


def test_check_channel_lee_el_sddl_del_canal() -> None:
    evt = FakeEvt()
    evt.sddl = SECURITY + "(A;;0x2;;;WD)"
    result = check_channel(evt, spec_of("security"))
    assert result is not None and result.altered
    evt.config_error = __import__("collectors_support").werr(15007, "EvtOpenChannelConfig")
    assert check_channel(evt, spec_of("security")) is None
    assert access.MAX_SDDL_CHARS > 0
