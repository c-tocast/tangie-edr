"""Tabla de decisión de tangie.sysmon.verify con dobles (sin tocar el sistema)."""

from __future__ import annotations

from typing import Any

import pytest

from tangie.common.acl import InsecurePathError
from tangie.common.config import SysmonConfig
from tangie.common.win32util import AuthenticodeResult, VerifiedFile
from tangie.sysmon import MIN_SYSMON_VERSION
from tangie.sysmon.locate import SysmonInstall
from tangie.sysmon.verify import (
    REASON_DIRECTORY,
    REASON_DRIVER,
    REASON_FINAL_PATH,
    REASON_HASH,
    REASON_IDENTITY,
    REASON_SIGNATURE,
    REASON_TOO_OLD,
    REASON_UNVERIFIABLE,
    REASON_VERSION_UNREADABLE,
    WARNING_UNPINNED,
    format_version,
    verify_sysmon,
)

PATH = "C:\\WINDOWS\\Sysmon64.exe"
SHA = "AB" * 32
OTHER = "CD" * 32
DRIVER = "C:\\WINDOWS\\SysmonDrv.sys"
INSTALL = SysmonInstall("Sysmon64", PATH, True, "running", "running", driver_path=DRIVER)
DRIVER_STRINGS = {
    "OriginalFilename": "Sysmondrv.sys",
    "ProductName": "Sysinternals Sysmon",
    "CompanyName": "Sysinternals - www.sysinternals.com",
}
GOOD_STRINGS = {"OriginalFilename": "", "ProductName": "Sysinternals Sysmon", "CompanyName": "Sysinternals - www.sysinternals.com"}


def _auth(valid: bool = True, microsoft: bool = True, subject: str = "Microsoft Corporation") -> AuthenticodeResult:
    return AuthenticodeResult(
        valid=valid,
        status=0 if valid else 0x800B0100,
        signer_subject=subject if valid else None,
        root_thumbprint_sha1="AA" * 20 if valid else None,
        is_microsoft_root=microsoft and valid,
    )


def _run(
    config: SysmonConfig,
    *,
    sha: str = SHA,
    auth: AuthenticodeResult | None = None,
    final: str = "\\\\?\\C:\\Windows\\Sysmon64.exe",
    version: tuple[int, int, int, int] | Exception = MIN_SYSMON_VERSION,
    chain_error: Exception | None = None,
    verify_error: Exception | None = None,
    strings: dict[str, str] | Exception | None = None,
    install: SysmonInstall = INSTALL,
    driver_auth: AuthenticodeResult | None = None,
    driver_error: Exception | None = None,
    driver_strings: dict[str, str] | Exception | None = None,
    driver_version: tuple[int, int, int, int] | Exception = MIN_SYSMON_VERSION,
) -> tuple[Any, dict[str, Any]]:
    calls: dict[str, Any] = {}

    def verify_file(path: str, **kw: Any) -> VerifiedFile:
        if path == DRIVER:
            calls["driver"] = (path, kw)
            if driver_error is not None:
                raise driver_error
            return VerifiedFile("EF" * 32, driver_auth or _auth(), 100, 1, "\\\\?\\" + path)
        calls["verify"] = (path, kw)
        if verify_error is not None:
            raise verify_error
        return VerifiedFile(sha, auth or _auth(), 1000, 1, final)

    def strings_reader(path: str) -> dict[str, str]:
        wanted = driver_strings if path == DRIVER else strings
        if isinstance(wanted, Exception):
            raise wanted
        return DRIVER_STRINGS if wanted is None and path == DRIVER else (GOOD_STRINGS if wanted is None else wanted)

    def chain(path: str, root: str) -> None:
        calls["chain"] = (path, root)
        if chain_error is not None:
            raise chain_error

    def reader(path: str) -> tuple[int, int, int, int]:
        wanted = driver_version if path == DRIVER else version
        if isinstance(wanted, Exception):
            raise wanted
        return wanted

    verdict = verify_sysmon(
        install, config, windir=lambda: "C:\\WINDOWS", verify_file=verify_file, chain=chain,
        version_reader=reader, strings_reader=strings_reader,
    )  # fmt: skip
    return verdict, calls


def test_firma_microsoft_sin_hash_fijado_es_de_confianza_con_advertencia() -> None:
    verdict, calls = _run(SysmonConfig())
    assert verdict.trusted and verdict.reasons == ()
    assert verdict.warnings == (WARNING_UNPINNED,)
    assert verdict.sha256 == SHA and verdict.version == MIN_SYSMON_VERSION
    assert calls["chain"] == ("C:\\WINDOWS", "C:\\WINDOWS")
    assert calls["verify"][0] == PATH and calls["verify"][1] == {"check_revocation": False}


def test_hash_fijado_y_firma_valida_sin_advertencias() -> None:
    verdict, _ = _run(SysmonConfig(allowed_sha256=(SHA,)))
    assert verdict.trusted and verdict.warnings == ()


def test_hash_fijado_distinto_es_no_confiable_aunque_la_firma_sea_valida() -> None:
    verdict, _ = _run(SysmonConfig(allowed_sha256=(OTHER,)))
    assert not verdict.trusted and REASON_HASH in verdict.reasons


@pytest.mark.parametrize(
    "auth",
    [_auth(valid=False), _auth(microsoft=False), _auth(subject="Microsoft Corporation Falsa")],
)
def test_firma_invalida_o_no_microsoft_es_no_confiable(auth: AuthenticodeResult) -> None:
    for config in (SysmonConfig(), SysmonConfig(allowed_sha256=(SHA,))):
        verdict, _ = _run(config, auth=auth)
        assert not verdict.trusted
        assert any(r.startswith(REASON_SIGNATURE) for r in verdict.reasons)


def test_sin_exigir_firma_basta_el_hash_fijado() -> None:
    config = SysmonConfig(allowed_sha256=(SHA,), require_microsoft_signature=False)
    verdict, _ = _run(config, auth=_auth(valid=False))
    assert verdict.trusted and not verdict.signature_valid


def test_sin_exigir_firma_el_hash_incorrecto_sigue_siendo_no_confiable() -> None:
    config = SysmonConfig(allowed_sha256=(OTHER,), require_microsoft_signature=False)
    verdict, _ = _run(config)
    assert not verdict.trusted and verdict.reasons == (REASON_HASH,)


def test_revocacion_se_propaga() -> None:
    _, calls = _run(SysmonConfig(check_revocation=True))
    assert calls["verify"][1] == {"check_revocation": True}


@pytest.mark.parametrize(
    "version,ok",
    [
        (MIN_SYSMON_VERSION, True),
        ((15, 22, 0, 1), True),
        ((16, 0, 0, 0), True),
        ((15, 21, 9, 9), False),
        ((14, 99, 0, 0), False),
    ],
)
def test_version_minima(version: tuple[int, int, int, int], ok: bool) -> None:
    verdict, _ = _run(SysmonConfig(), version=version)
    assert verdict.trusted is ok
    if not ok:
        assert any(r.startswith(REASON_TOO_OLD) for r in verdict.reasons)


def test_version_ilegible_es_no_confiable() -> None:
    verdict, _ = _run(SysmonConfig(), version=KeyError("FileVersionMS"))
    assert not verdict.trusted and REASON_VERSION_UNREADABLE in verdict.reasons and verdict.version is None


def test_directorio_inseguro_es_no_confiable() -> None:
    verdict, _ = _run(SysmonConfig(), chain_error=InsecurePathError("escribible por Usuarios"))
    assert not verdict.trusted and any(r.startswith(REASON_DIRECTORY) for r in verdict.reasons)


@pytest.mark.parametrize("error", [OSError("enlace"), ValueError("demasiado grande")])
def test_fallo_al_verificar_el_binario_falla_cerrado(error: Exception) -> None:
    verdict, _ = _run(SysmonConfig(allowed_sha256=(SHA,)), verify_error=error)
    assert not verdict.trusted
    assert verdict.sha256 is None and any(r.startswith(REASON_UNVERIFIABLE) for r in verdict.reasons)


def test_ruta_final_distinta_del_imagepath_es_no_confiable() -> None:
    verdict, _ = _run(SysmonConfig(), final="\\\\?\\C:\\Windows\\System32\\Sysmon64.exe")
    assert not verdict.trusted and REASON_FINAL_PATH in verdict.reasons


def test_se_acumulan_todos_los_motivos() -> None:
    verdict, _ = _run(
        SysmonConfig(allowed_sha256=(OTHER,)),
        auth=_auth(valid=False),
        version=(1, 0, 0, 0),
        chain_error=InsecurePathError("x"),
    )
    assert len(verdict.reasons) == 4 and not verdict.trusted


@pytest.mark.parametrize(
    "strings,ok",
    [
        (GOOD_STRINGS, True),
        ({**GOOD_STRINGS, "OriginalFilename": "Sysmon64.exe"}, True),
        ({**GOOD_STRINGS, "OriginalFilename": "sysmon64a.EXE"}, True),
        ({**GOOD_STRINGS, "OriginalFilename": "evil.exe"}, False),
        ({**GOOD_STRINGS, "ProductName": "Sysmon"}, False),
        ({**GOOD_STRINGS, "CompanyName": "Acme"}, False),
        ({}, False),
        (KeyError("x"), False),
    ],
)
def test_identidad_por_vs_versioninfo(strings: Any, ok: bool) -> None:
    verdict, _ = _run(SysmonConfig(), strings=strings)
    assert verdict.trusted is ok
    assert (REASON_IDENTITY in verdict.reasons) is (not ok)


def test_firmante_microsoft_windows_publisher_solo_vale_para_sysmon() -> None:
    verdict, _ = _run(SysmonConfig(), auth=_auth(subject="Microsoft Windows Publisher"))
    assert verdict.trusted and verdict.signer == "Microsoft Windows Publisher"
    verdict, _ = _run(SysmonConfig(), auth=_auth(subject="Otra Corporacion"))
    assert not verdict.trusted


def test_controlador_firmado_por_whql_es_de_confianza_y_se_informa() -> None:
    auth = _auth(subject="Microsoft Windows Hardware Compatibility Publisher")
    verdict, calls = _run(SysmonConfig(), driver_auth=auth)
    assert verdict.trusted and verdict.driver_sha256 == "EF" * 32
    assert verdict.driver_signer == "Microsoft Windows Hardware Compatibility Publisher"
    assert calls["driver"][0] == DRIVER and calls["chain"]


@pytest.mark.parametrize(
    "kwargs",
    [
        {"driver_auth": _auth(valid=False)},
        {"driver_auth": _auth(microsoft=False)},
        {"driver_auth": _auth(subject="Otra Corporacion")},
        {"driver_error": OSError("no existe")},
        {"install": SysmonInstall("Sysmon64", PATH, True, "running", "running", None, "ruta no aceptable")},
    ],
)
def test_controlador_no_confiable_hace_no_confiable_a_sysmon(kwargs: dict[str, Any]) -> None:
    verdict, _ = _run(SysmonConfig(), **kwargs)
    assert not verdict.trusted and any(r.startswith(REASON_DRIVER) for r in verdict.reasons)


HWCP = _auth(subject="Microsoft Windows Hardware Compatibility Publisher")


@pytest.mark.parametrize(
    "kwargs",
    [
        # controlador de otro fabricante con firma WHQL: la firma sola no basta
        {"driver_strings": {"OriginalFilename": "evil.sys", "ProductName": "Evil Driver", "CompanyName": "Evil Inc"}},
        {"driver_strings": {"OriginalFilename": "Sysmondrv.sys", "ProductName": "Evil", "CompanyName": "Sysinternals"}},
        {"driver_strings": {"OriginalFilename": "Sysmondrv.sys", "ProductName": "Sysinternals Sysmon", "CompanyName": "Evil"}},
        {"driver_strings": {"OriginalFilename": "Sysmon64.exe", "ProductName": "Sysinternals Sysmon", "CompanyName": "Sysinternals"}},
        {"driver_strings": {}},
        {"driver_strings": KeyError("x")},
        {"driver_version": (15, 21, 0, 0)},
        {"driver_version": KeyError("FileVersionMS")},
    ],
)
def test_controlador_con_firma_whql_pero_identidad_ajena_es_no_confiable(kwargs: dict[str, Any]) -> None:
    verdict, _ = _run(SysmonConfig(), driver_auth=HWCP, **kwargs)
    assert not verdict.trusted and any(r.startswith(REASON_DRIVER) for r in verdict.reasons)


@pytest.mark.parametrize("original", ["Sysmondrv.sys", "SYSMONDRV.SYS", ""])
def test_controlador_sysmon_legitimo_acepta_nombre_original_sin_mayusculas_o_ausente(original: str) -> None:
    strings = {**DRIVER_STRINGS, "OriginalFilename": original}
    verdict, _ = _run(SysmonConfig(), driver_auth=HWCP, driver_strings=strings, driver_version=(15, 22, 0, 0))
    assert verdict.trusted, verdict.reasons


def test_sin_controlador_no_se_verifica_su_binario() -> None:
    install = SysmonInstall("Sysmon64", PATH, False, "running", None)
    verdict, calls = _run(SysmonConfig(), install=install)
    assert verdict.trusted and "driver" not in calls and verdict.driver_sha256 is None


def test_format_version() -> None:
    assert format_version((15, 22, 0, 0)) == "15.22.0.0"
    assert format_version(None) == "desconocida"
