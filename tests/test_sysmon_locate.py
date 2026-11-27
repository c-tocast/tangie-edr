"""Pruebas de tangie.sysmon.locate (ImagePath estricto y consulta del SCM con dobles)."""

from __future__ import annotations

from typing import Any

import pytest
import pywintypes

from tangie.sysmon.locate import (
    ImagePathError,
    InvalidImagePathError,
    LocateError,
    SysmonInstall,
    locate_sysmon,
    parse_image_path,
    query_driver_state,
)

WIN = "C:\\WINDOWS"


@pytest.mark.parametrize(
    "raw,esperado",
    [
        ("C:\\Windows\\Sysmon64.exe", "C:\\Windows\\Sysmon64.exe"),  # sin comillas, sin espacios
        ('"C:\\Windows\\Sysmon64.exe"', "C:\\Windows\\Sysmon64.exe"),
        ('"C:\\Windows\\Sub Dir\\Sysmon64.exe"', "C:\\Windows\\Sub Dir\\Sysmon64.exe"),  # comillas con espacios
        ("\\SystemRoot\\Sysmon64.exe", "C:\\WINDOWS\\Sysmon64.exe"),
        ("\\systemroot\\Sysmon64.exe", "C:\\WINDOWS\\Sysmon64.exe"),
        ("%SystemRoot%\\Sysmon64.exe", "C:\\WINDOWS\\Sysmon64.exe"),
        ("%systemroot%\\System32\\x.exe", "C:\\WINDOWS\\System32\\x.exe"),
        ("\\??\\C:\\WINDOWS\\Sysmon64.exe", "C:\\WINDOWS\\Sysmon64.exe"),
        ('"%SystemRoot%\\Sysmon64.exe"', "C:\\WINDOWS\\Sysmon64.exe"),
        ("c:\\windows\\sysmon64.exe", "c:\\windows\\sysmon64.exe"),  # mayúsculas/minúsculas del directorio
    ],
)
def test_parse_image_path_acepta(raw: str, esperado: str) -> None:
    assert parse_image_path(raw, WIN) == esperado


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "C:\\Program Files\\Sysmon\\Sysmon64.exe",  # sin comillas con espacios
        "C:\\Windows\\Sysmon64.exe /arg",  # argumentos sin comillas
        '"C:\\Windows\\Sysmon64.exe" -x',  # argumentos tras comillas
        '"C:\\Windows\\Sysmon64.exe',  # comillas sin cerrar
        '""',
        "C:\\Temp\\Sysmon64.exe",  # fuera del directorio de Windows
        "C:\\WindowsEvil\\Sysmon64.exe",  # prefijo textual que no es hijo
        "C:\\Windows",  # el propio directorio
        "C:\\Windows\\..\\Temp\\x.exe",
        "C:\\Windows\\.\\x.exe",
        "C:\\Windows\\\\x.exe",
        "D:\\Windows\\Sysmon64.exe",
        "\\\\server\\share\\Sysmon64.exe",
        "\\\\?\\C:\\Windows\\Sysmon64.exe",
        "Sysmon64.exe",
        "SysmonDrv.sys",
        "%ProgramFiles%\\x.exe",
        "%SystemRoot%\\%COMSPEC%.exe",
        "C:\\Windows\\x.exe:stream",
        "C:\\Windows\\x.exe.",
        "C:\\Windows\\SYSMON~1.EXE",
        "C:\\Windows\\Sysmon64.exe\x00",
        "C:\\Windows\\a|b.exe",
        "C:\\Windows\\" + "a" * 1100,
        "\\??\\UNC\\srv\\share\\x.exe",
        "\\SystemRoot\\..\\x.exe",
    ],
)
def test_parse_image_path_rechaza(raw: str) -> None:
    with pytest.raises(ImagePathError):
        parse_image_path(raw, WIN)


def test_parse_image_path_no_usa_variables_de_entorno(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SystemRoot", "C:\\Evil")
    monkeypatch.setenv("windir", "C:\\Evil")
    assert parse_image_path("%SystemRoot%\\Sysmon64.exe", WIN) == "C:\\WINDOWS\\Sysmon64.exe"


# --- SCM con dobles -------------------------------------------------------------------


def _err(code: int) -> pywintypes.error:
    return pywintypes.error(code, "OpenService", "error simulado")


class FakeSvc:
    SC_MANAGER_CONNECT = 1
    SERVICE_QUERY_CONFIG = 1
    SERVICE_QUERY_STATUS = 4

    def __init__(
        self,
        services: dict[str, tuple[str, int]],
        *,
        deny: frozenset[str] = frozenset(),
        scm_error: int | None = None,
    ) -> None:
        self.services = services
        self.deny = deny
        self.scm_error = scm_error
        self.open_handles: set[int] = set()
        self._next = 1
        self._names: dict[int, str] = {}

    def OpenSCManager(self, machine: Any, db: Any, access: int) -> int:
        if self.scm_error is not None:
            raise _err(self.scm_error)
        return self._new("<scm>")

    def _new(self, name: str) -> int:
        handle = self._next
        self._next += 1
        self.open_handles.add(handle)
        self._names[handle] = name
        return handle

    def OpenService(self, scm: int, name: str, access: int) -> int:
        if name in self.deny:
            raise _err(5)
        if name not in self.services:
            raise _err(1060)
        return self._new(name)

    def QueryServiceConfig(self, handle: int) -> tuple[Any, ...]:
        path, _ = self.services[self._names[handle]]
        return (16, 2, 1, path, "", 0, None, "LocalSystem", "Sysmon")

    def QueryServiceStatus(self, handle: int) -> tuple[int, ...]:
        _, state = self.services[self._names[handle]]
        return (16, state, 0, 0, 0, 0, 0)

    def CloseServiceHandle(self, handle: int) -> None:
        self.open_handles.discard(handle)


def _locate(svc: FakeSvc) -> SysmonInstall | None:
    return locate_sysmon(svc=svc, windir=lambda: WIN, system_dir=lambda: WIN + "\\system32")


def test_locate_servicio_y_controlador() -> None:
    svc = FakeSvc({"Sysmon64": ("C:\\WINDOWS\\Sysmon64.exe", 4), "SysmonDrv": ("SysmonDrv.sys", 4)})
    install = _locate(svc)
    assert install == SysmonInstall(
        "Sysmon64", "C:\\WINDOWS\\Sysmon64.exe", True, "running", "running",
        driver_path="C:\\WINDOWS\\system32\\drivers\\SysmonDrv.sys",
    )  # fmt: skip
    assert svc.open_handles == set()


@pytest.mark.parametrize(
    "raw,esperado",
    [
        ("SysmonDrv.sys", "C:\\WINDOWS\\system32\\drivers\\SysmonDrv.sys"),
        ("\\SystemRoot\\SysmonDrv.sys", "C:\\WINDOWS\\SysmonDrv.sys"),
        ("\\SystemRoot\\System32\\drivers\\x.sys", "C:\\WINDOWS\\System32\\drivers\\x.sys"),
        ("system32\\drivers\\x.sys", None),
        ("System32\\drivers\\x.sys", None),  # forma relativa con carpeta: falla cerrado
        ("drivers\\x.sys", None),
        ("C:\\Temp\\x.sys", None),
        ("..", None),
        ("a b.sys", None),
    ],
)
def test_resolve_driver_path(raw: str, esperado: str | None) -> None:
    from tangie.sysmon.locate import resolve_driver_path

    if esperado is None:
        with pytest.raises(ImagePathError):
            resolve_driver_path(raw, WIN, WIN + "\\system32")
    else:
        assert resolve_driver_path(raw, WIN, WIN + "\\system32") == esperado


def test_locate_controlador_con_imagepath_inaceptable_se_anota() -> None:
    svc = FakeSvc({"Sysmon64": ("C:\\WINDOWS\\Sysmon64.exe", 4), "SysmonDrv": ("C:\\Temp\\evil.sys", 4)})
    install = _locate(svc)
    assert install is not None and install.driver_present
    assert install.driver_path is None and "fuera del directorio de Windows" in install.driver_path_error


def test_locate_prefiere_sysmon64_y_cae_a_sysmon() -> None:
    svc = FakeSvc({"Sysmon": ("C:\\WINDOWS\\Sysmon.exe", 1)})
    install = _locate(svc)
    assert install is not None
    assert (install.service_name, install.service_state, install.driver_present) == (
        "Sysmon", "stopped", False,
    )  # fmt: skip
    assert install.driver_state is None
    assert svc.open_handles == set()


def test_locate_ninguno_devuelve_none() -> None:
    svc = FakeSvc({"SysmonDrv": ("x", 4)})
    assert _locate(svc) is None
    assert svc.open_handles == set()


def test_locate_estados_desconocidos() -> None:
    svc = FakeSvc({"Sysmon64": ("C:\\WINDOWS\\Sysmon64.exe", 99)})
    install = _locate(svc)
    assert install is not None and install.service_state == "unknown"


@pytest.mark.parametrize("raw", ["C:\\Temp\\Sysmon64.exe", "C:\\Program Files\\S\\Sysmon64.exe", "x.exe"])
def test_locate_imagepath_invalido_lanza_invalidimagepatherror(raw: str) -> None:
    svc = FakeSvc({"Sysmon64": (raw, 4)})
    with pytest.raises(InvalidImagePathError) as info:
        _locate(svc)
    assert info.value.service_name == "Sysmon64"
    assert svc.open_handles == set()


def test_locate_acceso_denegado_es_locateerror_no_none() -> None:
    svc = FakeSvc({"Sysmon64": ("C:\\WINDOWS\\Sysmon64.exe", 4)}, deny=frozenset({"Sysmon64"}))
    with pytest.raises(LocateError):
        _locate(svc)
    assert svc.open_handles == set()


def test_locate_scm_inaccesible() -> None:
    with pytest.raises(LocateError):
        _locate(FakeSvc({}, scm_error=5))


def test_query_service_state() -> None:
    from tangie.sysmon.locate import query_service_state

    svc = FakeSvc({"Sysmon64": ("C:\\WINDOWS\\Sysmon64.exe", 1)})
    assert query_service_state("Sysmon64", svc=svc) == "stopped"
    assert query_service_state("Otro", svc=svc) is None
    assert svc.open_handles == set()
    with pytest.raises(LocateError):
        query_service_state("Sysmon64", svc=FakeSvc({}, scm_error=5))


def test_query_driver_state() -> None:
    svc = FakeSvc({"SysmonDrv": ("SysmonDrv.sys", 1)})
    assert query_driver_state(svc=svc) == "stopped"
    assert query_driver_state(svc=FakeSvc({})) is None
    assert svc.open_handles == set()
