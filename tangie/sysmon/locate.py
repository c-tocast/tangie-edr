"""Localización del servicio y del controlador de Sysmon sin variables de entorno.

Se consulta el administrador de control de servicios (SCM) con ``win32service`` y se
interpreta el ``ImagePath`` del servicio de forma ESTRICTA (``parse_image_path``):

* ruta entre comillas, o sin comillas y SIN espacios (nunca se adivina dónde acaba una
  ruta sin comillas con espacios: eso permite la clásica escalada por ruta sin comillas);
* sin argumentos tras la ruta;
* se admiten los prefijos ``\\SystemRoot\\``, ``%SystemRoot%\\`` y ``\\??\\``, resueltos solo
  con ``winpaths.windows_dir()`` (jamás ``expandvars``);
* la ruta resultante debe ser absoluta, canónica y estar dentro del directorio de Windows.

Un ``ImagePath`` que no cumple se notifica con ``InvalidImagePathError``: un servicio de
Sysmon apuntando fuera de Windows (o con una ruta ambigua) es evidencia de manipulación.
"""

from __future__ import annotations

import logging
import ntpath
import re
from dataclasses import dataclass
from typing import Any, Callable, Final

import pywintypes
import win32service

from tangie.common import winpaths
from tangie.sysmon import SYSMON_DRIVER_NAME, SYSMON_SERVICE_NAMES

log = logging.getLogger("tangie.sysmon.locate")

ERROR_SERVICE_DOES_NOT_EXIST: Final = 1060
_MAX_IMAGE_PATH: Final = 1024
_DRIVE_RE: Final = re.compile(r"[A-Za-z]:\\")
_FORBIDDEN_CHARS: Final = frozenset('<>|*?"')
_STATE_NAMES: Final = {
    1: "stopped",
    2: "start_pending",
    3: "stop_pending",
    4: "running",
    5: "continue_pending",
    6: "pause_pending",
    7: "paused",
}


class LocateError(OSError):
    """No se pudo consultar el servicio (no es lo mismo que "no está instalado")."""


class ImagePathError(ValueError):
    """El ``ImagePath`` no cumple la política estricta."""


class InvalidImagePathError(LocateError):
    """El servicio existe pero su ``ImagePath`` no es aceptable."""

    def __init__(self, service_name: str, reason: str) -> None:
        super().__init__(f"ImagePath de {service_name} no válido: {reason}")
        self.service_name = service_name
        self.reason = reason


@dataclass(frozen=True)
class SysmonInstall:
    """Instalación de Sysmon encontrada en el SCM.

    ``service_state`` y ``driver_state`` usan los nombres: ``stopped``, ``start_pending``,
    ``stop_pending``, ``running``, ``continue_pending``, ``pause_pending``, ``paused``
    o ``unknown``. ``driver_state`` es ``None`` si el controlador no existe.
    """

    service_name: str
    binary_path: str
    driver_present: bool
    service_state: str
    driver_state: str | None
    driver_path: str | None = None  # ruta resuelta del controlador (None si no existe o no es aceptable)
    driver_path_error: str = ""  # motivo si el ImagePath del controlador no es aceptable


def resolve_driver_path(raw: str, windir: str, system_dir: str) -> str:
    """Ruta del controlador: nombre simple -> ``System32\\drivers\\<nombre>``; si no, ``parse_image_path``.

    Lanza ``ImagePathError``.
    """
    if (
        isinstance(raw, str)
        and raw
        and not any(c in raw for c in ("\\", "/", ":", '"', "%", " "))
        and raw not in (".", "..")
    ):
        return parse_image_path(system_dir.rstrip("\\") + "\\drivers\\" + raw, windir)
    return parse_image_path(raw, windir)


def parse_image_path(raw: str, windir: str) -> str:
    """Interpreta un ``ImagePath`` de servicio (ver el docstring del módulo).

    Devuelve la ruta absoluta (``C:\\Windows\\Sysmon64.exe``). Lanza ``ImagePathError``.
    """
    if not isinstance(raw, str) or not raw:
        raise ImagePathError("vacío")
    if len(raw) > _MAX_IMAGE_PATH:
        raise ImagePathError("demasiado largo")
    if any(ord(c) < 32 or ord(c) == 127 for c in raw):
        raise ImagePathError("contiene caracteres de control")
    text = raw
    if text.startswith('"'):
        end = text.find('"', 1)
        if end <= 1:
            raise ImagePathError("comillas sin cerrar o ruta vacía")
        if text[end + 1 :]:
            raise ImagePathError("no se admiten argumentos tras la ruta")
        text = text[1:end]
    elif any(c.isspace() for c in text):
        raise ImagePathError("ruta sin comillas con espacios")
    lowered = text.lower()
    if lowered.startswith("\\systemroot\\"):
        text = windir.rstrip("\\") + "\\" + text[len("\\systemroot\\") :]
    elif lowered.startswith("%systemroot%\\"):
        text = windir.rstrip("\\") + "\\" + text[len("%systemroot%\\") :]
    elif text.startswith("\\??\\"):
        text = text[len("\\??\\") :]
    if "%" in text:
        raise ImagePathError("contiene variables o '%' sin resolver")
    if any(c in _FORBIDDEN_CHARS for c in text):  # tras quitar el prefijo "\??\"
        raise ImagePathError("contiene caracteres no permitidos")
    if not _DRIVE_RE.match(text):
        raise ImagePathError("no es una ruta absoluta con letra de unidad")
    parts = text.split("\\")
    for i, part in enumerate(parts):
        if part in ("", ".", ".."):
            raise ImagePathError("ruta no canónica")
        if part[-1] in (".", " ") or "~" in part:
            raise ImagePathError("componente de ruta no permitido")
        if i > 0 and ":" in part:
            raise ImagePathError("flujos de datos alternos no permitidos")
    if len(parts) < 3:
        raise ImagePathError("la ruta no designa un archivo")
    win_n = ntpath.normcase(ntpath.normpath(windir))
    path_n = ntpath.normcase(text)
    try:
        inside = ntpath.commonpath([win_n, path_n]) == win_n
    except ValueError:
        inside = False
    if not inside or path_n == win_n:
        raise ImagePathError("la ruta está fuera del directorio de Windows")
    return text


def _state_name(code: int) -> str:
    return _STATE_NAMES.get(int(code), "unknown")


def _open_service(svc: Any, scm: Any, name: str, access: int) -> Any | None:
    """Abre el servicio; ``None`` si no existe. Otros errores -> ``LocateError``."""
    try:
        return svc.OpenService(scm, name, access)
    except pywintypes.error as exc:
        if exc.winerror == ERROR_SERVICE_DOES_NOT_EXIST:
            return None
        raise LocateError(f"No se pudo abrir el servicio {name}: {exc.strerror}") from exc


def _close(svc: Any, handle: Any) -> None:
    try:
        svc.CloseServiceHandle(handle)
    except pywintypes.error:
        log.debug("No se pudo cerrar un identificador de servicio.", exc_info=True)


def _service_state(svc: Any, handle: Any, name: str) -> str:
    try:
        return _state_name(svc.QueryServiceStatus(handle)[1])
    except (pywintypes.error, IndexError, TypeError) as exc:
        raise LocateError(f"No se pudo consultar el estado de {name}.") from exc


def query_driver_state(
    *, svc: Any = win32service, driver_name: str = SYSMON_DRIVER_NAME
) -> str | None:
    """Estado del controlador de Sysmon (``None`` si no existe)."""
    try:
        scm = svc.OpenSCManager(None, None, svc.SC_MANAGER_CONNECT)
    except pywintypes.error as exc:
        raise LocateError(f"No se pudo abrir el administrador de servicios: {exc.strerror}") from exc
    try:
        handle = _open_service(svc, scm, driver_name, svc.SERVICE_QUERY_STATUS)
        if handle is None:
            return None
        try:
            return _service_state(svc, handle, driver_name)
        finally:
            _close(svc, handle)
    finally:
        _close(svc, scm)


def query_service_state(name: str, *, svc: Any = win32service) -> str | None:
    """Estado de un servicio (consulta barata, solo ``QueryServiceStatus``); ``None`` si no existe."""
    try:
        scm = svc.OpenSCManager(None, None, svc.SC_MANAGER_CONNECT)
    except pywintypes.error as exc:
        raise LocateError(f"No se pudo abrir el administrador de servicios: {exc.strerror}") from exc
    try:
        handle = _open_service(svc, scm, name, svc.SERVICE_QUERY_STATUS)
        if handle is None:
            return None
        try:
            return _service_state(svc, handle, name)
        finally:
            _close(svc, handle)
    finally:
        _close(svc, scm)


def locate_sysmon(
    *,
    svc: Any = win32service,
    windir: Callable[[], str] = winpaths.windows_dir,
    system_dir: Callable[[], str] = winpaths.system_dir,
    service_names: tuple[str, ...] = SYSMON_SERVICE_NAMES,
    driver_name: str = SYSMON_DRIVER_NAME,
) -> SysmonInstall | None:
    """Busca el servicio de Sysmon y su controlador.

    ``None`` si ningún servicio de Sysmon existe. ``LocateError`` si no se pudo consultar
    el SCM, e ``InvalidImagePathError`` si el servicio existe con un ``ImagePath`` no válido.
    """
    try:
        scm = svc.OpenSCManager(None, None, svc.SC_MANAGER_CONNECT)
    except pywintypes.error as exc:
        raise LocateError(f"No se pudo abrir el administrador de servicios: {exc.strerror}") from exc
    try:
        access = svc.SERVICE_QUERY_CONFIG | svc.SERVICE_QUERY_STATUS
        for name in service_names:
            handle = _open_service(svc, scm, name, access)
            if handle is None:
                continue
            try:
                try:
                    config = svc.QueryServiceConfig(handle)
                    raw_path = config[3]
                except (pywintypes.error, IndexError, TypeError) as exc:
                    raise LocateError(f"No se pudo leer la configuración de {name}.") from exc
                state = _service_state(svc, handle, name)
            finally:
                _close(svc, handle)
            try:
                path = parse_image_path(raw_path, windir())
            except ImagePathError as exc:
                raise InvalidImagePathError(name, str(exc)) from exc
            driver_state, driver_raw = _driver_info(svc, scm, driver_name)
            driver_path: str | None = None
            driver_error = ""
            if driver_state is not None:
                try:
                    driver_path = resolve_driver_path(driver_raw, windir(), system_dir())
                except ImagePathError as exc:
                    driver_error = str(exc)
            return SysmonInstall(
                service_name=name,
                binary_path=path,
                driver_present=driver_state is not None,
                service_state=state,
                driver_state=driver_state,
                driver_path=driver_path,
                driver_path_error=driver_error,
            )
        return None
    finally:
        _close(svc, scm)


def _driver_info(svc: Any, scm: Any, driver_name: str) -> tuple[str | None, str]:
    """(estado, ImagePath en bruto) del controlador; (None, "") si no existe."""
    handle = _open_service(svc, scm, driver_name, svc.SERVICE_QUERY_STATUS | svc.SERVICE_QUERY_CONFIG)
    if handle is None:
        return None, ""
    try:
        state = _service_state(svc, handle, driver_name)
        try:
            raw = str(svc.QueryServiceConfig(handle)[3])
        except (pywintypes.error, IndexError, TypeError):
            raw = ""
        return state, raw
    finally:
        _close(svc, handle)
