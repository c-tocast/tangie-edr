"""Endurecimiento del proceso y comprobaciones de confianza del entorno de ejecución (H1g).

``harden_process`` se llama PRIMERO (antes de importar nada que cargue DLL de pywin32): fija la
búsqueda de DLL a System32, el directorio de la aplicación y los directorios añadidos con
``AddDllDirectory``; así un ``.dll`` plantado en el directorio actual o en ``PATH`` no se carga.
Por eso este módulo NO importa pywin32 al cargarse (las comprobaciones que lo necesitan lo importan
dentro de la función).

``assert_trusted_runtime`` decide si este proceso puede ejecutarse como el servicio:

* Como servicio del SCM (``hosted_by_scm``) DEBE ser una instalación congelada: el ejecutable y todo
  lo que carga (``sys.path`` y el ``__file__`` de cada módulo) tiene que estar dentro de
  ``install_dir``, que a su vez debe superar ``acl.verify_secure_chain`` desde Program Files (solo
  SYSTEM, Administradores o TrustedInstaller pueden escribir en la cadena). Un Python de desarrollo
  como servicio (LocalSystem ejecutando código de un directorio escribible por el usuario) sería una
  elevación de privilegios.
* En modo de depuración sin congelar (``debug``) no se exige nada de esto, pero se muestra y se
  registra un aviso destacado y se exige un terminal elevado.

Un atacante administrador siempre puede sustituir el ejecutable; esto es evidencia y reducción de
superficie frente a código sin privilegios, no prevención frente a un administrador.
"""

from __future__ import annotations

import ctypes
import logging
import os
import sys
from ctypes import wintypes
from dataclasses import dataclass
from typing import Any, Callable, Final, Iterable

from tangie.common import winpaths

log = logging.getLogger("tangie.service.runtime")

LOAD_LIBRARY_SEARCH_APPLICATION_DIR: Final = 0x00000200
LOAD_LIBRARY_SEARCH_USER_DIRS: Final = 0x00000400
LOAD_LIBRARY_SEARCH_SYSTEM32: Final = 0x00000800
DEFAULT_DLL_FLAGS: Final = (
    LOAD_LIBRARY_SEARCH_SYSTEM32 | LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_USER_DIRS
)
INTERNAL_DIR_NAME: Final = "_internal"
MAX_REPORTED: Final = 5
MAX_VERIFIED_PATHS: Final = 20000

DEV_WARNING: Final = (
    "AVISO: modo de DESARROLLO (depuración). Tangie se ejecuta desde un intérprete de Python y un árbol de "
    "código sin proteger; este modo NO es un servicio de producción y no ofrece las comprobaciones de "
    "confianza de la instalación. Úsalo solo para probar en un terminal elevado."
)


class HardeningError(RuntimeError):
    """No se pudo endurecer la búsqueda de DLL del proceso."""


class UntrustedRuntimeError(RuntimeError):
    """El entorno de ejecución no es de confianza: el servicio se niega a arrancar."""


@dataclass(frozen=True)
class RuntimeReport:
    """Resultado de ``assert_trusted_runtime``."""

    mode: str  # "servicio", "congelado" o "desarrollo"
    frozen: bool
    warnings: tuple[str, ...] = ()


def _is_frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


def harden_process(
    *, frozen: bool | None = None, install_dir: str | None = None, kernel32: Any = None
) -> int:
    """Restringe la búsqueda de DLL del proceso. Devuelve las banderas aplicadas.

    ``SetDefaultDllDirectories(SYSTEM32 | APPLICATION_DIR | USER_DIRS)``, ``SetDllDirectoryW("")``
    (quita el directorio actual de la búsqueda clásica) y, si está congelado,
    ``AddDllDirectory(<install>\\_internal)``. Cualquier fallo es un error (el servicio no arranca).
    """
    k = kernel32 if kernel32 is not None else winpaths.load_system_dll("kernel32")
    is_frozen = _is_frozen() if frozen is None else frozen

    k.SetDefaultDllDirectories.argtypes = [wintypes.DWORD]
    k.SetDefaultDllDirectories.restype = wintypes.BOOL
    if not k.SetDefaultDllDirectories(DEFAULT_DLL_FLAGS):
        raise HardeningError(
            f"No se pudo restringir la búsqueda de DLL (error de Windows {ctypes.get_last_error()})."
        )
    k.SetDllDirectoryW.argtypes = [wintypes.LPCWSTR]
    k.SetDllDirectoryW.restype = wintypes.BOOL
    if not k.SetDllDirectoryW(""):
        raise HardeningError(
            f"No se pudo quitar el directorio actual de la búsqueda de DLL (error {ctypes.get_last_error()})."
        )
    if is_frozen:
        base = install_dir if install_dir is not None else os.path.dirname(sys.executable)
        internal = os.path.join(base, INTERNAL_DIR_NAME)
        k.AddDllDirectory.argtypes = [wintypes.LPCWSTR]
        k.AddDllDirectory.restype = ctypes.c_void_p
        if not k.AddDllDirectory(internal):
            raise HardeningError(
                f"No se pudo añadir el directorio de DLL de la instalación (error {ctypes.get_last_error()})."
            )
    return DEFAULT_DLL_FLAGS


def _inside(path: str, root: str) -> bool:
    """¿``path`` (resuelto, sin enlaces) está dentro de ``root`` (o es ``root``)?"""
    if not path:
        return False  # una entrada vacía de sys.path significa "directorio actual"
    try:
        p = os.path.normcase(os.path.realpath(path))
        r = os.path.normcase(os.path.realpath(root))
        return os.path.commonpath([p, r]) == r
    except (ValueError, OSError):
        return False


def _module_files() -> list[str]:
    out: list[str] = []
    for module in list(sys.modules.values()):
        file = getattr(module, "__file__", None)
        if isinstance(file, str) and file and not file.startswith("<"):
            out.append(file)
    return out


def _has_console() -> bool:
    """¿Hay una ventana de consola asociada (``GetConsoleWindow``)?"""
    kernel32 = winpaths.load_system_dll("kernel32")
    kernel32.GetConsoleWindow.restype = ctypes.c_void_p
    return bool(kernel32.GetConsoleWindow())


def _clip(text: str) -> str:
    return text.replace("\r", " ").replace("\n", " ")[:200]


def assert_trusted_runtime(
    paths: Any,
    *,
    hosted_by_scm: bool,
    frozen: bool | None = None,
    verify_chain: Callable[[str, str], None] | None = None,
    program_files: Callable[[], str] | None = None,
    elevated: Callable[[], bool] | None = None,
    sys_path: Iterable[str] | None = None,
    module_files: Iterable[str] | None = None,
    emit: Callable[[str], None] | None = None,
    verify_path: Callable[[str], None] | None = None,
    executable: str | None = None,
    local_system: Callable[[], bool] | None = None,
    has_console: Callable[[], bool] | None = None,
    base_prefix: str | None = None,
) -> RuntimeReport:
    """Rechaza (``UntrustedRuntimeError``) un entorno de ejecución que no sea de confianza.

    Ver el docstring del módulo. Los argumentos opcionales son puntos de inyección para las pruebas.
    """
    is_frozen = _is_frozen() if frozen is None else frozen
    if not is_frozen:
        if hosted_by_scm:
            raise UntrustedRuntimeError(
                "El servicio solo puede ejecutarse desde la instalación congelada de Tangie; "
                "un intérprete de Python no es de confianza como servicio."
            )
        if elevated is None:
            from tangie.common.privileges import is_elevated as elevated  # noqa: PLC0415 - tras harden_process
        if not elevated():
            raise UntrustedRuntimeError(
                "El modo de depuración requiere un terminal elevado (Ejecutar como administrador)."
            )
        # SEC-10: el modo de desarrollo solo es para una persona en un terminal; nunca como SYSTEM
        # (p. ej. un servicio mal configurado) ni sin consola.
        if local_system is None:
            from tangie.common.privileges import is_local_system as local_system  # noqa: PLC0415
        if local_system():
            raise UntrustedRuntimeError("El modo de depuración no puede ejecutarse como LocalSystem.")
        if (has_console if has_console is not None else _has_console)() is False:
            raise UntrustedRuntimeError("El modo de depuración requiere una consola interactiva.")
        warnings = [DEV_WARNING]
        prefix = base_prefix if base_prefix is not None else sys.base_prefix
        try:
            trusted_python = _inside(prefix, (program_files if program_files is not None else winpaths.program_files_dir)())
        except OSError:
            trusted_python = False
        if not trusted_python:
            warnings.append(
                "AVISO: el intérprete de Python no está bajo Program Files: cualquier usuario podría haber "
                "modificado la biblioteca estándar que se ejecuta con privilegios elevados."
            )
        say = emit if emit is not None else (lambda text: print(text, file=sys.stderr))
        for text in warnings:
            log.warning(text)
            say(text)
        return RuntimeReport("desarrollo", False, tuple(warnings))

    # Instalación congelada (servicio o depuración desde la instalación): comprobación completa.
    if verify_chain is None:
        from tangie.common import acl  # noqa: PLC0415 - importa pywin32: debe ir tras harden_process

        verify_chain = acl.verify_secure_chain
    root_fn = program_files if program_files is not None else winpaths.program_files_dir
    install_dir = paths.install_dir
    try:
        verify_chain(install_dir, root_fn())
    except Exception as exc:  # noqa: BLE001 - InsecurePathError, OSError...: se traduce a un rechazo claro
        raise UntrustedRuntimeError(
            f"El directorio de instalación no es seguro o no está bajo Program Files: {_clip(str(exc))}"
        ) from exc
    if not _inside(paths.resources_dir, install_dir):
        raise UntrustedRuntimeError("El directorio de recursos no está dentro del directorio de instalación.")

    offenders: list[str] = []
    entries = list(sys.path if sys_path is None else sys_path)
    files = list(_module_files() if module_files is None else module_files)
    for entry in entries:
        if not _inside(entry, install_dir):
            offenders.append(f"sys.path: {_clip(repr(entry))}")
    for file in files:
        if not _inside(file, install_dir):
            offenders.append(f"módulo: {_clip(file)}")
    # SEC-06: además de la ruta, cada archivo cargado debe tener propietario y ACL seguros (sin
    # escritura para usuarios), con el ejecutable incluido. Sin duplicados y con tope.
    if verify_path is None:
        from tangie.common import acl as _acl  # noqa: PLC0415

        verify_path = _acl.verify_secure_path
    seen: set[str] = set()
    targets: list[str] = []
    for item in [executable if executable is not None else sys.executable, *entries, *files]:
        key = os.path.normcase(os.path.abspath(item)) if item else ""
        if key and key not in seen and os.path.lexists(key):
            seen.add(key)
            targets.append(key)
    if len(targets) > MAX_VERIFIED_PATHS:
        raise UntrustedRuntimeError(f"Demasiados archivos cargados que verificar (más de {MAX_VERIFIED_PATHS}).")
    for target in targets:
        try:
            verify_path(target)
        except Exception as exc:  # noqa: BLE001 - InsecurePathError u OSError: se rechaza con motivo
            offenders.append(f"ACL: {_clip(target)} ({_clip(str(exc))[:80]})")
    if offenders:
        shown = "; ".join(offenders[:MAX_REPORTED])
        extra = f" (y {len(offenders) - MAX_REPORTED} más)" if len(offenders) > MAX_REPORTED else ""
        raise UntrustedRuntimeError(
            f"Hay código cargado desde fuera de la instalación: {shown}{extra}."
        )
    return RuntimeReport("servicio" if hosted_by_scm else "congelado", True)
