"""Resolución de carpetas del sistema exclusivamente mediante APIs Win32.

Nunca se usan variables de entorno, ya que un usuario podría manipularlas
para redirigir rutas usadas por un proceso elevado.
"""

from __future__ import annotations

import ctypes
import os
import struct
import uuid
from ctypes import wintypes

FOLDERID_PROGRAMDATA = "{62AB5D82-FDC1-4DC3-A9DD-070D1D495D97}"
FOLDERID_PROGRAMFILES = "{905e63b6-c1bf-494e-b29c-65b732d3d21a}"
FOLDERID_COMMONSTARTUP = "{82A5EA35-D9CD-47C5-9629-E15D2F714E6E}"

_MAX_PATH_EXT = 32768
# LOAD_LIBRARY_SEARCH_SYSTEM32: solo se busca la DLL en System32.
_LOAD_SEARCH_SYSTEM32 = 0x00000800


def load_system_dll(nombre: str) -> ctypes.WinDLL:
    """Carga una DLL del sistema restringiendo la búsqueda a System32."""
    return ctypes.WinDLL(nombre, use_last_error=True, winmode=_LOAD_SEARCH_SYSTEM32)


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]

    @classmethod
    def from_string(cls, text: str) -> "_GUID":
        return cls.from_buffer_copy(uuid.UUID(text).bytes_le)


def _known_folder(folder_id: str, nombre: str) -> str:
    """Obtiene una carpeta conocida con SHGetKnownFolderPath."""
    shell32 = load_system_dll("shell32")
    ole32 = load_system_dll("ole32")

    func = shell32.SHGetKnownFolderPath
    func.argtypes = [
        ctypes.POINTER(_GUID),
        wintypes.DWORD,
        wintypes.HANDLE,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    func.restype = ctypes.c_long  # HRESULT

    free = ole32.CoTaskMemFree
    free.argtypes = [ctypes.c_void_p]
    free.restype = None

    guid = _GUID.from_string(folder_id)
    ptr = ctypes.c_void_p()
    hr = func(ctypes.byref(guid), 0, None, ctypes.byref(ptr))
    try:
        if hr != 0 or not ptr.value:
            raise OSError(
                f"No se pudo obtener la carpeta del sistema '{nombre}' "
                f"(HRESULT 0x{hr & 0xFFFFFFFF:08X})."
            )
        return ctypes.wstring_at(ptr.value)
    finally:
        if ptr.value:
            free(ptr)


def _dir_api(nombre_api: str, nombre: str) -> str:
    """Invoca GetSystemDirectoryW / GetSystemWindowsDirectoryW."""
    kernel32 = load_system_dll("kernel32")
    func = getattr(kernel32, nombre_api)
    func.argtypes = [wintypes.LPWSTR, wintypes.UINT]
    func.restype = wintypes.UINT

    buf = ctypes.create_unicode_buffer(_MAX_PATH_EXT)
    n = func(buf, _MAX_PATH_EXT)
    if n == 0 or n >= _MAX_PATH_EXT:
        raise OSError(
            f"No se pudo obtener el directorio '{nombre}' "
            f"(error Win32 {ctypes.get_last_error()})."
        )
    return buf.value


def _validated_root_child(ruta: str, nombre: str) -> str:
    """Valida que ``ruta`` sea absoluta, local, en la unidad de Windows y hija de la raíz."""
    unidad = os.path.splitdrive(ruta)[0]
    unidad_win = os.path.splitdrive(windows_dir())[0]
    if (
        not os.path.isabs(ruta)
        or ruta.startswith("\\\\")
        or not unidad
        or unidad.casefold() != unidad_win.casefold()
        or os.path.dirname(ruta.rstrip("\\")) != unidad + "\\"
    ):
        raise OSError(f"La ruta de {nombre} devuelta por el sistema no es fiable: {ruta!r}")
    recortada = ruta.rstrip("\\")
    base = os.path.basename(recortada)
    if (
        base in ("", ".", "..")
        or base[-1] in (".", " ")
        or os.path.normpath(recortada) != recortada
    ):
        raise OSError(f"La ruta de {nombre} devuelta por el sistema no es canónica: {ruta!r}")
    return ruta


def _validated_local_dir(ruta: str, nombre: str) -> str:
    """Valida que ``ruta`` sea absoluta, local, canónica y esté en la unidad de Windows."""
    unidad = os.path.splitdrive(ruta)[0]
    unidad_win = os.path.splitdrive(windows_dir())[0]
    recortada = ruta.rstrip("\\")
    if (
        not os.path.isabs(ruta)
        or ruta.startswith("\\\\")
        or not unidad
        or unidad.casefold() != unidad_win.casefold()
        or os.path.normpath(recortada) != recortada
        or any(parte in ("", ".", "..") or parte[-1] in (".", " ") for parte in recortada.split("\\")[1:])
    ):
        raise OSError(f"La ruta de {nombre} devuelta por el sistema no es fiable: {ruta!r}")
    return recortada


def common_startup_dir() -> str:
    """Devuelve la carpeta Inicio común (``FOLDERID_CommonStartup``) vía Win32, sin variables de entorno."""
    return _validated_local_dir(_known_folder(FOLDERID_COMMONSTARTUP, "Inicio común"), "Inicio común")


def program_data_dir() -> str:
    """Devuelve el directorio ProgramData vía Win32."""
    return _validated_root_child(_known_folder(FOLDERID_PROGRAMDATA, "ProgramData"), "ProgramData")


def program_files_dir() -> str:
    """Devuelve el directorio Program Files vía Win32.

    Solo se admite un proceso de 64 bits: en uno de 32 bits el sistema
    devolvería la carpeta ``Program Files (x86)``.
    """
    if struct.calcsize("P") != 8:
        raise OSError("Se requiere un proceso de 64 bits para resolver Program Files.")
    return _validated_root_child(
        _known_folder(FOLDERID_PROGRAMFILES, "Program Files"), "Program Files"
    )


def system_dir() -> str:
    """Devuelve el directorio System32."""
    return _dir_api("GetSystemDirectoryW", "System32")


def windows_dir() -> str:
    """Devuelve el directorio de Windows."""
    return _dir_api("GetSystemWindowsDirectoryW", "Windows")


def system_executable(name: str) -> str:
    """Devuelve la ruta absoluta de un ejecutable dentro de System32.

    ``name`` debe ser un nombre de archivo simple (sin separadores ni '..').
    """
    if (
        not isinstance(name, str)
        or not name
        or name == "."
        or ".." in name
        or name[-1] in (".", " ")
        or any(c in name for c in ("/", "\\", ":", "\x00"))
    ):
        raise ValueError(f"Nombre de ejecutable no válido: {name!r}")
    ruta = os.path.join(system_dir(), name)
    if not os.path.isfile(ruta):
        raise FileNotFoundError(f"No existe el ejecutable del sistema: {ruta}")
    return ruta
