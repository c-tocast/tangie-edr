"""Lectura de valores del registro de HKLM con tope de tamaño (solo lectura).

``Win32Registry.read_value`` abre la clave con ``KEY_READ | KEY_WOW64_64KEY`` (vista de 64
bits aunque el intérprete fuera de 32), consulta primero el tamaño con ``RegQueryValueExW``
y rechaza valores mayores que ``max_bytes`` ANTES de leerlos. Nunca escribe en el registro.
"""

from __future__ import annotations

import ctypes
import functools
import logging
from ctypes import wintypes
from dataclasses import dataclass
from typing import Final, Protocol

import pywintypes
import win32api
import win32con

from tangie.common.winpaths import load_system_dll

log = logging.getLogger("tangie.sysmon.registry")

ERROR_SUCCESS: Final = 0
ERROR_FILE_NOT_FOUND: Final = 2
ERROR_PATH_NOT_FOUND: Final = 3
_NOT_FOUND: Final = frozenset({ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND})
REG_SZ: Final = 1
REG_EXPAND_SZ: Final = 2
REG_BINARY: Final = 3
KEY_READ_64: Final = win32con.KEY_READ | win32con.KEY_WOW64_64KEY
KEY_NOTIFY_64: Final = win32con.KEY_NOTIFY | win32con.KEY_WOW64_64KEY


class RegistryError(OSError):
    """No se pudo leer el registro (distinto de "no existe")."""


class RegistryValueTooLarge(RegistryError):
    """El valor supera el tope de tamaño."""


@dataclass(frozen=True)
class RegValue:
    data: bytes
    type: int

    def as_text(self) -> str:
        """Texto de un valor REG_SZ / REG_EXPAND_SZ (UTF-16LE, hasta el primer NUL)."""
        if self.type not in (REG_SZ, REG_EXPAND_SZ):
            raise RegistryError("el valor no es de tipo texto")
        return self.data.decode("utf-16-le", "replace").split("\x00", 1)[0]


class RegistryReader(Protocol):
    def read_value(self, subkey: str, name: str, max_bytes: int) -> RegValue | None:
        """Valor de ``HKLM\\subkey``; ``None`` si la clave o el valor no existen."""
        ...

    def read_values(
        self, subkey: str, max_bytes: int, max_values: int
    ) -> dict[str, RegValue] | None:
        """TODOS los valores de ``HKLM\\subkey`` (nombre -> valor); ``None`` si la clave no existe.

        ``RegistryValueTooLarge`` si algún valor supera ``max_bytes`` o hay más de ``max_values``.
        """
        ...


@functools.cache
def _advapi() -> ctypes.WinDLL:
    dll = load_system_dll("advapi32.dll")
    dll.RegQueryValueExW.argtypes = [
        wintypes.HKEY,
        wintypes.LPCWSTR,
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.DWORD),
    ]
    dll.RegQueryValueExW.restype = ctypes.c_long
    return dll


@functools.cache
def _advapi_info() -> ctypes.WinDLL:
    dll = load_system_dll("advapi32.dll")
    dword_p = ctypes.POINTER(wintypes.DWORD)
    dll.RegQueryInfoKeyW.argtypes = [
        wintypes.HKEY, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
        dword_p, dword_p, dword_p, dword_p, dword_p, dword_p, dword_p, ctypes.c_void_p,
    ]  # fmt: skip
    dll.RegQueryInfoKeyW.restype = ctypes.c_long
    return dll


def _query_key_info(key: object) -> tuple[int, int]:
    """(número de valores, tamaño máximo de los datos de un valor) con ``RegQueryInfoKeyW``."""
    count, max_len = wintypes.DWORD(0), wintypes.DWORD(0)
    unused = wintypes.DWORD(0)
    rc = _advapi_info().RegQueryInfoKeyW(
        wintypes.HKEY(int(key)), None, None, None, None, None, None,
        ctypes.byref(count), ctypes.byref(unused), ctypes.byref(max_len), None, None,
    )  # fmt: skip
    if rc != ERROR_SUCCESS:
        raise RegistryError(f"RegQueryInfoKeyW devolvió el error {rc}.")
    return int(count.value), int(max_len.value)


def _query_size(key: object, name: str) -> tuple[int, int] | None:
    """(tamaño, tipo) del valor o ``None`` si no existe."""
    size = wintypes.DWORD(0)
    kind = wintypes.DWORD(0)
    rc = _advapi().RegQueryValueExW(
        wintypes.HKEY(int(key)), name, None, ctypes.byref(kind), None, ctypes.byref(size)
    )
    if rc in _NOT_FOUND:
        return None
    if rc != ERROR_SUCCESS:
        raise RegistryError(f"RegQueryValueExW devolvió el error {rc}.")
    return int(size.value), int(kind.value)


class Win32Registry:
    """Implementación real de ``RegistryReader`` sobre HKEY_LOCAL_MACHINE."""

    def read_value(self, subkey: str, name: str, max_bytes: int) -> RegValue | None:
        try:
            key = win32api.RegOpenKeyEx(win32con.HKEY_LOCAL_MACHINE, subkey, 0, KEY_READ_64)
        except pywintypes.error as exc:
            if exc.winerror in _NOT_FOUND:
                return None
            raise RegistryError(f"No se pudo abrir la clave: {exc.strerror}") from exc
        try:
            meta = _query_size(key, name)
            if meta is None:
                return None
            size, kind = meta
            if size > max_bytes:
                raise RegistryValueTooLarge(
                    f"El valor del registro ocupa {size} bytes (máximo {max_bytes})."
                )
            try:
                data, kind2 = win32api.RegQueryValueEx(key, name)
            except pywintypes.error as exc:
                if exc.winerror in _NOT_FOUND:
                    return None
                raise RegistryError(f"No se pudo leer el valor: {exc.strerror}") from exc
        finally:
            key.Close()
        raw = _to_bytes(data, kind2)
        if len(raw) > max_bytes:
            raise RegistryValueTooLarge(f"El valor del registro supera {max_bytes} bytes.")
        return RegValue(raw, int(kind2))


    def read_values(
        self, subkey: str, max_bytes: int, max_values: int
    ) -> dict[str, RegValue] | None:
        try:
            key = win32api.RegOpenKeyEx(win32con.HKEY_LOCAL_MACHINE, subkey, 0, KEY_READ_64)
        except pywintypes.error as exc:
            if exc.winerror in _NOT_FOUND:
                return None
            raise RegistryError(f"No se pudo abrir la clave: {exc.strerror}") from exc
        out: dict[str, RegValue] = {}
        try:
            # Se comprueba el tamaño máximo ANTES de enumerar (RegEnumValue lee los datos).
            count, largest = _query_key_info(key)
            if count > max_values:
                raise RegistryValueTooLarge(f"La clave tiene más de {max_values} valores.")
            if largest > max_bytes:
                raise RegistryValueTooLarge(f"Un valor de la clave ocupa {largest} bytes (máximo {max_bytes}).")
            index = 0
            while True:
                try:
                    name, data, kind = win32api.RegEnumValue(key, index)
                except pywintypes.error as exc:
                    if exc.winerror == 259:  # ERROR_NO_MORE_ITEMS
                        break
                    raise RegistryError(f"No se pudo enumerar los valores: {exc.strerror}") from exc
                index += 1
                if index > max_values:
                    raise RegistryValueTooLarge(f"La clave tiene más de {max_values} valores.")
                raw = _to_bytes(data, kind)
                if len(raw) > max_bytes:
                    raise RegistryValueTooLarge(f"El valor {name!r} supera {max_bytes} bytes.")
                out[name] = RegValue(raw, int(kind))
        finally:
            key.Close()
        return out


def _to_bytes(data: object, kind: int) -> bytes:
    """pywin32 devuelve bytes (REG_BINARY), str (REG_SZ) o lista; se unifica a bytes."""
    if isinstance(data, (bytes, bytearray, memoryview)):
        return bytes(data)
    if isinstance(data, str):
        return (data + "\x00").encode("utf-16-le")
    if data is None:
        return b""
    if isinstance(data, bool):
        raise RegistryError("tipo de valor del registro no soportado")
    if isinstance(data, int):
        return data.to_bytes(8 if kind == 11 else 4, "little", signed=False) if data >= 0 else (
            data.to_bytes(8 if kind == 11 else 4, "little", signed=True)
        )
    if isinstance(data, (list, tuple)) and all(isinstance(x, str) for x in data):
        return ("\x00".join(data) + "\x00\x00").encode("utf-16-le")
    raise RegistryError("tipo de valor del registro no soportado")
