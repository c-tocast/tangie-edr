"""Comprobación del registro del proveedor ETW de Sysmon (solo lectura).

El Visor de eventos y el renderizado resuelven los mensajes de ``Microsoft-Windows-Sysmon``
con los archivos indicados en ``HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WINEVT\\
Publishers\\{5770385F-...}`` (``ResourceFileName`` / ``MessageFileName``). Si un atacante con
privilegios los redirige a otra DLL, esa DLL se carga en los procesos que leen el registro
de eventos. Aquí se exige que ambos apunten al binario de Sysmon ya verificado.

Solo se resuelven ``%SystemRoot%`` y ``%windir%`` (con ``winpaths.windows_dir()``); cualquier
otra variable se considera un valor distinto del esperado.
"""

from __future__ import annotations

import ntpath
import re
from dataclasses import dataclass
from typing import Callable, Final

from tangie.common import winpaths
from tangie.sysmon import SYSMON_PROVIDER_GUID
from tangie.sysmon.registry import RegistryError, RegistryReader, Win32Registry

PUBLISHER_KEY: Final = (
    "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WINEVT\\Publishers\\" + SYSMON_PROVIDER_GUID
)
MAX_VALUE_BYTES: Final = 4096
PUBLISHER_TAMPER_DETAIL: Final = "registro del proveedor ETW de Sysmon alterado"
_VAR_RE: Final = re.compile(r"^%(?:systemroot|windir)%", re.IGNORECASE)


@dataclass(frozen=True)
class PublisherInfo:
    resource_file: str | None
    message_file: str | None


def read_publisher(*, reg: RegistryReader | None = None) -> PublisherInfo | None:
    """Archivos registrados para el proveedor; ``None`` si la clave no existe.

    ``RegistryError`` si no se pudo leer.
    """
    reader = reg if reg is not None else Win32Registry()
    values: dict[str, str | None] = {}
    for name in ("ResourceFileName", "MessageFileName"):
        value = reader.read_value(PUBLISHER_KEY, name, MAX_VALUE_BYTES)
        values[name] = None if value is None else value.as_text()
    if all(v is None for v in values.values()):
        return None  # clave ausente o sin valores: ambos casos son "no registrado"
    return PublisherInfo(values["ResourceFileName"], values["MessageFileName"])


def _resolve(text: str, windir: str) -> str | None:
    expanded = _VAR_RE.sub(lambda _m: windir.rstrip("\\"), text.strip(), count=1)
    if "%" in expanded or not expanded:
        return None
    return ntpath.normcase(ntpath.normpath(expanded))


def publisher_mismatch(
    expected_binary: str,
    *,
    reg: RegistryReader | None = None,
    windir: Callable[[], str] = winpaths.windows_dir,
) -> str | None:
    """``None`` si el registro del proveedor es el esperado; si no, texto con lo encontrado.

    ``RegistryError`` si no se pudo leer (el llamador lo trata como degradación).
    """
    info = read_publisher(reg=reg)
    if info is None:
        return "sin registro del proveedor"
    root = windir()
    want = ntpath.normcase(ntpath.normpath(expected_binary))
    problems: list[str] = []
    for label, value in (("ResourceFileName", info.resource_file), ("MessageFileName", info.message_file)):
        if value is None:
            problems.append(f"{label} ausente")
        elif _resolve(value, root) != want:
            problems.append(f"{label}={value[:200]}")
    return "; ".join(problems) if problems else None


__all__ = [
    "PUBLISHER_KEY",
    "PUBLISHER_TAMPER_DETAIL",
    "PublisherInfo",
    "RegistryError",
    "publisher_mismatch",
    "read_publisher",
]
