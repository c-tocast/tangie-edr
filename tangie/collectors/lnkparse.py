"""Analizador MS-SHLLINK (.lnk) en Python puro, acotado y de solo lectura.

Reemplaza a ``IShellLink``/``IPersistFile``: cargar con el shell un archivo controlado por un usuario
dentro de un proceso SYSTEM amplía la superficie de ataque (y puede tocar rutas de red). Aquí solo se
leen bytes ya obtenidos de un handle verificado; cada desplazamiento se comprueba contra los límites y
cualquier incoherencia lanza ``LnkError`` ("LNK no válido"). Nunca se resuelve ni se abre el destino.

Un .lnk puede llevar VARIOS destinos y el shell no usa necesariamente el que se muestra (diferencial
de analizador): la lista de IDs (``LinkTargetIDList``), ``LinkInfo`` (``LocalBasePath`` +
``CommonPathSuffix``, o ``CommonNetworkRelativeLink`` para red) y el bloque
``EnvironmentVariableDataBlock`` (0xA0000001). Se extraen todos; ``ambiguity`` dice si discrepan o si el
único destino es de red, de variables de entorno o solo una lista de IDs (``LNK ambiguo:``).

La lista de IDs no se decodifica entera (sus elementos raíz son CLSID del shell); se analiza su ÚLTIMO
elemento como elemento de archivo (nombre principal y nombre largo del bloque 0xBEEF0004) y su nombre
debe coincidir EXACTAMENTE con el del destino local; si no es un archivo o no se entiende, es ambiguo
(falla en cerrado). Límite documentado: el mismo nombre de archivo en otra carpeta no se detecta.
"""

from __future__ import annotations

import ntpath
import struct
from dataclasses import dataclass, field
from typing import Callable, Final

MAX_LNK_BYTES: Final = 1024 * 1024
_HEADER_SIZE: Final = 0x4C
_LINK_CLSID: Final = bytes.fromhex("0114020000000000c000000000000046")
_HAS_ID_LIST: Final = 0x01
_HAS_LINK_INFO: Final = 0x02
_HAS_NAME: Final = 0x04
_HAS_RELATIVE_PATH: Final = 0x08
_HAS_WORKING_DIR: Final = 0x10
_HAS_ARGUMENTS: Final = 0x20
_HAS_ICON: Final = 0x40
_IS_UNICODE: Final = 0x80
_VOLUME_ID_AND_LOCAL_BASE_PATH: Final = 0x01
_COMMON_NETWORK_RELATIVE_LINK: Final = 0x02
FORCE_NO_LINK_INFO: Final = 0x100
HAS_DARWIN_ID: Final = 0x1000
PREFER_ENVIRONMENT_PATH: Final = 0x02000000
_ENV_BLOCK_SIGNATURE: Final = 0xA0000001
_ENV_BLOCK_SIZE: Final = 0x314
_MAX_TEXT: Final = 4096
_MAX_EXTRA_BLOCKS: Final = 64
_MAX_ID_ITEMS: Final = 256


class LnkError(ValueError):
    """El archivo no es un .lnk coherente."""


@dataclass(frozen=True)
class LnkInfo:
    target: str  # destino preferido para mostrar (local, si no red, si no variable de entorno, si no relativo)
    arguments: str
    working_dir: str = ""
    relative_path: str = ""
    local_path: str = ""  # LocalBasePath + CommonPathSuffix
    network_path: str = ""  # NetName (o DeviceName) + CommonPathSuffix
    env_target: str = ""  # EnvironmentVariableDataBlock (sin expandir)
    idlist_present: bool = False
    idlist_size: int = 0
    idlist_last_file: bytes = field(default=b"", repr=False)  # último elemento de la lista si es de archivo
    flags: int = 0  # LinkFlags de la cabecera

    @property
    def candidates(self) -> tuple[str, ...]:
        out = []
        for label, value in (("local", self.local_path), ("red", self.network_path), ("entorno", self.env_target)):
            if value:
                out.append(f"{label}={value}")
        if self.idlist_present:
            out.append(f"idlist={self.idlist_size} bytes")
        return tuple(out)


class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data = data

    def need(self, offset: int, size: int) -> None:
        if offset < 0 or size < 0 or offset + size > len(self.data):
            raise LnkError("LNK no válido")

    def u16(self, offset: int) -> int:
        self.need(offset, 2)
        return int(struct.unpack_from("<H", self.data, offset)[0])

    def u32(self, offset: int) -> int:
        self.need(offset, 4)
        return int(struct.unpack_from("<I", self.data, offset)[0])


def _cstring(data: bytes, start: int, end: int, *, unicode: bool) -> str:
    """Texto terminado en NUL entre ``start`` y ``end`` (límites validados aquí)."""
    if not 0 <= start <= end <= len(data):
        raise LnkError("LNK no válido")
    chunk = data[start:end]
    if unicode:
        chunk = chunk[: len(chunk) - (len(chunk) % 2)]
        text = chunk.decode("utf-16-le", "replace")
    else:
        text = chunk.decode("cp1252", "replace")
    return text.split("\x00", 1)[0][:_MAX_TEXT]


def _join(base: str, suffix: str) -> str:
    if not suffix:
        return base
    if not base:
        return suffix
    return base.rstrip("\\") + "\\" + suffix.lstrip("\\")


def _idlist(r: _Reader, pos: int) -> tuple[int, bytes]:
    """Recorre la lista de IDs (tamaños u16, terminada en 0) y devuelve (fin, último elemento de archivo)."""
    size = r.u16(pos)
    end = pos + 2 + size
    r.need(pos + 2, size)
    i = pos + 2
    last_file = b""
    for _ in range(_MAX_ID_ITEMS):
        if i + 2 > end:
            raise LnkError("LNK no válido")
        item_size = r.u16(i)
        if item_size == 0:
            break
        if item_size < 3 or i + item_size > end:
            raise LnkError("LNK no válido")
        last_file = r.data[i : i + item_size]
        i += item_size
    else:
        raise LnkError("LNK no válido")
    if last_file and last_file[2] & 0x70 != 0x30:
        last_file = b""  # el último elemento no es de archivo: no verificable
    return end, last_file


def _link_info(r: _Reader, pos: int) -> tuple[int, str, str]:
    data = r.data
    size = r.u32(pos)
    r.need(pos, size)
    if size < 0x1C:
        raise LnkError("LNK no válido")
    header_size = r.u32(pos + 4)
    if header_size < 0x1C or header_size > size:
        raise LnkError("LNK no válido")
    info_flags = r.u32(pos + 8)
    end = pos + size

    def offset_at(rel: int) -> int:
        off = r.u32(pos + rel)
        if off and not 0 < off < size:
            raise LnkError("LNK no válido")
        return off

    suffix_off = offset_at(0x18)
    suffix = _cstring(data, pos + suffix_off, end, unicode=False) if suffix_off else ""
    if header_size >= 0x24:
        usuffix_off = offset_at(0x20)
        if usuffix_off:
            suffix = _cstring(data, pos + usuffix_off, end, unicode=True) or suffix
    local = ""
    if info_flags & _VOLUME_ID_AND_LOCAL_BASE_PATH:
        base_off = offset_at(0x10)
        if not base_off:
            raise LnkError("LNK no válido")
        local = _cstring(data, pos + base_off, end, unicode=False)
        if header_size >= 0x24:
            ubase_off = offset_at(0x1C)
            if ubase_off:
                local = _cstring(data, pos + ubase_off, end, unicode=True) or local
        local = _join(local, suffix)
    network = ""
    if info_flags & _COMMON_NETWORK_RELATIVE_LINK:
        cnrl_off = offset_at(0x14)
        if not cnrl_off:
            raise LnkError("LNK no válido")
        cpos = pos + cnrl_off
        csize = r.u32(cpos)
        if csize < 0x14 or cpos + csize > end:
            raise LnkError("LNK no válido")
        cflags = r.u32(cpos + 4)
        net_off = r.u32(cpos + 8)
        dev_off = r.u32(cpos + 12)
        cend = cpos + csize
        if not 0 < net_off < csize:
            raise LnkError("LNK no válido")
        name = _cstring(data, cpos + net_off, cend, unicode=False)
        if net_off > 0x14:  # existen las variantes Unicode
            unet = r.u32(cpos + 0x14)
            if unet:
                if not 0 < unet < csize:
                    raise LnkError("LNK no válido")
                name = _cstring(data, cpos + unet, cend, unicode=True) or name
        if not name and cflags & 1 and dev_off:
            if not 0 < dev_off < csize:
                raise LnkError("LNK no válido")
            name = _cstring(data, cpos + dev_off, cend, unicode=False)
        network = _join(name, suffix) if name else ""
    return end, local, network


def _extra_data(r: _Reader, pos: int) -> str:
    """Bloques ExtraData: solo interesa ``EnvironmentVariableDataBlock``. Bloques truncados -> LnkError."""
    env = ""
    for _ in range(_MAX_EXTRA_BLOCKS):
        if pos + 4 > len(r.data):
            return env  # sin bloque terminal: se tolera el final del archivo
        size = r.u32(pos)
        if size < 4:
            return env  # TerminalBlock
        if size < 8:
            raise LnkError("LNK no válido")
        r.need(pos, size)
        signature = r.u32(pos + 4)
        if signature == _ENV_BLOCK_SIGNATURE:
            if size != _ENV_BLOCK_SIZE:
                raise LnkError("LNK no válido")
            ansi = _cstring(r.data, pos + 8, pos + 8 + 260, unicode=False)
            uni = _cstring(r.data, pos + 268, pos + 268 + 520, unicode=True)
            env = uni or ansi
        pos += size
    raise LnkError("LNK no válido")


def parse_lnk(data: bytes) -> LnkInfo:
    """Extrae destinos y argumentos de un .lnk. ``LnkError`` ante cualquier incoherencia o exceso de tamaño."""
    if not isinstance(data, (bytes, bytearray)) or len(data) > MAX_LNK_BYTES or len(data) < _HEADER_SIZE:
        raise LnkError("LNK no válido")
    data = bytes(data)
    r = _Reader(data)
    if r.u32(0) != _HEADER_SIZE or data[4:20] != _LINK_CLSID:
        raise LnkError("LNK no válido")
    flags = r.u32(0x14)
    pos = _HEADER_SIZE
    idlist_size = 0
    last_file = b""
    if flags & _HAS_ID_LIST:
        idlist_size = r.u16(pos)
        pos, last_file = _idlist(r, pos)
    local = network = ""
    if flags & _HAS_LINK_INFO:
        pos, local, network = _link_info(r, pos)
    unicode = bool(flags & _IS_UNICODE)
    strings: dict[int, str] = {}
    for flag in (_HAS_NAME, _HAS_RELATIVE_PATH, _HAS_WORKING_DIR, _HAS_ARGUMENTS, _HAS_ICON):
        if not flags & flag:
            continue
        count = r.u16(pos)
        nbytes = count * (2 if unicode else 1)
        r.need(pos + 2, nbytes)
        raw = data[pos + 2 : pos + 2 + nbytes]
        strings[flag] = (raw.decode("utf-16-le", "replace") if unicode else raw.decode("cp1252", "replace"))[:_MAX_TEXT]
        pos += 2 + nbytes
    env = _extra_data(r, pos)
    relative = strings.get(_HAS_RELATIVE_PATH, "")
    return LnkInfo(
        target=local or network or env or relative,
        arguments=strings.get(_HAS_ARGUMENTS, ""),
        working_dir=strings.get(_HAS_WORKING_DIR, ""),
        relative_path=relative,
        local_path=local,
        network_path=network,
        env_target=env,
        idlist_present=bool(flags & _HAS_ID_LIST),
        idlist_size=idlist_size,
        idlist_last_file=last_file,
        flags=flags,
    )


_BEEF0004: Final = 0xBEEF0004
_UNICODE_PRIMARY: Final = 0x04


def _utf16z(data: bytes, start: int, end: int) -> str | None:
    """Cadena UTF-16LE terminada en NUL entre ``start`` y ``end``; ``None`` si no termina dentro."""
    for pos in range(start, end - 1, 2):
        if data[pos] == 0 and data[pos + 1] == 0:
            return data[start:pos].decode("utf-16-le", "replace")
    return None


def file_item_names(item: bytes) -> tuple[str, str] | None:
    """(nombre principal, nombre largo) de un elemento de archivo de la lista de IDs; ``None`` si no se entiende.

    Estructura: tamaño u16, tipo, desconocido, tamaño de archivo u32, fecha u32, atributos u16, nombre principal
    (ASCII, o UTF-16 si el tipo lleva 0x04) terminado en NUL; bloques de extensión; los 2 últimos bytes son el
    desplazamiento del primero. El bloque 0xBEEF0004 lleva el nombre largo en un desplazamiento que depende de
    su versión (≥ 9: 46; 8: 42; 7: 38; 3-6: 20).
    """
    n = len(item)
    if n < 22 or item[2] & 0x70 != 0x30:
        return None
    if item[2] & _UNICODE_PRIMARY:
        primary = _utf16z(item, 14, n - 2)
    else:
        raw = item[14 : n - 2]
        cut = raw.find(b"\x00")
        primary = None if cut < 0 else raw[:cut].decode("cp1252", "replace")
    if not primary:
        return None
    first = int(struct.unpack_from("<H", item, n - 2)[0])
    if not 14 < first <= n - 10:
        return None
    bsize, version = struct.unpack_from("<HH", item, first)
    signature = int(struct.unpack_from("<I", item, first + 4)[0])
    if signature != _BEEF0004 or bsize < 10 or first + bsize > n or version < 3:
        return None
    rel = 46 if version >= 9 else 42 if version == 8 else 38 if version == 7 else 20
    if rel + 2 > bsize - 2:
        return None
    long_name = _utf16z(item, first + rel, first + bsize - 2)
    if not long_name:
        return None
    return primary, long_name


def ambiguity(info: LnkInfo, expand: Callable[[str], str] | None = None) -> str | None:
    """Motivo (texto breve) si los destinos no se pueden verificar como coincidentes; si no, ``None``.

    Falla en cerrado: red, solo variable de entorno, solo lista de IDs, una variable ``%...%`` sin resolver
    (``expand`` solo resuelve las de máquina conocidas), un último elemento de la lista de IDs que no es
    un archivo o no se entiende, o un nombre que no coincide EXACTAMENTE con el del destino local.
    """
    local = info.local_path
    if info.flags & HAS_DARWIN_ID:
        return "acceso directo anunciado (MSI/Darwin): destino no verificable"
    if info.flags & FORCE_NO_LINK_INFO and local:
        return "el shell ignora LinkInfo (ForceNoLinkInfo): el destino local no es el que se ejecuta"
    if info.network_path:
        return "destino de red"
    if info.flags & PREFER_ENVIRONMENT_PATH and info.env_target:
        env = expand(info.env_target) if expand is not None else info.env_target
        if "%" in env or not local or ntpath.normpath(env).casefold() != ntpath.normpath(local).casefold():
            return "el shell prefiere la ruta de la variable de entorno y no coincide con el destino local"
    if not local:
        if info.env_target:
            return "solo destino por variable de entorno"
        if info.idlist_present:
            return "solo lista de IDs (destino no verificable)"
        return None
    if info.env_target:
        env = expand(info.env_target) if expand is not None else info.env_target
        if "%" in env:
            return "variable de entorno sin resolver en el destino"
        if ntpath.normpath(env).casefold() != ntpath.normpath(local).casefold():
            return "el destino local y el de la variable de entorno no coinciden"
    if info.idlist_present:
        if not info.idlist_last_file:
            return "lista de IDs no verificable"
        names = file_item_names(info.idlist_last_file)
        if names is None:
            return "lista de IDs no verificable"
        base = ntpath.basename(local).casefold()
        if base not in (names[0].casefold(), names[1].casefold()):
            return "el destino local y la lista de IDs no coinciden"
    return None
