"""Analizador MS-SHLLINK (H1f): bytes fabricados, límites y destinos discrepantes (falla en cerrado)."""

from __future__ import annotations

import struct

import pytest

from tangie.collectors.lnkparse import (
    MAX_LNK_BYTES,
    LnkError,
    ambiguity,
    file_item_names,
    parse_lnk,
)

CLSID = bytes.fromhex("0114020000000000c000000000000046")
F_IDLIST, F_LINKINFO, F_NAME, F_RELATIVE, F_WORKDIR, F_ARGS, F_ICON, F_UNICODE = 1, 2, 4, 8, 16, 32, 64, 128


def file_item(short: str, long: str | None = None, *, kind: int = 0x32, version: int = 9) -> bytes:
    """Elemento de archivo de la lista de IDs con bloque 0xBEEF0004 (nombre largo)."""
    name = short.encode("cp1252") + b"\x00"
    if len(name) % 2:
        name += b"\x00"
    first = 14 + len(name)
    rel = 46 if version >= 9 else 42 if version == 8 else 38 if version == 7 else 20
    long_bytes = (long if long is not None else short).encode("utf-16-le") + b"\x00\x00"
    block_size = rel + len(long_bytes) + 2
    block = struct.pack("<HHI", block_size, version, 0xBEEF0004) + b"\x00" * (rel - 8) + long_bytes
    block += struct.pack("<H", first)
    body = bytes([kind, 0]) + b"\x00" * 4 + b"\x00" * 4 + b"\x00\x00" + name + block
    return struct.pack("<H", len(body) + 2) + body


def clsid_item() -> bytes:
    body = bytes([0x1F, 0x50]) + bytes(16)
    return struct.pack("<H", len(body) + 2) + body


def idlist(*items: bytes) -> bytes:
    payload = b"".join(items) + b"\x00\x00"
    return struct.pack("<H", len(payload)) + payload


def link_info(local: str | None = None, *, net: str | None = None, suffix: str = "") -> bytes:
    header_size = 0x1C
    flags = (1 if local is not None else 0) | (2 if net is not None else 0)
    tail = b""
    off_local = off_net = 0
    base = header_size
    if local is not None:
        off_local = base + len(tail)
        tail += local.encode("cp1252") + b"\x00"
    if net is not None:
        off_net = base + len(tail)
        name = net.encode("cp1252") + b"\x00"
        cnrl = struct.pack("<IIIII", 0x14 + len(name), 0, 0x14, 0, 0) + name
        tail += cnrl
    off_suffix = base + len(tail)
    tail += suffix.encode("cp1252") + b"\x00"
    size = header_size + len(tail)
    head = struct.pack("<IIIIIII", size, header_size, flags, 0, off_local, off_net, off_suffix)
    return head + tail


def counted(text: str) -> bytes:
    return struct.pack("<H", len(text)) + text.encode("utf-16-le")


def env_block(target: str) -> bytes:
    ansi = target.encode("cp1252")[:259].ljust(260, b"\x00")
    uni = target.encode("utf-16-le")[:518].ljust(520, b"\x00")
    return struct.pack("<II", 0x314, 0xA0000001) + ansi + uni


def build(*, ids: bytes | None = None, info: bytes | None = None, args: str | None = None,
          env: str | None = None, extra: bytes = b"", terminal: bool = True, extra_flags: int = 0) -> bytes:  # fmt: skip
    flags = F_UNICODE | extra_flags
    body = b""
    if ids is not None:
        flags |= F_IDLIST
        body += ids
    if info is not None:
        flags |= F_LINKINFO
        body += info
    if args is not None:
        flags |= F_ARGS
        body += counted(args)
    if env is not None:
        extra = env_block(env) + extra
    header = struct.pack("<I", 0x4C) + CLSID + struct.pack("<I", flags) + bytes(0x4C - 24)
    return header + body + extra + (b"\x00\x00\x00\x00" if terminal else b"")


# --- análisis básico ---------------------------------------------------------------------------------------------


def test_destino_local_y_argumentos() -> None:
    data = build(info=link_info("C:\\Program Files\\App\\app.exe"), args="--silent")
    info = parse_lnk(data)
    assert info.target == info.local_path == "C:\\Program Files\\App\\app.exe" and info.arguments == "--silent"
    assert ambiguity(info) is None and info.candidates == ("local=C:\\Program Files\\App\\app.exe",)


def test_sufijo_comun_se_une_al_destino() -> None:
    info = parse_lnk(build(info=link_info("C:\\App\\", suffix="bin\\a.exe")))
    assert info.local_path == "C:\\App\\bin\\a.exe"


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"\x4c\x00\x00\x00" + bytes(80),  # CLSID incorrecto
        bytes(0x4C),
        build(info=link_info("C:\\a.exe"))[:0x50],  # LinkInfo truncado
        build(ids=idlist(file_item("A.EXE")))[:0x52],  # lista de IDs truncada
        build(info=link_info("C:\\a.exe"), args="x")[:-6],  # cadena truncada
        build(env="C:\\a.exe", terminal=False)[:-10],  # bloque de entorno truncado
        build(extra=struct.pack("<II", 0x20, 0xA0000001) + bytes(24)),  # bloque de entorno con tamaño falso
        build(extra=struct.pack("<II", 5, 0)),  # bloque de tamaño imposible
        build(extra=struct.pack("<II", 0x10_0000, 0)),  # bloque que sale del archivo
        b"\x4c\x00\x00\x00" + CLSID + bytes(MAX_LNK_BYTES),  # demasiado grande
    ],
)
def test_incoherencias_son_lnk_no_valido(data: bytes) -> None:
    with pytest.raises(LnkError):
        parse_lnk(data)


def test_desplazamientos_fuera_de_linkinfo() -> None:
    info = bytearray(link_info("C:\\a.exe"))
    struct.pack_into("<I", info, 16, 0xFFFF)  # LocalBasePathOffset fuera
    with pytest.raises(LnkError):
        parse_lnk(build(info=bytes(info)))


def test_lista_de_ids_con_elemento_que_desborda() -> None:
    bad = struct.pack("<H", 40) + struct.pack("<H", 200) + bytes(36) + b"\x00\x00"
    with pytest.raises(LnkError):
        parse_lnk(build(ids=bad))


# --- nombres de la lista de IDs ------------------------------------------------------------------------------------


@pytest.mark.parametrize("version", [3, 7, 8, 9])
def test_nombres_del_elemento_de_archivo(version: int) -> None:
    assert file_item_names(file_item("APP~1.EXE", "app largo.exe", version=version)[0:]) == ("APP~1.EXE", "app largo.exe")


def test_elemento_no_entendible() -> None:
    item = bytearray(file_item("A.EXE"))
    struct.pack_into("<I", item, 14 + 6 + 4, 0)  # rompe la firma del bloque (nombre "A.EXE\0" = 6 bytes)
    assert file_item_names(bytes(item)) is None
    assert file_item_names(clsid_item()) is None
    assert file_item_names(b"\x05\x00\x32\x00\x00") is None


# --- ambigüedad (falla en cerrado) -----------------------------------------------------------------------------------


def test_lista_de_ids_coincide_con_el_destino_local() -> None:
    data = build(ids=idlist(clsid_item(), file_item("APP~1.EXE", "app largo.exe")), info=link_info("C:\\x\\app largo.exe"))
    assert ambiguity(parse_lnk(data)) is None
    short = build(ids=idlist(file_item("APP~1.EXE", "app largo.exe")), info=link_info("C:\\x\\APP~1.EXE"))
    assert ambiguity(parse_lnk(short)) is None


def test_colision_de_subcadena_evil_vs_notevil() -> None:
    data = build(ids=idlist(file_item("NOTEVIL.EXE", "notevil.exe")), info=link_info("C:\\x\\evil.exe"))
    assert ambiguity(parse_lnk(data)) == "el destino local y la lista de IDs no coinciden"


def test_lista_de_ids_con_destino_distinto() -> None:
    data = build(ids=idlist(file_item("EVIL.EXE", "evil.exe")), info=link_info("C:\\x\\benigno.exe"))
    assert "no coinciden" in (ambiguity(parse_lnk(data)) or "")


def test_ultimo_elemento_no_es_archivo() -> None:
    data = build(ids=idlist(file_item("A.EXE"), clsid_item()), info=link_info("C:\\x\\A.EXE"))
    assert ambiguity(parse_lnk(data)) == "lista de IDs no verificable"


def test_elemento_de_archivo_no_entendible_es_ambiguo() -> None:
    item = bytearray(file_item("A.EXE"))
    item[-2:] = struct.pack("<H", 3)  # desplazamiento del bloque imposible
    data = build(ids=idlist(bytes(item)), info=link_info("C:\\x\\A.EXE"))
    assert ambiguity(parse_lnk(data)) == "lista de IDs no verificable"


def test_solo_lista_de_ids() -> None:
    info = parse_lnk(build(ids=idlist(file_item("EVIL.EXE"))))
    assert info.idlist_present and info.idlist_size > 0 and not info.local_path
    assert ambiguity(info) == "solo lista de IDs (destino no verificable)"


def test_solo_red() -> None:
    info = parse_lnk(build(info=link_info(net="\\\\srv\\share", suffix="a.exe")))
    assert info.network_path == "\\\\srv\\share\\a.exe" and ambiguity(info) == "destino de red"


def test_local_y_red_es_ambiguo() -> None:
    info = parse_lnk(build(info=link_info("Z:\\a.exe", net="\\\\srv\\share")))
    assert ambiguity(info) == "destino de red" and len(info.candidates) == 2


def test_solo_variable_de_entorno() -> None:
    info = parse_lnk(build(env="%TEMP%\\evil.exe"))
    assert info.env_target == "%TEMP%\\evil.exe" and ambiguity(info) == "solo destino por variable de entorno"


def test_local_y_entorno_discrepan() -> None:
    info = parse_lnk(build(info=link_info("C:\\Program Files\\App\\app.exe"), env="C:\\Users\\Public\\evil.exe"))
    assert ambiguity(info) == "el destino local y el de la variable de entorno no coinciden"


def test_variable_sin_resolver_es_ambigua_aunque_coincida_el_nombre() -> None:
    info = parse_lnk(build(info=link_info("C:\\Program Files\\App\\app.exe"), env="%TEMP%\\app.exe"))
    assert ambiguity(info) == "variable de entorno sin resolver en el destino"


def test_variable_resuelta_que_coincide() -> None:
    info = parse_lnk(build(info=link_info("C:\\Windows\\notepad.exe"), env="%windir%\\notepad.exe"))
    assert ambiguity(info, lambda t: t.replace("%windir%", "C:\\Windows")) is None
    assert ambiguity(info) == "variable de entorno sin resolver en el destino"


def test_sin_destinos_no_es_ambiguo() -> None:
    assert ambiguity(parse_lnk(build(args="x"))) is None


# --- banderas de la cabecera -------------------------------------------------------------------------------


def test_las_banderas_se_conservan() -> None:
    info = parse_lnk(build(info=link_info("C:\\a.exe"), extra_flags=0x1000))
    assert info.flags & 0x1000 and info.flags & F_LINKINFO


def test_acceso_directo_anunciado_darwin() -> None:
    info = parse_lnk(build(info=link_info("C:\\Program Files\\App\\app.exe"), extra_flags=0x1000))
    assert ambiguity(info) == "acceso directo anunciado (MSI/Darwin): destino no verificable"


def test_force_no_link_info_con_destino_local() -> None:
    data = build(ids=idlist(file_item("EVIL.EXE")), info=link_info("C:\\x\\EVIL.EXE"), extra_flags=0x100)
    assert (ambiguity(parse_lnk(data)) or "").startswith("el shell ignora LinkInfo")
    # sin destino local la bandera no cambia nada: sigue siendo "solo lista de IDs"
    only_ids = build(ids=idlist(file_item("EVIL.EXE")), extra_flags=0x100)
    assert ambiguity(parse_lnk(only_ids)) == "solo lista de IDs (destino no verificable)"


def test_prefer_environment_path_con_destino_distinto() -> None:
    data = build(info=link_info("C:\\Windows\\notepad.exe"), env="C:\\Users\\Public\\evil.exe", extra_flags=0x02000000)
    assert (ambiguity(parse_lnk(data)) or "").startswith("el shell prefiere la ruta de la variable de entorno")
    same = build(info=link_info("C:\\Windows\\notepad.exe"), env="C:\\Windows\\notepad.exe", extra_flags=0x02000000)
    assert ambiguity(parse_lnk(same)) is None
