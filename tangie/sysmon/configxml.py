"""Validación estática del XML de configuración de Sysmon (antes de aplicarlo).

No sustituye a Sysmon (que valida con su propio esquema), pero evita aplicar un archivo
corrupto, con una DTD/entidades (expansión de entidades) o con un ``schemaversion``
distinto del que se verificó contra el binario instalado.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import Final

from tangie.sysmon import SYSMON_SCHEMA_VERSION

MAX_CONFIG_XML_BYTES: Final = 1024 * 1024
_DTD_RE: Final = re.compile(r"<!\s*(DOCTYPE|ENTITY|ELEMENT|ATTLIST)", re.IGNORECASE)


class SysmonXmlError(ValueError):
    """El XML de configuración no es aceptable."""


def parse_sysmon_xml(data: bytes) -> ET.Element:
    """Analiza el XML y comprueba raíz y ``schemaversion``. Lanza ``SysmonXmlError``."""
    if not isinstance(data, (bytes, bytearray)):
        raise SysmonXmlError("el contenido debe ser binario")
    if len(data) > MAX_CONFIG_XML_BYTES:
        raise SysmonXmlError("el XML de configuración es demasiado grande")
    if data.startswith(b"\xef\xbb\xbf"):
        raise SysmonXmlError("el XML no debe llevar marca BOM")
    try:
        text = bytes(data).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SysmonXmlError("el XML no es UTF-8 válido") from exc
    if _DTD_RE.search(text):
        raise SysmonXmlError("el XML no puede declarar DTD ni entidades")
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise SysmonXmlError(f"XML mal formado: {exc}") from exc
    if root.tag != "Sysmon":
        raise SysmonXmlError("el elemento raíz debe ser <Sysmon>")
    if root.get("schemaversion") != SYSMON_SCHEMA_VERSION:
        raise SysmonXmlError(
            f"schemaversion {root.get('schemaversion')!r} distinto del esperado {SYSMON_SCHEMA_VERSION!r}"
        )
    return root
