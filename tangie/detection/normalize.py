"""Vista de comparación ("match view") de los valores de los campos.

Es una transformación pura y determinista que reduce evasiones triviales:

* se eliminan los caracteres de formato (Cf) y las marcas combinantes (Mn,
  tras NFD): ancho cero, guion blando, acentos apilados...;
* se pliegan caracteres de compatibilidad: ``ı İ`` -> i, ``ſ`` -> s,
  ``K`` (Kelvin) -> k y los de ancho completo U+FF01-FF5E -> ASCII;
* se unifican los guiones Unicode y las comillas tipográficas;
* ``casefold`` (salvo que la regla pida distinguir mayúsculas);
* campos de ruta: SIN plegado Unicode salvo U+0131 -> i y U+017F -> s (NTFS los
  trata como I y S; solo minúsculas ASCII, ``/`` -> ``\\`` y quitar ``\\\\?\\`` y
  ``\\??\\``); así una ruta con una marca combinante, un carácter de ancho
  completo o un Cf no coincide con una exclusión y TG-PRC-012 la señala;
* líneas de comandos ("vista argv", ``CommandLine``/``ParentCommandLine``):
  se eliminan ``"``, ``^`` y las comillas y signos ``+`` de concatenación, y
  las secuencias de espacios en blanco se reducen a un espacio (``p^owershell``,
  ``-e"nc"``, ``vssadmin "delete"``, ``-ep  bypass``);
* PowerShell (``ScriptBlockText`` y líneas de comandos): se eliminan los
  acentos graves (``a`msiutils``) y las uniones de cadenas ``'ams'+'iUtils'``.

La evidencia de las alertas conserva siempre el valor original.
"""

from __future__ import annotations

import re
import unicodedata

from tangie.detection.fields import PATH_FIELDS

_DASHES = [*range(0x2010, 0x2016), 0x2212, 0xFE58, 0xFE63, 0xFF0D]
_BASE: dict[int, str] = {cp: "-" for cp in _DASHES}
_BASE.update({cp: "'" for cp in (0x2018, 0x2019, 0x201A, 0x201B, 0x2032)})
_BASE.update({cp: '"' for cp in (0x201C, 0x201D, 0x201E, 0x201F, 0x2033)})
_BASE.update({cp: chr(cp - 0xFEE0) for cp in range(0xFF01, 0xFF5F)})  # ancho completo
_TABLE_LOWER: dict[int, str] = {**_BASE, 0x131: "i", 0x130: "i", 0x17F: "s", 0x212A: "k"}
_TABLE_CASED: dict[int, str] = {**_BASE, 0x131: "i", 0x130: "I", 0x17F: "s", 0x212A: "K"}

# Rutas: minúsculas ASCII y, únicamente, U+0131 -> i y U+017F -> s (la tabla de
# mayúsculas de NTFS los trata como I y S, o sea, es el mismo archivo).
_PATH_LOWER = {c: c + 32 for c in range(ord("A"), ord("Z") + 1)}
_PATH_LOWER.update({0x131: ord("i"), 0x17F: ord("s")})
_PATH_PREFIXES =("\\\\?\\unc\\", "\\\\?\\", "\\??\\")
_ARGV_FIELDS = frozenset({"CommandLine", "ParentCommandLine"})
_POWERSHELL_FIELDS = _ARGV_FIELDS | {"ScriptBlockText"}
_CONCAT_RE = re.compile(r"'\s*\+\s*'|\"\s*\+\s*\"")
_SPACE_RE = re.compile(r"\s+")
_ARGV_DROP = str.maketrans("", "", '"^')


def _strip_marks(text: str) -> str:
    """Quita Cf y marcas combinantes (Mn); el texto ASCII no cambia."""
    if text.isascii():
        return text
    decomposed = unicodedata.normalize("NFD", text)
    return "".join(c for c in decomposed if unicodedata.category(c) not in ("Cf", "Mn"))


# Letras latinas de Latín-1 y Latín Extendido-A que NFD no reduce a ASCII (trazos,
# ligaduras, punto medio). Con esta tabla, toda letra que TG-PRC-012 admite se
# pliega a ASCII (lo comprueba test_toda_letra_admitida_se_pliega_a_ascii).
# Solo se usan para DETECTAR disfraces (``nodiacritics``), nunca en exclusiones.
_TRANSLIT = str.maketrans({
    "ø": "o", "Ø": "o", "ł": "l", "Ł": "l", "đ": "d", "Đ": "d",
    "ħ": "h", "Ħ": "h", "ŧ": "t", "Ŧ": "t", "ð": "d", "Ð": "d",
    "ŀ": "l", "Ŀ": "l", "ŉ": "n", "ŋ": "n", "Ŋ": "n",
    "æ": "ae", "Æ": "ae", "œ": "oe", "Œ": "oe", "þ": "th", "Þ": "th",
    "ĳ": "ij", "Ĳ": "ij",
})


def fold_diacritics(text: str) -> str:
    """Modificador ``nodiacritics``: NFD, sin marcas combinantes (Mn), letras con
    trazo transliteradas (ø→o, ł→l, đ→d, ħ→h, ŧ→t, ð→d) y ``casefold``.

    Se aplica SOBRE la vista del campo (que en las rutas no se pliega), para
    comparar el nombre "limpio" con el nombre tal cual (p. ej. ``svchóst.exe``).
    """
    if text.isascii():
        return text.casefold()
    decomposed = unicodedata.normalize("NFD", text)
    stripped = "".join(c for c in decomposed if unicodedata.category(c) not in ("Mn", "Cf"))
    return stripped.translate(_TRANSLIT).casefold()


def _strip_prefix(path: str) -> str:
    low = path[:8].casefold()
    if low.startswith(_PATH_PREFIXES[0]):
        return "\\\\" + path[8:]
    if low.startswith(_PATH_PREFIXES[1]):
        return path[4:]
    if low.startswith(_PATH_PREFIXES[2]):
        return path[4:]
    return path


def match_view(name: str, value: str, *, cased: bool = False) -> str:
    """Vista de comparación de ``value`` para el campo ``name``."""
    if name in PATH_FIELDS:
        # Rutas: sin plegado Unicode (ni NFD/Mn, ni Cf, ni ancho completo, ni
        # casefold): una ruta que NTFS trata como otro archivo no debe coincidir
        # con una exclusión. Solo minúsculas ASCII, "/" -> "\" y prefijos.
        text = value if cased else value.translate(_PATH_LOWER)
        return _strip_prefix(text.replace("/", "\\"))
    text = _strip_marks(value)
    text = text.translate(_TABLE_CASED if cased else _TABLE_LOWER)
    if not cased:
        text = text.casefold()
    if name in _POWERSHELL_FIELDS:
        text = text.replace("`", "")
        text = _CONCAT_RE.sub("", text)
        if name in _ARGV_FIELDS:
            # Solo se colapsa; no se recorta, para que valores como ' user' o 'iwr '
            # conserven su límite de palabra al inicio o al final de la línea.
            text = _SPACE_RE.sub(" ", text.translate(_ARGV_DROP))
    return text
