"""Seguridad estática de las expresiones regulares del modificador ``re``.

IMPORTANTE: es una heurística, no una garantía. Python no ofrece un motor de
tiempo lineal ni un tiempo máximo por coincidencia. Este módulo es PURO (sin
procesos ni relojes) y es el único que se usa en ejecución:

* Límites y análisis estático del árbol del analizador (``re._parser``):
  se rechazan referencias hacia atrás, aserciones (lookahead/lookbehind),
  condicionales, grupos atómicos y repeticiones posesivas; y, dentro de
  cualquier repetición con máximo > 1: alternancias, otras repeticiones no
  acotadas y cuerpos de anchura variable (``(?:\\w\\w?)+``,
  ``(?:a{1,255}){1,255}``) salvo que el cuerpo empiece por un literal fijo.
  Una repetición con máximo >= 256 cuenta como no acotada; se admiten como
  máximo 3 repeticiones no acotadas en total. Un conjunto de caracteres
  (``[^\\\\]+``) como cuerpo sí se admite.
* ``pattern_digest``: huella de un patrón para el manifiesto de expresiones
  aprobadas (``regex_manifest.json``). En ejecución solo se cargan los patrones
  que superan este análisis Y figuran en el manifiesto.

La prueba de tiempo contra entradas adversarias (que sí necesita un proceso hijo
y relojes) vive en ``regexprobe.py``, que es una herramienta de desarrollo y de
pruebas: el motor y el cargador NUNCA la importan.

Un patrón malicioso muy elaborado podría evadir el análisis; las reglas las
escribe el equipo y se distribuyen de solo lectura en el directorio protegido.
"""

from __future__ import annotations

import hashlib
import re
import re._constants as _c
import re._parser as _p
from typing import Any, Callable, Final

MAX_PATTERN_CHARS: Final = 512
MAX_UNBOUNDED: Final = 3
BOUNDED_MAX: Final = 256  # un máximo mayor o igual se trata como no acotado

_FORBIDDEN: Final = {
    _c.GROUPREF: "referencias hacia atrás",
    _c.GROUPREF_EXISTS: "grupos condicionales",
    _c.ASSERT: "aserciones lookahead/lookbehind",
    _c.ASSERT_NOT: "aserciones lookahead/lookbehind",
    _c.ATOMIC_GROUP: "grupos atómicos",
    _c.POSSESSIVE_REPEAT: "repeticiones posesivas",
}
_REPEATS: Final = (_c.MAX_REPEAT, _c.MIN_REPEAT)


class RegexLintError(ValueError):
    """Expresión regular rechazada."""


def pattern_digest(pattern: str, cased: bool = False) -> str:
    """SHA-256 (hex) de ``pattern + "\\x00" + flags`` en la forma del archivo de reglas.

    ``flags`` es el valor numérico de las banderas de compilación (``0`` si se
    distingue mayúsculas, ``re.IGNORECASE`` si no). Es independiente de la máquina
    (el marcador ``{systemdrive}`` aún no está sustituido).
    """
    flags = 0 if cased else int(re.IGNORECASE)
    return hashlib.sha256(f"{pattern}\x00{flags}".encode("utf-8", "surrogatepass")).hexdigest()


def _children(op: object, av: Any) -> list[Any]:
    if op is _c.SUBPATTERN:
        return [av[3]]
    if op is _c.BRANCH:
        return list(av[1])
    if op in _REPEATS:
        return [av[2]]
    return []


def _is_unbounded(maxv: int) -> bool:
    return maxv >= BOUNDED_MAX


def _contains(sub: Any, pred: Callable[[object, Any], bool]) -> bool:
    for op, av in sub:
        if pred(op, av):
            return True
        for child in _children(op, av):
            if _contains(child, pred):
                return True
    return False


def _has_unbounded(op: object, av: Any) -> bool:
    return op in _REPEATS and _is_unbounded(av[1])


def _has_branch(op: object, _av: Any) -> bool:
    return op is _c.BRANCH


def _starts_with_literal(sub: Any) -> bool:
    for op, av in sub:
        if op is _c.LITERAL:
            return True
        if op is _c.SUBPATTERN:
            return _starts_with_literal(av[3])
        return False
    return False


def _fixed_width(sub: Any) -> bool:
    low, high = sub.getwidth()
    return low == high


def _walk(sub: Any, state: dict[str, Any]) -> None:
    for op, av in sub:
        if op in _FORBIDDEN:
            raise RegexLintError(f"Construcción no permitida: {_FORBIDDEN[op]}.")
        if op in _REPEATS:
            maxv, body = av[1], av[2]
            if _is_unbounded(maxv):
                state["unbounded"] += 1
            if maxv > 1:
                if _contains(body, _has_branch):
                    raise RegexLintError("Alternancia dentro de una repetición.")
                if _contains(body, _has_unbounded):
                    raise RegexLintError("Repeticiones anidadas con una no acotada.")
                if not _fixed_width(body) and not _starts_with_literal(body):
                    raise RegexLintError("Repetición con cuerpo de anchura variable.")
        elif op is _c.LITERAL:
            state["literals"].add(chr(av))
        elif op is _c.IN:
            for item_op, item_av in av:
                if item_op is _c.LITERAL:
                    state["literals"].add(chr(item_av))
        for child in _children(op, av):
            _walk(child, state)


def lint_pattern(pattern: str) -> frozenset[str]:
    """Análisis estático. Devuelve los literales del patrón o lanza ``RegexLintError``."""
    if not isinstance(pattern, str) or not pattern:
        raise RegexLintError("El patrón está vacío o no es texto.")
    if len(pattern) > MAX_PATTERN_CHARS:
        raise RegexLintError(f"El patrón excede {MAX_PATTERN_CHARS} caracteres.")
    try:
        tree = _p.parse(pattern, re.IGNORECASE)
    except re.error:
        raise RegexLintError("Expresión regular no válida.") from None
    except RecursionError:
        raise RegexLintError("Expresión regular demasiado anidada.") from None
    state: dict[str, Any] = {"unbounded": 0, "literals": set()}
    try:
        _walk(tree, state)
    except RecursionError:
        raise RegexLintError("Expresión regular demasiado anidada.") from None
    if state["unbounded"] > MAX_UNBOUNDED:
        raise RegexLintError(f"Más de {MAX_UNBOUNDED} repeticiones no acotadas.")
    return frozenset(state["literals"])


def compile_safe(pattern: str, *, cased: bool = False) -> re.Pattern[str]:
    """Valida (análisis estático) y compila ``pattern`` (insensible a mayúsculas salvo ``cased``)."""
    lint_pattern(pattern)
    try:
        return re.compile(pattern, 0 if cased else re.IGNORECASE)
    except (re.error, RecursionError):
        raise RegexLintError("Expresión regular no válida.") from None
