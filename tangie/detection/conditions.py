"""Condiciones de reglas: tokenizador y analizador descendente recursivo.

Nunca se usa ``eval``/``exec``. Gramática (precedencia ``not`` > ``and`` > ``or``)::

    expr    := and_e ("or" and_e)*
    and_e   := not_e ("and" not_e)*
    not_e   := "not" not_e | atom
    atom    := "(" expr ")" | quant "of" target | NAME
    quant   := "1" | "all"
    target  := "them" | PREFIX "*"

Límites: 200 caracteres, 256 tokens y profundidad 8 (paréntesis y ``not``).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Final, Iterable

MAX_CONDITION_CHARS: Final = 200
MAX_TOKENS: Final = 256
MAX_DEPTH: Final = 8
KEYWORDS: Final = frozenset({"and", "or", "not", "of", "them", "all", "always"})

_TOKEN_RE = re.compile(r"\s*(?:(\()|(\))|([A-Za-z0-9_]+\*?))", re.ASCII)
_NAME_RE = re.compile(r"[a-z][a-z0-9_]{0,31}", re.ASCII)


class ConditionError(ValueError):
    """Condición no válida."""


@dataclass(frozen=True)
class Name:
    name: str


@dataclass(frozen=True)
class Not:
    child: "Node"


@dataclass(frozen=True)
class And:
    children: tuple["Node", ...]


@dataclass(frozen=True)
class Or:
    children: tuple["Node", ...]


@dataclass(frozen=True)
class Of:
    """``1 of``/``all of`` sobre una lista ya resuelta de selecciones."""

    require_all: bool
    names: tuple[str, ...]


@dataclass(frozen=True)
class Always:
    """Siempre verdadero (solo orígenes sintéticos: no depende de campos opcionales)."""


Node = Name | Not | And | Or | Of | Always


def _tokenize(text: str) -> list[str]:
    if not isinstance(text, str) or not text.strip():
        raise ConditionError("La condición está vacía.")
    if len(text) > MAX_CONDITION_CHARS:
        raise ConditionError(f"La condición excede {MAX_CONDITION_CHARS} caracteres.")
    tokens: list[str] = []
    pos = 0
    while pos < len(text):
        if text[pos:].strip() == "":
            break
        match = _TOKEN_RE.match(text, pos)
        if match is None:
            raise ConditionError("La condición contiene caracteres no permitidos.")
        tokens.append(match.group(0).strip())
        pos = match.end()
        if len(tokens) > MAX_TOKENS:
            raise ConditionError(f"La condición excede {MAX_TOKENS} tokens.")
    return tokens


class _Parser:
    def __init__(self, tokens: list[str], names: tuple[str, ...], allow_always: bool) -> None:
        self.tokens = tokens
        self.names = names
        self.allow_always = allow_always
        self.pos = 0

    def _peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _next(self) -> str:
        tok = self._peek()
        if tok is None:
            raise ConditionError("La condición termina de forma inesperada.")
        self.pos += 1
        return tok

    def parse(self) -> Node:
        node = self._or(0)
        if self._peek() is not None:
            raise ConditionError("Sobran elementos al final de la condición.")
        return node

    def _or(self, depth: int) -> Node:
        children = [self._and(depth)]
        while self._peek() == "or":
            self._next()
            children.append(self._and(depth))
        return children[0] if len(children) == 1 else Or(tuple(children))

    def _and(self, depth: int) -> Node:
        children = [self._not(depth)]
        while self._peek() == "and":
            self._next()
            children.append(self._not(depth))
        return children[0] if len(children) == 1 else And(tuple(children))

    def _not(self, depth: int) -> Node:
        if self._peek() == "not":
            self._next()
            if depth + 1 > MAX_DEPTH:
                raise ConditionError(f"La condición supera la profundidad {MAX_DEPTH}.")
            return Not(self._not(depth + 1))
        return self._atom(depth)

    def _atom(self, depth: int) -> Node:
        tok = self._next()
        if tok == "(":
            if depth + 1 > MAX_DEPTH:
                raise ConditionError(f"La condición supera la profundidad {MAX_DEPTH}.")
            node = self._or(depth + 1)
            if self._next() != ")":
                raise ConditionError("Falta un paréntesis de cierre.")
            return node
        if tok in ("1", "all"):
            if self._next() != "of":
                raise ConditionError("Se esperaba 'of' tras el cuantificador.")
            return self._of(tok == "all")
        if tok == "always" and self.allow_always:
            return Always()
        if tok == ")" or tok in KEYWORDS or tok.endswith("*") or not _NAME_RE.fullmatch(tok):
            raise ConditionError("Elemento no válido en la condición.")
        if tok not in self.names:
            raise ConditionError("La condición usa una selección que no existe.")
        return Name(tok)

    def _of(self, require_all: bool) -> Node:
        target = self._next()
        if target == "them":
            return Of(require_all, self.names)
        if target.endswith("*") and _NAME_RE.fullmatch(target[:-1]):
            prefix = target[:-1]
            matched = tuple(n for n in self.names if n.startswith(prefix))
            if not matched:
                raise ConditionError("Ninguna selección coincide con el prefijo indicado.")
            return Of(require_all, matched)
        raise ConditionError("Destino no válido tras 'of'.")


def parse_condition(
    text: str, selection_names: Iterable[str], *, allow_always: bool = False
) -> Node:
    """Analiza ``text``; solo lanza ``ConditionError``.

    ``always`` solo se admite con ``allow_always`` (reglas de orígenes sintéticos).
    """
    names = tuple(selection_names)
    try:
        return _Parser(_tokenize(text), names, allow_always).parse()
    except RecursionError as exc:  # defensa: los límites ya lo impiden
        raise ConditionError("La condición es demasiado profunda.") from exc


def evaluate(node: Node, lookup: Callable[[str], bool]) -> bool:
    """Evalúa con cortocircuito; ``lookup`` resuelve (y puede memorizar) una selección."""
    if isinstance(node, Name):
        return lookup(node.name)
    if isinstance(node, Not):
        return not evaluate(node.child, lookup)
    if isinstance(node, And):
        return all(evaluate(c, lookup) for c in node.children)
    if isinstance(node, Or):
        return any(evaluate(c, lookup) for c in node.children)
    if isinstance(node, Always):
        return True
    if node.require_all:
        return all(lookup(n) for n in node.names)
    return any(lookup(n) for n in node.names)


def referenced_names(node: Node) -> frozenset[str]:
    """Selecciones que usa la condición."""
    if isinstance(node, Name):
        return frozenset({node.name})
    if isinstance(node, Not):
        return referenced_names(node.child)
    if isinstance(node, (And, Or)):
        out: frozenset[str] = frozenset()
        for child in node.children:
            out |= referenced_names(child)
        return out
    if isinstance(node, Always):
        return frozenset()
    return frozenset(node.names)
