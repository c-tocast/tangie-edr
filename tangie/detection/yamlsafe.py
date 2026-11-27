"""Carga estricta de YAML para las reglas.

Sobre ``yaml.SafeLoader`` (implementación en Python: ``CSafeLoader`` no
permite enganchar la fase de composición, donde se detectan alias y anclas)
se rechaza: alias y anclas, claves duplicadas, claves que no son texto, claves
de fusión (``<<``), más de un documento, anidamiento superior a 16 niveles,
etiquetas no estándar y entradas de más de 64 KiB o que no sean UTF-8 estricto
(el BOM se rechaza). Los mensajes de error no reproducen contenido del archivo.
"""

from __future__ import annotations

from typing import Any, Final

import yaml
from yaml.events import AliasEvent, MappingStartEvent, SequenceStartEvent
from yaml.nodes import MappingNode, Node, ScalarNode

MAX_YAML_BYTES: Final = 64 * 1024
MAX_DEPTH: Final = 16
_STR_TAG: Final = "tag:yaml.org,2002:str"
_MERGE_TAG: Final = "tag:yaml.org,2002:merge"
_ALLOWED_TAGS: Final = frozenset(
    f"tag:yaml.org,2002:{name}" for name in ("str", "int", "float", "bool", "null", "seq", "map")
)


class StrictYamlError(ValueError):
    """YAML rechazado por la carga estricta."""


class _StrictLoader(yaml.SafeLoader):
    def __init__(self, stream: str) -> None:
        super().__init__(stream)
        self._depth = 0

    def compose_node(self, parent: Node | None, index: Any) -> Node | None:  # type: ignore[override]
        if self.check_event(AliasEvent):
            raise StrictYamlError("No se admiten alias de YAML.")
        event = self.peek_event()
        if getattr(event, "anchor", None) is not None:
            raise StrictYamlError("No se admiten anclas de YAML.")
        tag = getattr(event, "tag", None)
        if tag is not None and tag not in _ALLOWED_TAGS:
            raise StrictYamlError("No se admiten etiquetas de YAML no estándar.")
        nested = isinstance(event, (MappingStartEvent, SequenceStartEvent))
        if nested:
            self._depth += 1
            if self._depth > MAX_DEPTH:
                raise StrictYamlError(f"Anidamiento superior a {MAX_DEPTH} niveles.")
        try:
            return super().compose_node(parent, index)
        finally:
            if nested:
                self._depth -= 1

    def construct_mapping(self, node: Node, deep: bool = False) -> dict[str, Any]:
        if not isinstance(node, MappingNode):
            raise StrictYamlError("Se esperaba un mapeo.")
        out: dict[str, Any] = {}
        for key_node, value_node in node.value:
            if key_node.tag == _MERGE_TAG:
                raise StrictYamlError("No se admiten claves de fusión (<<).")
            if not isinstance(key_node, ScalarNode) or key_node.tag != _STR_TAG:
                raise StrictYamlError("Todas las claves deben ser texto.")
            key = key_node.value
            if key in out:
                raise StrictYamlError("Hay claves duplicadas.")
            out[key] = self.construct_object(value_node, deep=deep)
        return out


def load_strict(data: bytes) -> Any:
    """Carga un único documento YAML (``None`` si el documento está vacío)."""
    if not isinstance(data, (bytes, bytearray)):
        raise StrictYamlError("Se esperaban bytes.")
    if len(data) > MAX_YAML_BYTES:
        raise StrictYamlError(f"El archivo excede {MAX_YAML_BYTES} bytes.")
    if bytes(data[:3]) == b"\xef\xbb\xbf":
        raise StrictYamlError("No se admite BOM.")
    try:
        text = bytes(data).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise StrictYamlError("El archivo no es UTF-8 válido.") from exc
    loader: _StrictLoader | None = None
    try:
        loader = _StrictLoader(text)  # el Reader valida los caracteres imprimibles aquí
        return loader.get_single_data()
    except StrictYamlError:
        raise
    except yaml.MarkedYAMLError as exc:
        mark = exc.problem_mark
        where = f" (línea {mark.line + 1})" if mark is not None else ""
        raise StrictYamlError(f"YAML no válido{where}.") from None
    except yaml.YAMLError:
        raise StrictYamlError("YAML no válido.") from None
    except RecursionError:
        raise StrictYamlError("YAML con anidamiento excesivo.") from None
    finally:
        if loader is not None:
            loader.dispose()
