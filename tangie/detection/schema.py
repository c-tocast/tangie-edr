"""Esquema (pydantic estricto) de las reglas de detección.

Formato de una regla (YAML)::

    id: TG-PRC-001
    title: ...
    description: ...
    category: procesos
    severity: alta            # info | baja | media | alta | critica
    mitre: {tactic: TA0002, technique: T1204.002}
    recommendation: ...
    source: sysmon            # origen de la observación
    event_ids: [1]
    selections:
      shell:
        Image|endswith: ['\\cmd.exe', '\\powershell.exe']
        CommandLine|windash|contains: '-enc'
    condition: shell
    evidence_fields: [Image, CommandLine]

Las claves de una selección son ``Campo`` o ``Campo|modificador|...``; todas
las claves de una selección deben cumplirse (Y). Modificadores: ``contains``,
``startswith``, ``endswith`` (exclusivos entre sí), ``re``, ``all`` (todos los
valores deben cumplirse; por defecto basta uno), ``windash`` (acepta ``-`` y
``/`` en opciones), ``cased`` (distingue mayúsculas) y ``exists`` (valor
booleano: el campo debe existir o no) y ``nodiacritics`` (sobre la vista del
campo aplica NFD, quita marcas combinantes Mn y hace casefold, para comparar
``svchóst.exe`` con ``svchost.exe``; no se combina con ``cased``).
"""

from __future__ import annotations

import re
from typing import Annotated, Any, Final, Literal, Union

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StrictStr,
    field_validator,
    model_validator,
)

from tangie.common.models import Category, Severity, sanitize_text
from tangie.detection import conditions
from tangie.detection.fields import known_fields
from tangie.detection.observation import SOURCES, SYNTHETIC_SOURCES
from tangie.detection.regexlint import RegexLintError, lint_pattern

RULE_ID_RE: Final = re.compile(r"TG-[A-Z]{2,4}-[0-9]{3}", re.ASCII)
_TACTIC_RE: Final = re.compile(r"TA[0-9]{4}", re.ASCII)
_TECHNIQUE_RE: Final = re.compile(r"T[0-9]{4}(\.[0-9]{3})?", re.ASCII)
_SELECTION_NAME_RE: Final = re.compile(r"[a-z][a-z0-9_]{0,31}", re.ASCII)
MODIFIERS: Final = frozenset(
    {
        "contains", "startswith", "endswith", "re", "all", "windash", "cased", "exists",
        "nodiacritics",
    }
)
_MATCH_MODIFIERS: Final = frozenset({"contains", "startswith", "endswith", "re"})
MAX_VALUES: Final = 64
MAX_VALUE_CHARS: Final = 256


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


def _clean_text(value: str, name: str, max_len: int) -> str:
    if len(value) > max_len:
        raise ValueError(f"{name} excede {max_len} caracteres.")
    if not value.strip() or sanitize_text(value, max_len + 1) != value:
        raise ValueError(f"{name} está vacío o contiene caracteres no permitidos.")
    return value


def parse_matcher_key(key: str, source: str) -> tuple[str, frozenset[str]]:
    """Separa ``Campo|mod|mod`` y valida el campo y los modificadores."""
    parts = key.split("|")
    name, mods = parts[0], parts[1:]
    if name not in known_fields(source):
        raise ValueError("campo desconocido para este origen.")
    unknown = [m for m in mods if m not in MODIFIERS]
    if unknown:
        raise ValueError("modificador desconocido.")
    if len(set(mods)) != len(mods):
        raise ValueError("modificador repetido.")
    modset = frozenset(mods)
    if len(modset & _MATCH_MODIFIERS) > 1:
        raise ValueError("contains/startswith/endswith/re son excluyentes.")
    if "exists" in modset and len(modset) > 1:
        raise ValueError("'exists' no se combina con otros modificadores.")
    if "re" in modset and "windash" in modset:
        raise ValueError("'windash' no se combina con 're'.")
    if "nodiacritics" in modset and "cased" in modset:
        raise ValueError("'nodiacritics' (que aplica casefold) no se combina con 'cased'.")
    return name, modset


class Mitre(_Model):
    tactic: StrictStr
    technique: StrictStr

    @field_validator("tactic")
    @classmethod
    def _tactic(cls, value: str) -> str:
        if not _TACTIC_RE.fullmatch(value):
            raise ValueError("táctica MITRE no válida (se espera p. ej. TA0002).")
        return value

    @field_validator("technique")
    @classmethod
    def _technique(cls, value: str) -> str:
        if not _TECHNIQUE_RE.fullmatch(value):
            raise ValueError("técnica MITRE no válida (se espera p. ej. T1059.001).")
        return value


def _group_by(value: list[str]) -> tuple[str, ...]:
    if not 1 <= len(value) <= 4:
        raise ValueError("group_by admite de 1 a 4 campos.")
    if len(set(value)) != len(value):
        raise ValueError("group_by tiene campos repetidos.")
    return tuple(value)


class CountCorrelation(_Model):
    type: Literal["count"]
    group_by: tuple[StrictStr, ...]
    threshold: StrictInt = Field(ge=2, le=1000)
    window_seconds: StrictInt = Field(ge=5, le=86400)

    @field_validator("group_by", mode="before")
    @classmethod
    def _gb(cls, value: Any) -> tuple[str, ...]:
        if not isinstance(value, (list, tuple)) or not all(isinstance(v, str) for v in value):
            raise ValueError("group_by debe ser una lista de nombres de campo.")
        return _group_by(list(value))


class AfterCorrelation(_Model):
    type: Literal["after"]
    rule: StrictStr
    group_by: tuple[StrictStr, ...]
    window_seconds: StrictInt = Field(ge=5, le=86400)

    @field_validator("rule")
    @classmethod
    def _rule(cls, value: str) -> str:
        if not RULE_ID_RE.fullmatch(value):
            raise ValueError("identificador de regla referenciada no válido.")
        return value

    @field_validator("group_by", mode="before")
    @classmethod
    def _gb(cls, value: Any) -> tuple[str, ...]:
        if not isinstance(value, (list, tuple)) or not all(isinstance(v, str) for v in value):
            raise ValueError("group_by debe ser una lista de nombres de campo.")
        return _group_by(list(value))


Correlation = Annotated[Union[CountCorrelation, AfterCorrelation], Field(discriminator="type")]

SelectionValue = Union[StrictStr, StrictBool, list[StrictStr]]


class Rule(_Model):
    """Regla de detección validada (sin compilar)."""

    id: StrictStr
    title: StrictStr
    description: StrictStr
    category: Category
    severity: Severity
    mitre: Mitre
    recommendation: StrictStr
    source: StrictStr
    event_ids: tuple[StrictInt, ...]
    selections: dict[StrictStr, dict[StrictStr, SelectionValue]]
    condition: StrictStr
    correlation: Correlation | None = None
    enabled: StrictBool = True
    is_tamper: StrictBool = False
    evidence_fields: tuple[StrictStr, ...] = ()
    providers: tuple[StrictStr, ...] = ()

    @field_validator("providers", mode="before")
    @classmethod
    def _providers(cls, value: Any) -> tuple[str, ...]:
        if not isinstance(value, (list, tuple)) or not all(isinstance(v, str) for v in value):
            raise ValueError("providers debe ser una lista de nombres de proveedor.")
        if len(value) > 8:
            raise ValueError("providers admite como máximo 8 proveedores.")
        out = []
        for item in value:
            out.append(_clean_text(item, "providers", 128))
        if len({p.casefold() for p in out}) != len(out):
            raise ValueError("providers tiene valores repetidos.")
        return tuple(out)

    @field_validator("id")
    @classmethod
    def _id(cls, value: str) -> str:
        if not RULE_ID_RE.fullmatch(value):
            raise ValueError("id no válido (se espera p. ej. TG-ABC-001).")
        return value

    @field_validator("title")
    @classmethod
    def _title(cls, value: str) -> str:
        return _clean_text(value, "title", 120)

    @field_validator("description", "recommendation")
    @classmethod
    def _long_text(cls, value: str) -> str:
        return _clean_text(value, "El texto", 1000)

    @field_validator("category", mode="before")
    @classmethod
    def _category(cls, value: Any) -> Category:
        if not isinstance(value, str):
            raise ValueError("category debe ser texto.")
        try:
            return Category(value)
        except ValueError:
            raise ValueError("categoría desconocida.") from None

    @field_validator("severity", mode="before")
    @classmethod
    def _severity(cls, value: Any) -> Severity:
        if not isinstance(value, str):
            raise ValueError("severity debe ser texto.")
        try:
            return Severity.from_str(value)
        except ValueError:
            raise ValueError("severidad desconocida.") from None

    @field_validator("source")
    @classmethod
    def _source(cls, value: str) -> str:
        if value not in SOURCES:
            raise ValueError("origen desconocido.")
        return value

    @field_validator("event_ids", mode="before")
    @classmethod
    def _event_ids(cls, value: Any) -> tuple[int, ...]:
        if not isinstance(value, (list, tuple)):
            raise ValueError("event_ids debe ser una lista.")
        if not 1 <= len(value) <= 32:
            raise ValueError("event_ids admite de 1 a 32 identificadores.")
        for item in value:
            if type(item) is not int or not 0 <= item <= 65535:
                raise ValueError("cada event_id debe ser un entero entre 0 y 65535.")
        if len(set(value)) != len(value):
            raise ValueError("event_ids tiene valores repetidos.")
        return tuple(value)

    @field_validator("condition")
    @classmethod
    def _condition(cls, value: str) -> str:
        if len(value) > conditions.MAX_CONDITION_CHARS:
            raise ValueError("condition excede 200 caracteres.")
        return value

    @field_validator("evidence_fields", mode="before")
    @classmethod
    def _evidence(cls, value: Any) -> tuple[str, ...]:
        if not isinstance(value, (list, tuple)) or not all(isinstance(v, str) for v in value):
            raise ValueError("evidence_fields debe ser una lista de nombres de campo.")
        if len(value) > 16:
            raise ValueError("evidence_fields admite como máximo 16 campos.")
        if len(set(value)) != len(value):
            raise ValueError("evidence_fields tiene campos repetidos.")
        return tuple(value)

    @model_validator(mode="after")
    def _cross_checks(self) -> "Rule":
        always = self.condition.strip() == "always"
        if always and self.source not in SYNTHETIC_SOURCES:
            raise ValueError("'always' solo se admite en orígenes sintéticos.")
        if not (0 if always else 1) <= len(self.selections) <= 32:
            raise ValueError("selections admite de 1 a 32 entradas.")
        names = list(self.selections)
        for name in names:
            if not _SELECTION_NAME_RE.fullmatch(name) or name in conditions.KEYWORDS:
                raise ValueError("nombre de selección no válido.")
        for sel in self.selections.values():
            if not sel:
                raise ValueError("una selección no puede estar vacía.")
            for key, value in sel.items():
                _check_matcher(key, value, self.source)
        try:
            conditions.parse_condition(
                self.condition, names, allow_always=self.source in SYNTHETIC_SOURCES
            )
        except conditions.ConditionError as exc:
            raise ValueError(f"condición no válida: {exc}") from None
        fields = known_fields(self.source)
        for name in self.evidence_fields:
            if name not in fields:
                raise ValueError("evidence_fields contiene un campo desconocido para el origen.")
        if self.correlation is not None:
            for name in self.correlation.group_by:
                if name not in fields:
                    raise ValueError("group_by contiene un campo desconocido para el origen.")
            if isinstance(self.correlation, AfterCorrelation) and self.correlation.rule == self.id:
                raise ValueError("una regla no puede depender de sí misma.")
        elif not self.evidence_fields:
            raise ValueError("evidence_fields es obligatorio sin correlación.")
        return self


def _check_matcher(key: str, value: object, source: str) -> None:
    try:
        _, mods = parse_matcher_key(key, source)
    except ValueError as exc:
        raise ValueError(f"selección: {exc}") from None
    if "exists" in mods:
        if not isinstance(value, bool):
            raise ValueError("'exists' requiere un valor booleano.")
        return
    if isinstance(value, bool):
        raise ValueError("solo 'exists' admite valores booleanos.")
    values = [value] if isinstance(value, str) else value
    if not isinstance(values, list) or not 1 <= len(values) <= MAX_VALUES:
        raise ValueError(f"cada selección admite de 1 a {MAX_VALUES} valores.")
    needs_text = bool(mods & _MATCH_MODIFIERS)
    for item in values:
        if len(item) > MAX_VALUE_CHARS:
            raise ValueError(f"un valor excede {MAX_VALUE_CHARS} caracteres.")
        if needs_text and not item:
            raise ValueError("los valores vacíos solo se admiten en la igualdad exacta.")
        if "re" in mods:
            try:
                lint_pattern(item)
            except RegexLintError as exc:
                raise ValueError(f"expresión regular rechazada: {exc}") from None
