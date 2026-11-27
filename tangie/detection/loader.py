"""Carga y compilación de reglas.

Las reglas se leen SOLO mediante ``acl.open_verified_read`` (cadena y handle
verificados). Una regla inválida se rechaza con un motivo saneado y las demás
continúan; un identificador duplicado rechaza las apariciones posteriores a la
primera (orden alfabético de archivos).

Cada expresión regular (``re``) debe superar el análisis estático y figurar en
``regex_manifest.json`` (huellas SHA-256 de ``pattern + "\\x00" + flags`` en la forma
del archivo de reglas), que se lee igual que las reglas. En ejecución no se usan
procesos ni pruebas de tiempo: eso se hace al desarrollar (``tools/approve_regexes.py``).
"""

from __future__ import annotations

import json
import logging
import os
import re
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any, Callable, Final, Iterable, Mapping, Sequence

from pydantic import ValidationError

from tangie.common import acl, winpaths
from tangie.common.models import sanitize_text
from tangie.detection import conditions
from tangie.detection.observation import SYNTHETIC_SOURCES, Observation
from tangie.detection.normalize import fold_diacritics, match_view
from tangie.detection.regexlint import RegexLintError, compile_safe, pattern_digest
from tangie.detection.schema import (
    RULE_ID_RE,
    AfterCorrelation,
    CountCorrelation,
    Rule,
    parse_matcher_key,
)
from tangie.detection.yamlsafe import MAX_YAML_BYTES, StrictYamlError, load_strict

_log = logging.getLogger(__name__)

MAX_FILES: Final = 500
MAX_TOTAL_BYTES: Final = 4 * 1024 * 1024
MAX_RULES: Final = 2000
MAX_RULES_PER_FILE: Final = 200
_REASON_CHARS: Final = 300


class RuleLoadError(Exception):
    """Error global al cargar reglas (directorio ilegible)."""


class RuleFileError(ValueError):
    """Un archivo o regla no es válido (``parse_rules_text`` sin lista de rechazos)."""


@dataclass(frozen=True)
class RejectedRule:
    file: str
    reason: str


# --- Comparadores -----------------------------------------------------------

_DASH_VARIANT = re.compile(r"(^|(?<=\s))-(?=[a-z0-9])")
_SLASH_VARIANT = re.compile(r"(^|(?<=\s))/(?=[a-z0-9])")


def _windash_variants(value: str) -> tuple[str, ...]:
    variants = [value, _DASH_VARIANT.sub("/", value), _SLASH_VARIANT.sub("-", value)]
    return tuple(dict.fromkeys(variants))


_TESTS: Final[dict[str, Callable[[str, str], bool]]] = {
    "eq": lambda view, v: view == v,
    "contains": lambda view, v: v in view,
    "startswith": lambda view, v: view.startswith(v),
    "endswith": lambda view, v: view.endswith(v),
}


@dataclass(frozen=True)
class Matcher:
    """Un comparador ``Campo|modificadores: valores`` ya compilado."""

    field: str
    op: str  # eq | contains | startswith | endswith | re | exists
    groups: tuple[tuple[str, ...], ...] = ()
    patterns: tuple[re.Pattern[str], ...] = ()
    require_all: bool = False
    cased: bool = False
    expect_exists: bool = True
    nodiacritics: bool = False

    def matches(self, obs: Observation) -> bool:
        present = self.field in obs.fields
        if self.op == "exists":
            return present == self.expect_exists
        if not present:
            return False
        view = obs.view(self.field, cased=self.cased, nodiacritics=self.nodiacritics)
        if self.op == "re":
            hits = (p.search(view) is not None for p in self.patterns)
        else:
            test = _TESTS[self.op]
            hits = (any(test(view, v) for v in group) for group in self.groups)
        return all(hits) if self.require_all else any(hits)


PLACEHOLDER_SYSTEMDRIVE: Final = "{systemdrive}"


def system_drive() -> str:
    """Unidad del sistema (p. ej. ``C:``) según ``winpaths.windows_dir()``; nunca variables de entorno."""
    try:
        drive = os.path.splitdrive(winpaths.windows_dir())[0]
    except OSError as exc:
        raise ValueError("No se pudo determinar la unidad del sistema.") from exc
    if len(drive) != 2 or drive[1] != ":":
        raise ValueError("No se pudo determinar la unidad del sistema.")
    return drive


def _substitute(value: str, *, is_regex: bool) -> str:
    """Sustituye ``{systemdrive}`` (escapado si va dentro de una expresión regular)."""
    if PLACEHOLDER_SYSTEMDRIVE not in value:
        return value
    drive = system_drive()
    return value.replace(PLACEHOLDER_SYSTEMDRIVE, re.escape(drive) if is_regex else drive)


def regex_patterns(rule: Rule, *, substitute: bool) -> list[tuple[str, bool]]:
    """Patrones ``re`` de una regla como ``(patrón, cased)``.

    Con ``substitute=False`` se devuelve la forma del archivo de reglas (la que
    se aprueba en el manifiesto, independiente de la máquina); con ``True``, la
    forma ya sustituida (``{systemdrive}``) que se compila.
    """
    out: list[tuple[str, bool]] = []
    for sel in rule.selections.values():
        for key, value in sel.items():
            try:
                _, mods = parse_matcher_key(key, rule.source)
                if "re" not in mods:
                    continue
                values = [value] if isinstance(value, str) else list(value)  # type: ignore[call-overload]
                cased = "cased" in mods
                out.extend((_substitute(v, is_regex=True) if substitute else v, cased) for v in values)
            except ValueError:
                continue
    return out


MANIFEST_NAME: Final = "regex_manifest.json"
MAX_MANIFEST_BYTES: Final = 1024 * 1024
_HEX64 = re.compile(r"[0-9a-f]{64}", re.ASCII)


def parse_manifest(data: bytes) -> frozenset[str]:
    """Lista JSON de huellas SHA-256 (hex) de patrones aprobados; ``ValueError`` si no es válida."""
    if len(data) > MAX_MANIFEST_BYTES:
        raise ValueError("el manifiesto es demasiado grande")
    try:
        items = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise ValueError("el manifiesto no es JSON válido") from None
    if not isinstance(items, list) or len(items) > 50_000:
        raise ValueError("el manifiesto debe ser una lista")
    if not all(isinstance(x, str) and _HEX64.fullmatch(x) for x in items):
        raise ValueError("el manifiesto solo admite huellas SHA-256 en hexadecimal minúscula")
    return frozenset(items)


def load_manifest(rules_dir: str, root: str) -> tuple[frozenset[str], RejectedRule | None]:
    """Lee ``regex_manifest.json`` con ``acl.open_verified_read``.

    Si falta o no es válido se devuelve un conjunto vacío (todas las reglas con
    ``re`` se rechazan) y el motivo.
    """
    path = os.path.join(rules_dir, MANIFEST_NAME)
    try:
        with acl.open_verified_read(path, root) as fh:
            data = fh.read(MAX_MANIFEST_BYTES + 1)
        return parse_manifest(data), None
    except (acl.InsecurePathError, OSError):
        return frozenset(), RejectedRule(MANIFEST_NAME, "manifiesto de expresiones inseguro o ilegible")
    except ValueError as exc:
        return frozenset(), RejectedRule(MANIFEST_NAME, _reason(str(exc)))


@lru_cache(maxsize=1024)
def _compile_pattern(pattern: str, cased: bool) -> re.Pattern[str]:
    return compile_safe(pattern, cased=cased)


def _compile_matcher(key: str, value: object, source: str) -> Matcher:
    name, mods = parse_matcher_key(key, source)
    if "exists" in mods:
        return Matcher(field=name, op="exists", expect_exists=bool(value))
    values = [value] if isinstance(value, str) else list(value)  # type: ignore[call-overload]
    cased = "cased" in mods
    nodiacritics = "nodiacritics" in mods
    require_all = "all" in mods
    if "re" in mods:
        return Matcher(
            field=name,
            op="re",
            patterns=tuple(_compile_pattern(_substitute(v, is_regex=True), cased) for v in values),
            require_all=require_all,
            cased=cased,
            nodiacritics=nodiacritics,
        )
    op = next((m for m in ("contains", "startswith", "endswith") if m in mods), "eq")
    groups: list[tuple[str, ...]] = []
    for v in values:
        norm = match_view(name, _substitute(v, is_regex=False), cased=cased)
        if nodiacritics:
            norm = fold_diacritics(norm)
        groups.append(_windash_variants(norm) if "windash" in mods else (norm,))
    return Matcher(
        field=name, op=op, groups=tuple(groups), require_all=require_all, cased=cased,
        nodiacritics=nodiacritics,
    )


@dataclass(frozen=True)
class CompiledRule:
    """Regla lista para evaluar."""

    rule: Rule
    selections: Mapping[str, tuple[Matcher, ...]]
    condition: conditions.Node
    providers: frozenset[str] = frozenset()

    @property
    def id(self) -> str:
        return self.rule.id

    def matches(self, obs: Observation) -> bool:
        """Evalúa la condición (sin correlación) con selecciones perezosas.

        Si la regla declara ``providers``, el de la observación debe coincidir
        exactamente (sin distinguir mayúsculas): un proveedor falsificado no
        activa la regla.
        """
        if self.providers and obs.provider.casefold() not in self.providers:
            return False
        cache: dict[str, bool] = {}

        def lookup(name: str) -> bool:
            result = cache.get(name)
            if result is None:
                result = all(m.matches(obs) for m in self.selections[name])
                cache[name] = result
            return result

        return conditions.evaluate(self.condition, lookup)


def compile_rule(rule: Rule) -> CompiledRule:
    """Compila una regla; lanza ``RegexLintError``/``ConditionError``/``ValueError``."""
    selections = {
        name: tuple(_compile_matcher(k, v, rule.source) for k, v in sel.items())
        for name, sel in rule.selections.items()
    }
    node = conditions.parse_condition(
        rule.condition, selections, allow_always=rule.source in SYNTHETIC_SOURCES
    )
    return CompiledRule(
        rule=rule,
        selections=selections,
        condition=node,
        providers=frozenset(p.casefold() for p in rule.providers),
    )


# --- Conjunto de reglas -------------------------------------------------------


@dataclass(frozen=True)
class RuleSet:
    """Reglas válidas y compiladas, más lo rechazado al cargarlas."""

    rules: tuple[CompiledRule, ...] = ()
    rejected: tuple[RejectedRule, ...] = ()
    disabled: frozenset[str] = frozenset()
    by_id: Mapping[str, CompiledRule] = field(default_factory=dict, repr=False, compare=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "by_id", {r.id: r for r in self.rules})

    def index(
        self, extra_disabled: Iterable[str] = ()
    ) -> dict[tuple[str, int], tuple[CompiledRule, ...]]:
        """Índice (origen, event_id) -> reglas activas (habilitadas y no desactivadas)."""
        off = self.disabled | frozenset(extra_disabled)
        active = [r for r in self.rules if r.rule.enabled and r.id not in off]
        active_ids = {r.id for r in active}
        out: dict[tuple[str, int], list[CompiledRule]] = {}
        for r in active:
            corr = r.rule.correlation
            if isinstance(corr, AfterCorrelation) and corr.rule not in active_ids:
                continue  # la regla de la que depende está desactivada
            for event_id in r.rule.event_ids:
                out.setdefault((r.rule.source, event_id), []).append(r)
        return {k: tuple(v) for k, v in out.items()}


def _describe_validation(exc: ValidationError) -> str:
    parts: list[str] = []
    for err in exc.errors(include_url=False, include_context=False, include_input=False)[:3]:
        loc = ".".join(str(x) for x in err["loc"])
        kind = err["type"]
        if kind == "value_error":
            msg = str(err["msg"]).removeprefix("Value error, ")
        elif kind == "extra_forbidden":
            msg = "campo no permitido"
        elif kind == "missing":
            msg = "campo obligatorio"
        elif kind.endswith("_type") or kind == "model_type":
            msg = "tipo de dato no válido"
        elif "too_long" in kind or "too_short" in kind:
            msg = "longitud no válida"
        else:
            msg = "valor no válido"
        parts.append(f"{loc}: {msg}" if loc else msg)
    return "; ".join(parts) or "regla no válida"


def _reason(text: str) -> str:
    return sanitize_text(text, _REASON_CHARS) or "regla no válida"


def parse_rules_text(
    text: bytes, origin: str, rejected: list[RejectedRule] | None = None
) -> list[Rule]:
    """Analiza el contenido de un archivo de reglas (sin ACL ni disco).

    Un archivo contiene una regla o un mapeo ``rules:`` con una lista. Si se
    pasa ``rejected``, las reglas inválidas se anotan ahí y se continúa; si no,
    se lanza ``RuleFileError`` ante el primer problema.
    """

    def fail(reason: str, rule_id: str = "") -> None:
        prefix = f"{rule_id}: " if rule_id else ""
        if rejected is None:
            raise RuleFileError(_reason(prefix + reason))
        rejected.append(RejectedRule(_reason(origin), _reason(prefix + reason)))

    try:
        data = load_strict(text)
    except StrictYamlError as exc:
        fail(str(exc))
        return []
    if not isinstance(data, dict):
        fail("el documento debe ser un mapeo")
        return []
    if "rules" in data:
        items = data["rules"]
        if len(data) != 1 or not isinstance(items, list):
            fail("'rules' debe ser la única clave y contener una lista")
            return []
        if len(items) > MAX_RULES_PER_FILE:
            fail(f"más de {MAX_RULES_PER_FILE} reglas en un archivo")
            return []
    else:
        items = [data]
    out: list[Rule] = []
    for item in items:
        rule_id = item.get("id", "") if isinstance(item, dict) else ""
        rule_id = rule_id if isinstance(rule_id, str) and RULE_ID_RE.fullmatch(rule_id) else ""
        try:
            out.append(Rule.model_validate(item))
        except ValidationError as exc:
            fail(_describe_validation(exc), rule_id)
        except RecursionError:
            fail("anidamiento excesivo", rule_id)
    return out


def build_ruleset(
    rules: Sequence[Rule],
    *,
    origins: Sequence[str] | None = None,
    disabled_ids: Iterable[str] = (),
    rejected: Iterable[RejectedRule] = (),
    regex_manifest: Iterable[str] = (),
) -> RuleSet:
    """Compila las reglas, descarta duplicados y valida las referencias ``after``.

    Cada patrón ``re`` debe superar el análisis estático Y figurar en
    ``regex_manifest`` (huellas de ``regexlint.pattern_digest``); si no, la regla
    se rechaza. En ejecución no se usan procesos ni relojes.
    """
    bad = list(rejected)
    compiled: dict[str, CompiledRule] = {}
    approved = frozenset(regex_manifest)
    for i, rule in enumerate(rules):
        origin = origins[i] if origins is not None else "<memoria>"
        if len(compiled) >= MAX_RULES:
            bad.append(RejectedRule(origin, f"{rule.id}: se superó el máximo de {MAX_RULES} reglas"))
            continue
        if rule.id in compiled:
            bad.append(RejectedRule(origin, f"{rule.id}: identificador duplicado"))
            continue
        if any(
            pattern_digest(pattern, cased) not in approved
            for pattern, cased in regex_patterns(rule, substitute=False)
        ):
            bad.append(
                RejectedRule(origin, f"{rule.id}: expresión regular no aprobada en {MANIFEST_NAME}")
            )
            continue
        try:
            compiled[rule.id] = compile_rule(rule)
        except (RegexLintError, conditions.ConditionError, ValueError, RecursionError) as exc:
            bad.append(RejectedRule(origin, _reason(f"{rule.id}: {exc}")))
    origin_of = {r.id: (origins[i] if origins else "<memoria>") for i, r in enumerate(rules)}
    for rule_id, cr in list(compiled.items()):
        corr = cr.rule.correlation
        if not isinstance(corr, AfterCorrelation):
            continue
        target = compiled.get(corr.rule)
        tcorr = target.rule.correlation if target is not None else None
        problem = ""
        if target is None:
            problem = "la regla referenciada no existe"
        elif not isinstance(tcorr, CountCorrelation):
            problem = "la regla referenciada no es de tipo count"
        elif tcorr.group_by != corr.group_by:
            problem = "group_by no coincide con el de la regla referenciada"
        if problem:
            del compiled[rule_id]
            bad.append(RejectedRule(origin_of[rule_id], f"{rule_id}: {problem}"))
    return RuleSet(
        rules=tuple(compiled.values()),
        rejected=tuple(bad),
        disabled=frozenset(disabled_ids),
    )


@dataclass(frozen=True)
class LoadResult:
    ruleset: RuleSet
    rejected: tuple[RejectedRule, ...]
    files_read: int = 0
    bytes_read: int = 0


def _read_file(path: str, root: str) -> bytes:
    with acl.open_verified_read(path, root) as fh:
        return fh.read(MAX_YAML_BYTES + 1)


def load_rules(rules_dir: str, root: str, *, disabled_ids: Iterable[str] = ()) -> LoadResult:
    """Carga los ``*.yml`` de ``rules_dir`` (sin recursión) verificando cada lectura."""
    try:
        with os.scandir(rules_dir) as it:
            names = sorted(
                e.name for e in it if e.name.lower().endswith(".yml") and not e.is_dir()
            )
    except OSError as exc:
        raise RuleLoadError(f"No se pudo listar el directorio de reglas: {exc}") from exc

    rejected: list[RejectedRule] = []
    rules: list[Rule] = []
    origins: list[str] = []
    total = 0
    files_read = 0
    for index, name in enumerate(names):
        if index >= MAX_FILES:
            rejected.append(RejectedRule(_reason(name), f"se superó el máximo de {MAX_FILES} archivos"))
            continue
        if total >= MAX_TOTAL_BYTES:
            rejected.append(RejectedRule(_reason(name), "se superó el tamaño total permitido"))
            continue
        try:
            data = _read_file(os.path.join(rules_dir, name), root)
        except (acl.InsecurePathError, OSError) as exc:
            _log.warning("Archivo de reglas rechazado (%s): %s", sanitize_text(name, 100), type(exc).__name__)
            rejected.append(RejectedRule(_reason(name), "archivo inseguro o ilegible"))
            continue
        files_read += 1
        total += len(data)
        if total > MAX_TOTAL_BYTES:
            rejected.append(RejectedRule(_reason(name), "se superó el tamaño total permitido"))
            continue
        parsed = parse_rules_text(data, name, rejected)
        rules.extend(parsed)
        origins.extend([name] * len(parsed))
    manifest: frozenset[str] = frozenset()
    if any(regex_patterns(rule, substitute=False) for rule in rules):  # solo si hace falta
        manifest, manifest_problem = load_manifest(rules_dir, root)
        if manifest_problem is not None:
            rejected.append(manifest_problem)
    ruleset = build_ruleset(
        rules, origins=origins, disabled_ids=disabled_ids, rejected=rejected, regex_manifest=manifest
    )
    for item in ruleset.rejected:
        _log.warning("Regla rechazada (%s): %s", item.file, item.reason)
    return LoadResult(ruleset, ruleset.rejected, files_read, total)


__all__: Sequence[Any] = (
    "CompiledRule",
    "LoadResult",
    "Matcher",
    "RejectedRule",
    "RuleFileError",
    "RuleLoadError",
    "RuleSet",
    "build_ruleset",
    "compile_rule",
    "load_rules",
    "parse_rules_text",
)
