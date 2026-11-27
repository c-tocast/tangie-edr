"""Observación normalizada: la entrada del motor de detección.

El contenido de una observación lo controla, en parte, un atacante (líneas
de comandos, rutas, bloques de script, nombres de host, datos del registro e
incluso marcas de tiempo). Por eso la ingesta aplica límites estrictos:

* sustitutos Unicode aislados reparados una sola vez;
* límite de longitud por campo (ver ``fields.field_cap``); los campos
  truncados se anotan en ``truncated`` junto con su longitud y SHA-256 originales;
* como máximo 256 campos y nombres de campo con el formato ``^[A-Za-z][A-Za-z0-9_ ]{0,63}$``.
  Los campos que no cumplen se descartan (no se rechaza la observación entera:
  rechazarla permitiría cegar al motor inyectando un nombre raro) y se cuentan
  en ``dropped_fields``.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from types import MappingProxyType
from typing import Any, Final, Literal, Mapping, get_args

from tangie.detection.fields import MAX_FIELDS, field_cap
from tangie.detection.normalize import fold_diacritics, match_view

Source = Literal[
    "sysmon", "security", "system", "defender", "powershell", "arp", "persistence", "tamper"
]
SOURCES: Final[frozenset[str]] = frozenset(get_args(Source))

SYNTHETIC_SOURCES: Final[frozenset[str]] = frozenset({"arp", "persistence", "tamper"})
_FIELD_NAME_RE =re.compile(r"[A-Za-z][A-Za-z0-9_ ]{0,63}", re.ASCII)
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_ONE_US = timedelta(microseconds=1)
_INT64_MAX = 2**63 - 1
_MAX_META = 256


def _repair(text: str) -> str:
    """Sustituye los sustitutos aislados por U+FFFD (una sola vez)."""
    return text.encode("utf-16", "surrogatepass").decode("utf-16", "replace")


@dataclass(frozen=True)
class Observation:
    """Evento normalizado e inmutable (vista de ingesta, ya acotada)."""

    source: str
    channel: str
    provider: str
    event_id: int
    record_id: int | None
    time_utc: datetime
    fields: Mapping[str, str]
    truncated: frozenset[str] = field(default=frozenset(), init=False)
    dropped_fields: int = field(default=0, init=False)
    _raw: Mapping[str, tuple[int, str]] = field(default=MappingProxyType({}), init=False, repr=False, compare=False)
    _views: dict[tuple[str, bool, bool], str] = field(default_factory=dict, init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if not isinstance(self.source, str) or self.source not in SOURCES:
            raise ValueError("source no válido.")
        for name in ("channel", "provider"):
            value = getattr(self, name)
            if not isinstance(value, str):
                raise ValueError(f"{name} debe ser texto.")
            object.__setattr__(self, name, _repair(value)[:_MAX_META])
        if type(self.event_id) is not int or not 0 <= self.event_id <= 65535:
            raise ValueError("event_id debe ser un entero entre 0 y 65535.")
        if self.record_id is not None and (
            type(self.record_id) is not int or not 0 <= self.record_id <= _INT64_MAX
        ):
            raise ValueError("record_id no válido.")
        if self.record_id is None and self.source in SYNTHETIC_SOURCES:
            raise ValueError("Los orígenes sintéticos requieren record_id.")
        if (
            not isinstance(self.time_utc, datetime)
            or self.time_utc.tzinfo is None
            or self.time_utc.utcoffset() is None
        ):
            raise ValueError("time_utc debe incluir zona horaria.")
        try:
            object.__setattr__(self, "time_utc", self.time_utc.astimezone(timezone.utc))
        except (OverflowError, ValueError) as exc:
            raise ValueError("time_utc fuera de rango.") from exc
        if not isinstance(self.fields, Mapping):
            raise ValueError("fields debe ser un Mapping.")

        clean: dict[str, str] = {}
        raw: dict[str, tuple[int, str]] = {}
        dropped = 0
        for name, value in self.fields.items():
            if not isinstance(name, str) or not isinstance(value, str):
                raise ValueError("fields solo admite texto.")
            if len(clean) >= MAX_FIELDS or not _FIELD_NAME_RE.fullmatch(name):
                dropped += 1
                continue
            cap = field_cap(name)
            if len(value) > cap:
                # Se acota ANTES de reparar; longitud y hash del valor completo, una sola vez.
                digest = hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()
                raw[name] = (len(value), digest)
                value = value[:cap]
            clean[name] = _repair(value)
        object.__setattr__(self, "fields", MappingProxyType(clean))
        object.__setattr__(self, "truncated", frozenset(raw))
        object.__setattr__(self, "dropped_fields", dropped)
        object.__setattr__(self, "_raw", MappingProxyType(raw))

    # --- ayudantes -----------------------------------------------------

    def raw_len(self, name: str) -> int | None:
        """Longitud original de un campo (``None`` si el campo no existe)."""
        if name in self._raw:
            return self._raw[name][0]
        value = self.fields.get(name)
        return None if value is None else len(value)

    def raw_sha256(self, name: str) -> str | None:
        """SHA-256 del valor original si fue truncado; si no, ``None``."""
        entry = self._raw.get(name)
        return None if entry is None else entry[1]

    def view(self, name: str, *, cased: bool = False, nodiacritics: bool = False) -> str:
        """Vista de comparación (cacheada) del campo; cadena vacía si no existe.

        Con ``nodiacritics`` se aplica además NFD + sin marcas Mn + casefold.
        """
        value = self.fields.get(name)
        if value is None:
            return ""
        key = (name, cased, nodiacritics)
        cached = self._views.get(key)
        if cached is None:
            cached = match_view(name, value, cased=cased)
            if nodiacritics:
                cached = fold_diacritics(cached)
            self._views[key] = cached
        return cached

    def event_uid(self) -> str:
        """Identificador determinista (32 hex) para que releer un evento no lo duplique.

        SHA-256 de las partes ``source, channel, provider, record_id, ticks,
        event_id``, cada una con prefijo de longitud (``len:valor``) y unidas por
        ``\\x00`` (sin ambigüedad aunque un valor contenga ``|``). ``ticks`` son
        intervalos de 100 ns desde 1970-01-01 UTC (la resolución real es de 1 µs).
        Los orígenes sintéticos (arp, persistence, tamper) exigen ``record_id``.
        """
        ticks = ((self.time_utc - _EPOCH) // _ONE_US) * 10
        rid = "-" if self.record_id is None else str(self.record_id)
        parts = (self.source, self.channel, self.provider, rid, str(ticks), str(self.event_id))
        text = "\x00".join(f"{len(p.encode('utf-8', 'replace'))}:{p}" for p in parts)
        return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:32]



def make_observation(
    source: str,
    event_id: int,
    fields: Mapping[str, Any],
    *,
    time_utc: datetime,
    channel: str = "",
    provider: str = "",
    record_id: int | None = None,
) -> Observation:
    """Atajo para construir observaciones (pruebas y colectores sintéticos)."""
    return Observation(
        source=source,
        channel=channel,
        provider=provider,
        event_id=event_id,
        record_id=record_id,
        time_utc=time_utc,
        fields=fields,
    )
