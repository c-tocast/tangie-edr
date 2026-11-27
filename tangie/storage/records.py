"""Registros inmutables que se envían al escritor por lotes.

Todo texto externo se sanea con ``models.sanitize_text``; los identificadores
con formato fijo se rechazan si no lo cumplen.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from enum import StrEnum
from types import MappingProxyType
from typing import Any, Literal, Mapping, get_args

from tangie.common.models import Category, Event, Severity, sanitize_text

_RULE_ID_RE = re.compile(r"TG-[A-Z]{2,4}-[0-9]{3}", re.ASCII)
_TECHNIQUE_RE = re.compile(r"T[0-9]{4}(\.[0-9]{3})?", re.ASCII)
_HEX64_RE = re.compile(r"[0-9a-fA-F]{64}", re.ASCII)
_EVENT_ID_RE = re.compile(r"[0-9a-f]{32}", re.ASCII)
_MAC_RE = re.compile(r"[0-9a-f]{12}", re.ASCII)

_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_ONE_MS = timedelta(milliseconds=1)
_INT64_MAX = 2**63 - 1

MAX_ENTRIES = 64
MAX_BOOKMARK_XML = 65536

PersistenceKind = Literal[
    "run_key", "service", "scheduled_task", "startup_folder", "wmi_subscription"
]
PERSISTENCE_KINDS: frozenset[str] = frozenset(get_args(PersistenceKind))


class AlertStatus(StrEnum):
    """Estados de una alerta."""

    NUEVA = "nueva"
    REVISADA = "revisada"
    RESUELTA = "resuelta"
    FALSO_POSITIVO = "falso_positivo"


OPEN_STATUSES = (AlertStatus.NUEVA, AlertStatus.REVISADA)
CLOSED_STATUSES = (AlertStatus.RESUELTA, AlertStatus.FALSO_POSITIVO)


def to_ms(value: datetime) -> int:
    """Milisegundos UTC desde la época para un datetime con zona horaria."""
    return (value.astimezone(timezone.utc) - _EPOCH) // _ONE_MS


def utc_now() -> datetime:
    """Hora actual UTC con zona horaria."""
    return datetime.now(timezone.utc)


def _setattr(obj: object, name: str, value: Any) -> None:
    object.__setattr__(obj, name, value)


def _text(value: Any, name: str, max_len: int, *, required: bool = False) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{name} debe ser texto.")
    clean = sanitize_text(value, max_len)
    if required and not clean:
        raise ValueError(f"{name} no puede estar vacío.")
    return clean


def _utc(value: Any, name: str) -> datetime:
    if not isinstance(value, datetime):
        raise ValueError(f"{name} debe ser un datetime.")
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{name} debe incluir zona horaria (no se admiten fechas ingenuas).")
    try:
        return value.astimezone(timezone.utc)
    except (OverflowError, ValueError) as exc:
        raise ValueError(f"{name} está fuera de rango.") from exc


def _int(value: Any, name: str, low: int, high: int) -> int:
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"{name} debe ser un entero entre {low} y {high}.")
    return value


def _severity(value: Any) -> Severity:
    if isinstance(value, Severity):
        return value
    if type(value) is int:
        return Severity(value)
    raise ValueError("severity debe ser Severity o int.")


def _category(value: Any) -> Category:
    if not isinstance(value, str):
        raise ValueError("category debe ser Category o str.")
    return Category(value)


def _hex64(value: Any, name: str) -> str:
    if not isinstance(value, str) or not _HEX64_RE.fullmatch(value):
        raise ValueError(f"{name} debe ser 64 caracteres hexadecimales.")
    return value.lower()


def _mapping(value: Any, name: str) -> Mapping[str, str]:
    """Sanea un mapeo igual que ``Event.details`` (claves ≤64, valores ≤4096, ≤64 entradas)."""
    if not isinstance(value, Mapping):
        raise ValueError(f"{name} debe ser un Mapping.")
    if len(value) > MAX_ENTRIES:
        raise ValueError(f"{name} admite como máximo {MAX_ENTRIES} entradas.")
    clean: dict[str, str] = {}
    for k, v in value.items():
        key = sanitize_text(k, 64)
        if key in clean:
            n = 2
            while True:
                suffix = f"#{n}"
                candidate = key[: 64 - len(suffix)] + suffix
                if candidate not in clean:
                    key = candidate
                    break
                n += 1
        clean[key] = sanitize_text(v, 4096)
    return MappingProxyType(clean)


MAX_DETAILS_TOTAL = 65536
_TRUNCATED_KEY = "_truncated"


def _cap_mapping(details: dict[str, str]) -> dict[str, str]:
    """Acota el tamaño total de un mapeo (64 KiB) truncando valores de forma determinista."""
    total = sum(len(k) + len(v) for k, v in details.items())
    if total <= MAX_DETAILS_TOTAL:
        return details
    keys_len = sum(len(k) for k in details)
    per_value = max(16, (MAX_DETAILS_TOTAL - keys_len - 256) // max(len(details), 1))
    capped = {
        k: (v if len(v) <= per_value else v[: per_value - 1] + "…") for k, v in details.items()
    }
    if len(capped) >= MAX_ENTRIES and _TRUNCATED_KEY not in capped:
        capped.popitem()  # se sacrifica la última entrada para dejar sitio a la marca
    capped[_TRUNCATED_KEY] = "1"
    return capped


def _cap_details(event: Event) -> Event:
    """Acota ``details`` de un evento a 64 KiB."""
    details = dict(event.details)
    capped = _cap_mapping(details)
    return event if capped is details else replace(event, details=capped)


@dataclass(frozen=True)
class EventRecord:
    """Evento más los metadatos de origen necesarios para escribirlo.

    La hora de recepción (``received_ms``) NO la aporta el llamador: la fija el escritor.
    """

    event: Event
    channel: str | None = None
    record_id: int | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.event, Event):
            raise ValueError("event debe ser un Event.")
        if self.channel is not None:
            _setattr(self, "channel", _text(self.channel, "channel", 256, required=True))
        if self.record_id is not None:
            _int(self.record_id, "record_id", 0, _INT64_MAX)
        if self.record_id is not None and self.channel is None:
            raise ValueError("record_id requiere channel.")
        _setattr(self, "event", _cap_details(self.event))


@dataclass(frozen=True)
class AlertRecord:
    """Alerta generada por el motor de detección."""

    rule_id: str
    title: str
    category: Category
    severity: Severity
    group_key_hash: str
    first_seen: datetime
    last_seen: datetime
    mitre_tactic: str = ""
    mitre_technique: str = ""
    recommendation: str = ""
    event_id: str | None = None
    evidence: Mapping[str, str] = field(default_factory=dict)
    is_tamper: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.rule_id, str) or not _RULE_ID_RE.fullmatch(self.rule_id):
            raise ValueError("rule_id no válido: se espera p. ej. TG-ABC-001.")
        if not isinstance(self.mitre_technique, str) or (
            self.mitre_technique and not _TECHNIQUE_RE.fullmatch(self.mitre_technique)
        ):
            raise ValueError("mitre_technique no válido: se espera p. ej. T1059 o T1059.001.")
        if self.event_id is not None and (
            not isinstance(self.event_id, str) or not _EVENT_ID_RE.fullmatch(self.event_id)
        ):
            raise ValueError("event_id debe ser 32 caracteres hexadecimales en minúscula.")
        if type(self.is_tamper) is not bool:
            raise ValueError("is_tamper debe ser bool.")
        first = _utc(self.first_seen, "first_seen")
        last = _utc(self.last_seen, "last_seen")
        if last < first:
            raise ValueError("last_seen no puede ser anterior a first_seen.")
        _setattr(self, "title", _text(self.title, "title", 200, required=True))
        _setattr(self, "category", _category(self.category))
        _setattr(self, "severity", _severity(self.severity))
        _setattr(self, "mitre_tactic", _text(self.mitre_tactic, "mitre_tactic", 16))
        _setattr(
            self, "recommendation", _text(self.recommendation, "recommendation", 2000)
        )
        _setattr(self, "group_key_hash", _hex64(self.group_key_hash, "group_key_hash"))
        _setattr(self, "first_seen", first)
        _setattr(self, "last_seen", last)
        _setattr(
            self, "evidence", MappingProxyType(_cap_mapping(dict(_mapping(self.evidence, "evidence"))))
        )


def _normalize_mac(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError("mac debe ser texto.")
    stripped = value.strip().lower()
    if len(stripped) > 17:
        raise ValueError("mac no válida.")
    digits = re.sub(r"[-:.]", "", stripped)
    if not _MAC_RE.fullmatch(digits):
        raise ValueError("mac no válida: se esperan 12 dígitos hexadecimales.")
    return ":".join(digits[i : i + 2] for i in range(0, 12, 2))


@dataclass(frozen=True)
class DeviceRecord:
    """Dispositivo visto en la red local."""

    ip: str
    mac: str
    hostname: str | None = None
    seen_utc: datetime = field(default_factory=utc_now)

    def __post_init__(self) -> None:
        if not isinstance(self.ip, str) or len(self.ip) > 45:
            raise ValueError("ip no válida.")
        try:
            addr = ipaddress.ip_address(self.ip.strip())
        except ValueError as exc:
            raise ValueError("ip no válida.") from exc
        if getattr(addr, "scope_id", None):
            raise ValueError("ip no válida: no se admiten identificadores de ámbito.")
        _setattr(self, "ip", str(addr))
        _setattr(self, "mac", _normalize_mac(self.mac))
        if self.hostname is not None:
            clean = _text(self.hostname, "hostname", 253)
            _setattr(self, "hostname", clean or None)
        _setattr(self, "seen_utc", _utc(self.seen_utc, "seen_utc"))


@dataclass(frozen=True)
class PersistenceRecord:
    """Elemento de persistencia observado (clave de registro, servicio, tarea...)."""

    kind: PersistenceKind
    key: str
    value_sha256: str
    data: str = ""
    seen_utc: datetime = field(default_factory=utc_now)

    def __post_init__(self) -> None:
        if not isinstance(self.kind, str) or self.kind not in PERSISTENCE_KINDS:
            raise ValueError("kind no válido para un elemento de persistencia.")
        _setattr(self, "key", _text(self.key, "key", 1024, required=True))
        _setattr(self, "value_sha256", _hex64(self.value_sha256, "value_sha256"))
        _setattr(self, "data", _text(self.data, "data", 16384))
        _setattr(self, "seen_utc", _utc(self.seen_utc, "seen_utc"))


@dataclass(frozen=True)
class BookmarkRecord:
    """Marcador de lectura de un canal de eventos.

    El XML no se trunca (quedaría inválido): si supera el límite se rechaza.
    """

    channel: str
    bookmark_xml: str

    def __post_init__(self) -> None:
        if not isinstance(self.bookmark_xml, str):
            raise ValueError("bookmark_xml debe ser texto.")
        if len(self.bookmark_xml) > MAX_BOOKMARK_XML:
            raise ValueError(f"bookmark_xml excede {MAX_BOOKMARK_XML} caracteres.")
        _setattr(self, "channel", _text(self.channel, "channel", 256, required=True))
        xml = sanitize_text(self.bookmark_xml, MAX_BOOKMARK_XML)
        if not xml:
            raise ValueError("bookmark_xml no puede estar vacío.")
        _setattr(self, "bookmark_xml", xml)


WriteItem = EventRecord | AlertRecord | DeviceRecord | PersistenceRecord | BookmarkRecord
