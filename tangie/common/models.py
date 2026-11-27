"""Modelos de dominio comunes: severidad, categoría y evento."""

from __future__ import annotations

import re
import unicodedata
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import IntEnum, StrEnum
from types import MappingProxyType
from typing import Any, Mapping

_EVENT_ID_RE = re.compile(r"^[0-9a-f]{32}$")
_SPACE_MAP = {ord(c): " " for c in ("\r", "\n", "\t", "\u2028", "\u2029", "\x85")}
_DROP_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn"})


def _strip_accents(text: str) -> str:
    nfd = unicodedata.normalize("NFD", text)
    return "".join(c for c in nfd if unicodedata.category(c) != "Mn")


class Severity(IntEnum):
    """Severidad de un evento o alerta."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label_es(self) -> str:
        """Etiqueta en español."""
        return _SEVERITY_LABELS[self]

    @classmethod
    def from_str(cls, value: str) -> "Severity":
        """Convierte un nombre en inglés o una etiqueta en español (sin distinguir mayúsculas)."""
        if not isinstance(value, str):
            raise ValueError(f"Severidad no válida: {value!r}")
        key = _strip_accents(value.strip()).casefold()
        for sev in cls:
            if key == sev.name.casefold() or key == _strip_accents(sev.label_es).casefold():
                return sev
        raise ValueError(f"Severidad no válida: {value!r}")


_SEVERITY_LABELS: dict[Severity, str] = {
    Severity.INFO: "Info",
    Severity.LOW: "Baja",
    Severity.MEDIUM: "Media",
    Severity.HIGH: "Alta",
    Severity.CRITICAL: "Crítica",
}


class Category(StrEnum):
    """Categoría funcional de un evento."""

    PROCESOS = "procesos"
    RED = "red"
    PERSISTENCIA = "persistencia"
    IDENTIDAD = "identidad"
    MALWARE = "malware"
    SCRIPTS = "scripts"
    MANIPULACION = "manipulacion"
    VULNERABILIDADES = "vulnerabilidades"
    CONFIGURACION = "configuracion"
    DISPOSITIVOS = "dispositivos"
    SISTEMA = "sistema"

    @property
    def label_es(self) -> str:
        """Etiqueta en español para mostrar."""
        return _CATEGORY_LABELS[self.value]


_CATEGORY_LABELS: dict[str, str] = {
    "procesos": "Procesos",
    "red": "Red",
    "persistencia": "Persistencia",
    "identidad": "Identidad",
    "malware": "Malware",
    "scripts": "Scripts",
    "manipulacion": "Manipulación",
    "vulnerabilidades": "Vulnerabilidades",
    "configuracion": "Configuración",
    "dispositivos": "Dispositivos",
    "sistema": "Sistema",
}


def sanitize_text(value: Any, max_len: int = 1024) -> str:
    """Normaliza texto no confiable.

    Acota la entrada, convierte a ``str`` de forma segura, reemplaza
    sustitutos aislados, convierte saltos/tabuladores/separadores a espacio,
    elimina caracteres de categorías Cc, Cf, Cs, Co y Cn, recorta espacios y
    trunca a ``max_len`` (añadiendo "…" si hubo truncado).
    """
    try:
        text = value if isinstance(value, str) else str(value)
    except Exception:  # noqa: BLE001 - __str__ arbitrario de objetos no confiables
        return "<no imprimible>"
    text = text[: max(max_len, 0) * 4]
    text = text.encode("utf-16", "surrogatepass").decode("utf-16", "replace")
    text = text.translate(_SPACE_MAP)
    text = "".join(c for c in text if unicodedata.category(c) not in _DROP_CATEGORIES)
    text = text.strip()
    if len(text) > max_len:
        text = text[: max_len - 1].rstrip() + "…" if max_len > 0 else ""
    return text


_MAX_DETAILS = 64


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _new_id() -> str:
    return uuid.uuid4().hex


@dataclass(frozen=True)
class Event:
    """Evento de seguridad inmutable con campos saneados."""

    source: str
    category: Category
    severity: Severity
    title: str
    details: Mapping[str, str]
    event_id: str = field(default_factory=_new_id)
    timestamp_utc: datetime = field(default_factory=_utc_now)

    def __post_init__(self) -> None:
        if not isinstance(self.timestamp_utc, datetime):
            raise ValueError("timestamp_utc debe ser un datetime.")
        if self.timestamp_utc.tzinfo is None or self.timestamp_utc.utcoffset() is None:
            raise ValueError(
                "timestamp_utc debe incluir zona horaria (no se admiten fechas ingenuas)."
            )
        if not isinstance(self.event_id, str) or not _EVENT_ID_RE.fullmatch(self.event_id):
            raise ValueError("event_id debe ser 32 caracteres hexadecimales en minúscula.")
        if not isinstance(self.details, Mapping):
            raise ValueError("details debe ser un Mapping.")
        if len(self.details) > _MAX_DETAILS:
            raise ValueError(f"details admite como máximo {_MAX_DETAILS} entradas.")
        if isinstance(self.severity, Severity):
            severity = self.severity
        elif type(self.severity) is int:
            severity = Severity(self.severity)
        else:
            raise ValueError("severity debe ser Severity o int.")
        if not isinstance(self.category, str):
            raise ValueError("category debe ser Category o str.")
        category = Category(self.category)

        clean: dict[str, str] = {}
        for k, v in self.details.items():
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

        object.__setattr__(self, "timestamp_utc", self.timestamp_utc.astimezone(timezone.utc))
        object.__setattr__(self, "category", category)
        object.__setattr__(self, "severity", severity)
        object.__setattr__(self, "title", sanitize_text(self.title, 256))
        object.__setattr__(self, "source", sanitize_text(self.source, 64))
        object.__setattr__(self, "details", MappingProxyType(clean))

    def to_dict(self) -> dict[str, Any]:
        """Serializa el evento a tipos básicos."""
        return {
            "event_id": self.event_id,
            "timestamp_utc": self.timestamp_utc.isoformat(),
            "source": self.source,
            "category": self.category.value,
            "severity": int(self.severity),
            "title": self.title,
            "details": dict(self.details),
        }
