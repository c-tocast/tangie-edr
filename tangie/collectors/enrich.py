"""Cruce por ProcessGuid de Sysmon: completa ``OriginalFileName`` en los eventos 3.

Sysmon 1 (creación de proceso) incluye ``OriginalFileName`` (de los metadatos del PE);
Sysmon 3 (conexión de red) no. Se recuerda ``ProcessGuid -> (OriginalFileName, Image)``
al ver un evento 1 y, al llegar un evento 3 del mismo proceso, se añade el campo
``OriginalFileName``. Así TG-NET-002 / TG-NET-004 detectan un LOLBin renombrado
(p. ej. ``mshta.exe`` copiado como ``upd.exe``).

Memoria acotada, porque el atacante controla el volumen de procesos: LRU de
``MAX_ENTRIES`` (50 000) entradas con TTL de 24 h; cada expulsión o caducidad se cuenta.
Si ``Image`` del evento 3 no coincide con la guardada para ese ``ProcessGuid`` no se
enriquece (``mismatches``). ``OriginalFileName`` lo controla quien compila el
ejecutable: puede provocar una falsa alarma, pero no ocultar una conexión.

Limitación: un proceso creado antes de arrancar el colector (o expulsado de la memoria)
no tiene entrada y su evento 3 queda sin ``OriginalFileName``.

Un solo hilo (el del colector de Sysmon): no usa bloqueos.
"""

from __future__ import annotations

import time
from collections import OrderedDict
from typing import Callable, Final, MutableMapping

MAX_ENTRIES: Final = 50_000
TTL_SECONDS: Final = 24 * 3600.0
_MAX_GUID: Final = 64
_MAX_NAME: Final = 260
_MAX_IMAGE: Final = 520
_NO_NAME: Final = frozenset({"", "-"})
# Binarios que vigilan TG-NET-002 y TG-NET-004 (en minúsculas).
WATCHED_NAMES: Final = frozenset(
    {"mshta.exe", "regsvr32.exe", "certutil.exe", "rundll32.exe", "bitsadmin.exe", "msiexec.exe"}
)


class ProcessGuidMap:
    """``ProcessGuid -> (OriginalFileName, Image)`` con LRU y TTL."""

    def __init__(
        self,
        *,
        max_entries: int = MAX_ENTRIES,
        ttl_seconds: float = TTL_SECONDS,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self._data: OrderedDict[str, tuple[str, str, float]] = OrderedDict()
        self._max = max_entries
        self._ttl = ttl_seconds
        self._monotonic = monotonic
        self.evictions = 0
        self.expired = 0
        self.mismatches = 0

    def __len__(self) -> int:
        return len(self._data)

    @staticmethod
    def _key(guid: str) -> str | None:
        guid = guid.strip().upper()
        return guid if 0 < len(guid) <= _MAX_GUID else None

    def remember(self, guid: str, original: str, image: str) -> bool:
        """Guarda la entrada solo si es un binario vigilado renombrado (``OriginalFileName``
        de la lista y distinto del nombre de ``Image``). Devuelve si se guardó.

        Así el atacante no puede llenar la memoria con procesos corrientes y los 50 000
        huecos se reservan a lo que las reglas TG-NET-002/004 necesitan.
        """
        key = self._key(guid)
        original = original.strip()
        if key is None or original in _NO_NAME:
            return False
        base = image.replace("/", "\\").rsplit("\\", 1)[-1].strip().casefold()
        if original.casefold() not in WATCHED_NAMES or original.casefold() == base:
            return False
        now = self._monotonic()
        self._data[key] = (original[:_MAX_NAME], image[:_MAX_IMAGE], now)
        self._data.move_to_end(key)
        while len(self._data) > self._max:
            self._data.popitem(last=False)
            self.evictions += 1
        return True

    def original_name(self, guid: str, image: str = "") -> str | None:
        """``OriginalFileName`` conocido del proceso (``None`` si no hay o ``Image`` no coincide)."""
        key = self._key(guid)
        if key is None:
            return None
        entry = self._data.get(key)
        if entry is None:
            return None
        original, known_image, stamp = entry
        if self._monotonic() - stamp >= self._ttl:
            del self._data[key]
            self.expired += 1
            return None
        if image and known_image and image[:_MAX_IMAGE].casefold() != known_image.casefold():
            self.mismatches += 1
            return None
        self._data.move_to_end(key)
        return original


class SysmonEnricher:
    """Aplica el cruce a los campos de eventos Sysmon 1 y 3 (se llama antes de crear la observación)."""

    def __init__(self, guids: ProcessGuidMap | None = None) -> None:
        self.guids = guids if guids is not None else ProcessGuidMap()

    def apply(self, event_id: int, fields: MutableMapping[str, str]) -> None:
        if event_id == 1:
            guid = fields.get("ProcessGuid")
            original = fields.get("OriginalFileName")
            if guid and original:
                self.guids.remember(guid, original, fields.get("Image", ""))
        elif event_id == 3 and "OriginalFileName" not in fields:
            guid = fields.get("ProcessGuid")
            if guid:
                name = self.guids.original_name(guid, fields.get("Image", ""))
                if name:
                    fields["OriginalFileName"] = name
