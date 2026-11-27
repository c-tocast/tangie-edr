"""Contratos comunes de los colectores: salud, protocolo del colector y destino (sink).

El ``Sink`` lo implementa la canalización (H1g): recibe las observaciones y los
marcadores de lectura. ``submit_observation`` devuelve ``False`` cuando hay
contrapresión (cola llena): el colector NO avanza el marcador y reintenta el mismo
evento más tarde; nunca lo descarta.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from datetime import datetime
from typing import Callable, Final, Literal, Protocol, runtime_checkable

from tangie.detection.observation import Observation
from tangie.storage.records import DeviceRecord, PersistenceRecord

CollectorState = Literal["running", "degraded", "stopped", "failed"]
STATES: Final[frozenset[str]] = frozenset({"running", "degraded", "stopped", "failed"})


@dataclass(frozen=True)
class CollectorHealth:
    """Estado y contadores de un colector (instantánea inmutable)."""

    name: str
    state: CollectorState
    reason: str = ""  # motivo en español cuando no está en marcha o está degradado
    events: int = 0  # eventos entregados al destino (observaciones reales)
    dropped_fields: int = 0  # campos descartados por la ingesta (nombre o límite)
    render_errors: int = 0  # eventos que no se pudieron leer por la vía rápida
    parse_errors: int = 0  # fallos al analizar el XML de respaldo (el evento se emite igual)
    gaps: int = 0  # marcadores perdidos / huecos en el registro
    spoofed: int = 0  # eventos con proveedor o escritor no esperado (falsificados)
    backpressure_waits: int = 0  # esperas por contrapresión del destino
    last_event_utc: datetime | None = None
    user_writable: bool | None = None  # ¿pueden escribir cuentas sin privilegios en el canal?
    synthetic_dropped: int = 0  # observaciones sintéticas perdidas por desbordar la cola local
    writer_unverified: int = 0  # eventos cuyo proceso escritor no se pudo comprobar
    enrich_evictions: int = 0  # entradas del cruce por ProcessGuid expulsadas por el límite (LRU)
    enrich_expired: int = 0  # entradas del cruce por ProcessGuid caducadas (TTL)
    # Códigos estructurados de degradación (el servicio los usa para sus alertas; ``reason`` es solo
    # para mostrar): ``writer_unverifiable``, ``workers_saturated``, ``snapshot_partial``.
    codes: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        if self.state not in STATES:
            raise ValueError("state no válido.")


class RateLimitedLog:
    """Registro con tope (``per_minute`` mensajes por minuto) y resumen de lo suprimido.

    El contenido de los eventos lo controla el atacante: sin tope, un flujo de eventos
    ilegibles llenaría el registro de Tangie. Los mensajes suprimidos se cuentan y se
    resumen al abrirse la ventana siguiente.
    """

    def __init__(
        self,
        logger: logging.Logger,
        per_minute: int = 10,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self._log = logger
        self._limit = per_minute
        self._mono = monotonic
        self._window = monotonic()
        self._used = 0
        self.suppressed = 0  # total acumulado
        self._pending = 0

    def warning(self, msg: str, *args: object, exc_info: bool = False) -> None:
        now = self._mono()
        if now - self._window >= 60.0:
            if self._pending:
                self._log.warning("%d mensajes de aviso suprimidos por límite de ritmo.", self._pending)
            self._window, self._used, self._pending = now, 0, 0
        if self._used >= self._limit:
            self.suppressed += 1
            self._pending += 1
            return
        self._used += 1
        self._log.warning(msg, *args, exc_info=exc_info)


@runtime_checkable
class Sink(Protocol):
    """Destino de lo que producen los colectores (lo implementa la canalización)."""

    def submit_observation(self, obs: Observation) -> bool:
        """Entrega una observación. ``False`` = contrapresión: reintentar sin avanzar el marcador."""
        ...

    def submit_bookmark(self, channel: str, xml: str) -> bool:
        """Entrega el marcador del canal (el escritor lo confirma junto con los eventos previos)."""
        ...


@runtime_checkable
class RecordSink(Sink, Protocol):
    """``Sink`` que además acepta registros de inventario (H1f: dispositivos y persistencia).

    Los registros son upserts idempotentes: ``False`` = contrapresión (el colector deja de enviar
    en este ciclo y los vuelve a enviar en el siguiente; no hay reintento por registro).
    """

    def submit_record(self, record: DeviceRecord | PersistenceRecord) -> bool:
        """Entrega un ``DeviceRecord`` o un ``PersistenceRecord`` al escritor."""
        ...


@runtime_checkable
class Collector(Protocol):
    """Un colector con su propio hilo."""

    name: str

    def start(self) -> None: ...

    def stop(self, timeout: float = 5.0) -> None: ...

    def alive(self) -> bool:
        """¿Sigue vivo su hilo? Es la comprobación fiable tras ``stop`` (``health`` puede adelantarse)."""
        ...

    def health(self) -> CollectorHealth: ...
