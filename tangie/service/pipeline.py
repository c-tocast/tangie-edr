"""Canalización: observaciones de los colectores -> motor de detección -> escritor (H1g).

``Pipeline`` implementa ``Sink`` y ``RecordSink`` (``collectors/base.py``):

* Equidad por origen: cada origen (sysmon, security, system, defender, powershell, arp, persistence,
  tamper) tiene un cubo de fichas propio; una inundación de uno (p. ej. el 4104 de PowerShell) agota
  SU cubo y recibe contrapresión (``False``: el colector reintenta el mismo evento), sin quitar fichas
  a los demás. El origen ``tamper`` tiene un mínimo garantizado (cubo generoso y exento del límite
  blando de la cola del escritor, que reserva el 20 % de la cola para él y para las alertas).
* Cada observación aceptada se evalúa UNA vez (``engine.evaluate``) y produce un ``EventRecord``
  (severidad = máxima de sus alertas, mínimo Info) seguido de sus ``AlertRecord``. Si el escritor
  rechaza algún registro se devuelve ``False`` y los registros pendientes se guardan en una caché
  (clave: ``event_uid``) para que el reintento NO vuelva a evaluar ni duplique alertas.
* Política de presión (SEC-01): con presión (nivel 1 o 2) solo se descartan los eventos Info/Low (el
  marcador avanza); los de severidad >= Media se aceptan siempre y usan la reserva de las alertas, así
  que la presión nunca bloquea un canal. Los Media+ tienen un TOPE (SEC-13): el escritor usa solo el 40 %
  de la reserva para ellos y, con presión, cada origen tiene un cupo de bytes/s; lo que lo excede (o un
  SQLITE_FULL real) se descarta sin esperar, el canal se marca (taint) y el servicio lo relee.
* Los marcadores (``BookmarkRecord``) y los registros de inventario se encolan en el mismo FIFO del
  escritor: un marcador nunca se confirma antes que los eventos enviados antes.
"""

from __future__ import annotations

import logging
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Callable, Final, Mapping

from tangie.common.models import Event, Severity
from tangie.detection.categorize import describe
from tangie.detection.engine import DetectionEngine
from tangie.detection.observation import SOURCES, SYNTHETIC_SOURCES, Observation
from tangie.storage.records import (
    AlertRecord,
    BookmarkRecord,
    DeviceRecord,
    EventRecord,
    PersistenceRecord,
)
from tangie.storage.writer import SUBMIT_ACCEPTED, SUBMIT_PRESSURE, BatchWriter, _estimate_size

log = logging.getLogger("tangie.service.pipeline")

MAX_DETAILS: Final = 63  # Event admite 64 entradas; una queda para "_omitidos"
SUBMIT_TIMEOUT: Final = 0.05
MAX_CACHE: Final = 256
SOFT_QUEUE_RATIO: Final = 0.8
# SEC-13: con presión (nivel >= 1) los eventos Media+ de cada origen no sintético tienen un cupo de
# bytes/s (256 KiB/s sostenidos, ráfaga de 1 MiB) para que un canal inundado no se coma el tope de la
# reserva (el 40 % de la reserva de alertas, ver ``retention.important_ceiling``). Es conservador: un
# evento Media+ típico pesa ~1-4 KiB, o sea cientos por segundo y origen. El exceso se descarta SIN
# bloquear la cola: la canalización avisa al escritor, que marca el canal para releerlo después.
IMPORTANT_BYTES_PER_SECOND: Final = 256 * 1024
IMPORTANT_BYTES_BURST: Final = 1024 * 1024


@dataclass(frozen=True)
class Quota:
    """Cubo de fichas de un origen: ``rate`` observaciones/s sostenidas y ráfagas de ``burst``."""

    rate: float
    burst: int
    guaranteed: bool = False  # mínimo garantizado: exento del límite blando de la cola

    def __post_init__(self) -> None:
        if self.rate <= 0 or self.burst < 1:
            raise ValueError("Cuota no válida.")


DEFAULT_QUOTAS: Final[Mapping[str, Quota]] = {
    "sysmon": Quota(400.0, 2000),
    "security": Quota(200.0, 1000),
    "system": Quota(100.0, 500),
    "defender": Quota(50.0, 200),
    "powershell": Quota(100.0, 500),
    "arp": Quota(50.0, 256),
    "persistence": Quota(100.0, 400),
    "tamper": Quota(50.0, 200, guaranteed=True),
}


class _Bucket:
    def __init__(self, quota: Quota, now: float) -> None:
        self.rate = quota.rate
        self.capacity = float(quota.burst)
        self.tokens = self.capacity
        self.last = now

    def take(self, now: float, cost: float = 1.0) -> bool:
        self.tokens = min(self.capacity, self.tokens + max(0.0, now - self.last) * self.rate)
        self.last = now
        if self.tokens >= cost:
            self.tokens -= cost
            return True
        return False


@dataclass
class _Pending:
    """Registros de una observación ya evaluada y lo que falta por entregar."""

    records: list[EventRecord | AlertRecord]
    done: list[bool]
    severity: Severity
    source: str
    charged: bool = False  # el cupo de bytes Media+ ya se cobró (los reintentos no cobran dos veces)


@dataclass
class PipelineStats:
    """Contadores de la canalización (instantánea)."""

    accepted: int = 0
    throttled: dict[str, int] = field(default_factory=dict)
    queue_limited: int = 0
    backpressure: int = 0  # entregas aplazadas porque el escritor rechazó un registro
    pressure_dropped: int = 0  # eventos Info/Low descartados por presión (el marcador avanza)
    important_throttled: int = 0  # eventos Media+ descartados por el cupo de bytes (canal marcado)
    alerts: int = 0
    build_errors: int = 0
    bookmarks_invalid: int = 0
    records_rejected: int = 0
    cache_evicted: int = 0


def _details(obs: Observation) -> dict[str, str]:
    items = list(obs.fields.items())
    if len(items) <= MAX_DETAILS + 1:
        return dict(items)
    out = dict(items[:MAX_DETAILS])
    out["_omitidos"] = str(len(items) - MAX_DETAILS)
    return out


class Pipeline:
    """Destino de los colectores (ver el docstring del módulo)."""

    def __init__(
        self,
        engine: DetectionEngine,
        writer: BatchWriter,
        *,
        quotas: Mapping[str, Quota] | None = None,
        queue_capacity: int = 10000,
        soft_queue_ratio: float = SOFT_QUEUE_RATIO,
        mono: Callable[[], float] = time.monotonic,
    ) -> None:
        merged = dict(DEFAULT_QUOTAS)
        merged.update(quotas or {})
        unknown = set(merged) - SOURCES
        if unknown:
            raise ValueError(f"Orígenes de cuota desconocidos: {sorted(unknown)}")
        if queue_capacity < 1 or not 0.0 < soft_queue_ratio <= 1.0:
            raise ValueError("Parámetros de cola no válidos.")
        self._engine = engine
        self._writer = writer
        self._quotas = merged
        self._mono = mono
        self._soft_limit = max(1, int(queue_capacity * soft_queue_ratio))
        self._lock = threading.Lock()
        start = mono()
        self._buckets = {name: _Bucket(q, start) for name, q in merged.items()}
        byte_quota = Quota(float(IMPORTANT_BYTES_PER_SECOND), IMPORTANT_BYTES_BURST)
        self._byte_buckets = {
            name: _Bucket(byte_quota, start) for name in merged if name not in SYNTHETIC_SOURCES
        }
        self._cache: OrderedDict[str, _Pending] = OrderedDict()
        self._stats = PipelineStats()

    # ------------------------------------------------------------------ estado
    def stats(self) -> PipelineStats:
        with self._lock:
            return PipelineStats(
                accepted=self._stats.accepted,
                throttled=dict(self._stats.throttled),
                queue_limited=self._stats.queue_limited,
                backpressure=self._stats.backpressure,
                pressure_dropped=self._stats.pressure_dropped,
                important_throttled=self._stats.important_throttled,
                alerts=self._stats.alerts,
                build_errors=self._stats.build_errors,
                bookmarks_invalid=self._stats.bookmarks_invalid,
                records_rejected=self._stats.records_rejected,
                cache_evicted=self._stats.cache_evicted,
            )

    def _bump(self, name: str, amount: int = 1) -> None:
        with self._lock:
            setattr(self._stats, name, getattr(self._stats, name) + amount)

    # ------------------------------------------------------------- Sink
    def submit_observation(self, obs: Observation) -> bool:
        uid = obs.event_uid()
        with self._lock:
            pending = self._cache.get(uid)
            if pending is not None:
                self._cache.move_to_end(uid)
        if pending is None:
            if not self._admit(obs.source):
                return False
            pending = self._build(obs, uid)
            if pending is None:
                return True  # no se puede almacenar y reintentar no ayuda: no se bloquea el canal
            with self._lock:
                self._stats.accepted += 1
                self._cache[uid] = pending
                while len(self._cache) > MAX_CACHE:
                    self._cache.popitem(last=False)
                    self._stats.cache_evicted += 1
        done = self._deliver(pending)
        if done:
            with self._lock:
                self._cache.pop(uid, None)
        return done

    def submit_bookmark(self, channel: str, xml: str) -> bool:
        try:
            record = BookmarkRecord(channel, xml)
        except ValueError:
            self._bump("bookmarks_invalid")
            log.warning("Se descartó un marcador no válido (canal %s).", channel[:64] if isinstance(channel, str) else "?")
            return True  # reintentar no lo arregla; el canal seguirá con el marcador anterior
        result = self._writer.submit_result(record, SUBMIT_TIMEOUT, will_retry=True)
        return result == SUBMIT_ACCEPTED

    def submit_record(self, record: DeviceRecord | PersistenceRecord) -> bool:
        if not isinstance(record, (DeviceRecord, PersistenceRecord)):
            raise TypeError(f"Registro no soportado: {type(record).__name__}")
        result = self._writer.submit_result(record, SUBMIT_TIMEOUT, will_retry=True)
        if result != SUBMIT_ACCEPTED:
            self._bump("records_rejected")
            return False
        return True

    # ------------------------------------------------------------ admisión
    def _admit(self, source: str) -> bool:
        quota = self._quotas.get(source)
        if quota is None:
            raise ValueError(f"Origen sin cuota: {source}")
        if not quota.guaranteed and self._writer.health().queued >= self._soft_limit:
            self._bump("queue_limited")
            return False
        now = self._mono()
        with self._lock:
            ok = self._buckets[source].take(now)
            if not ok:
                self._stats.throttled[source] = self._stats.throttled.get(source, 0) + 1
        return ok

    # ------------------------------------------------------------ construcción
    def _build(self, obs: Observation, uid: str) -> _Pending | None:
        alerts = self._engine.evaluate(obs)
        severity = max([Severity.INFO, *(a.severity for a in alerts)])
        records: list[EventRecord | AlertRecord] = []
        try:
            records.append(self._event_record(obs, uid, severity))
        except (ValueError, TypeError):
            self._bump("build_errors")
            log.error("No se pudo construir el evento de una observación (origen %s).", obs.source)
            if not alerts:
                return None
        records.extend(alerts)
        if alerts:
            self._bump("alerts", len(alerts))
        return _Pending(records, [False] * len(records), severity, obs.source)

    @staticmethod
    def _event_record(obs: Observation, uid: str, severity: Severity) -> EventRecord:
        info = describe(obs)
        event = Event(
            source=obs.source,
            category=info.category,
            severity=severity,
            title=info.title_es,
            details=_details(obs),
            event_id=uid,
            timestamp_utc=obs.time_utc,
        )
        channel = obs.channel or None
        # Los EventRecordID solo tienen sentido en los canales de Windows; los orígenes sintéticos los
        # fabrican los colectores (y compartirían el "canal" Tangie-EDR): sin detección de reutilización.
        record_id = obs.record_id if channel and obs.source not in SYNTHETIC_SOURCES else None
        return EventRecord(event, channel=channel, record_id=record_id)

    # --------------------------------------------------------------- entrega
    @staticmethod
    def _drops_events(level: int, severity: Severity) -> bool:
        """Política de presión (SEC-01): solo Info/Low se descartan; Media+ siempre se intenta guardar."""
        return level >= 1 and severity <= Severity.LOW

    def _deliver(self, pending: _Pending) -> bool:
        level = self._writer.health().pressure_level
        for index, record in enumerate(pending.records):
            if pending.done[index]:
                continue
            if isinstance(record, EventRecord) and self._drops_events(level, pending.severity):
                self._bump("pressure_dropped")
                pending.done[index] = True  # Info/Low: se descarta y el marcador avanza
                continue
            if (
                isinstance(record, EventRecord)
                and level >= 1
                and pending.severity >= Severity.MEDIUM
                and pending.source in self._byte_buckets
                and not pending.charged
            ):
                pending.charged = True
                with self._lock:
                    within = self._byte_buckets[pending.source].take(self._mono(), float(_estimate_size(record)))
                if not within:  # cupo de bytes agotado: se descarta, se marca el canal y se sigue
                    self._writer.note_important_drop(record.channel)
                    self._bump("important_throttled")
                    pending.done[index] = True
                    continue
            result = self._writer.submit_result(record, SUBMIT_TIMEOUT, will_retry=True)
            if result == SUBMIT_ACCEPTED:
                pending.done[index] = True
                continue
            if result == SUBMIT_PRESSURE:  # la presión subió entre la consulta y el envío (solo Info/Low)
                self._bump("pressure_dropped")
                pending.done[index] = True
                continue
            self._bump("backpressure")
            return False
        return True


__all__: list[Any] = ["DEFAULT_QUOTAS", "Pipeline", "PipelineStats", "Quota"]
