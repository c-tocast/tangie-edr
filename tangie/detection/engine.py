"""Motor de detección: observaciones -> alertas.

Garantías:

* ``evaluate`` nunca propaga excepciones de las reglas (se cuentan en ``health``).
* Presupuesto de CPU por regla (20 ms de ``time.thread_time_ns``, no reloj de
  pared: una máquina cargada no debe poder cegar reglas). Las vistas de
  comparación que necesita cada (origen, id) se calculan ANTES del cronómetro,
  de modo que el coste de normalizar un valor enorme no se imputa a la regla.
  3 excesos en 10 minutos desactivan la regla de forma temporal
  (semiabierto): 10 min de enfriamiento, que se duplica con cada nuevo disparo
  hasta 1 h (el contador de disparos vuelve a 0 tras 6 h sin disparos); nunca
  es permanente. Las reglas de severidad Alta/Crítica o ``is_tamper`` jamás se
  desactivan (solo se cuentan los excesos en ``health``).
* Límite de alertas: cubo por regla (300/min; 1000/min para Críticas o
  ``is_tamper``) y, para las normales, cubo por (regla, grupo) (100/min) en un
  LRU acotado cuyo cubo nuevo hereda las fichas del cubo de la regla. Las
  Críticas/``is_tamper`` además tienen garantizado el PRIMER alert de cada grupo
  nuevo en 10 min aunque el cubo de la regla esté vacío (LRU de 4096 grupos, con
  un segundo cubo de 1000/min que acota ese camino). Lo suprimido se cuenta en
  ``health`` y genera un aviso TG-TMP-010 que, para Críticas/tamper, resume hasta
  10 pares (grupo, SHA-256 de la evidencia).
* La memoria de correlación está acotada (ver ``correlation``).

Alertas integradas del motor (no son reglas YAML; ver ``fields.py``):
``TG-TMP-009`` regla desactivada temporalmente, ``TG-TMP-010`` alertas
suprimidas por volumen (como mucho una por regla cada 10 min) y ``TG-TMP-011``
tormenta de expulsiones en la memoria de correlación (como mucho una por regla
cada 10 min). Todas: manipulación, Alta, ``is_tamper``.
"""

from __future__ import annotations

import hashlib
import hashlib
import logging
import re
import threading
import time
import unicodedata
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Final, Mapping

from tangie.common.config import DetectionConfig
from tangie.common.models import Category, Severity
from tangie.detection.correlation import (
    CorrelationState,
    clamp_time,
    group_hash,
    group_values,
)
from tangie.detection.loader import CompiledRule, RuleSet
from tangie.detection.observation import Observation
from tangie.detection.schema import AfterCorrelation, CountCorrelation
from tangie.storage.records import AlertRecord

_log = logging.getLogger(__name__)

# Versión de MITRE ATT&CK de los identificadores de las reglas y de las alertas
# integradas. Se verificó en attack.mitre.org: TA0112 "Defense Impairment", T1685
# "Disable or Modify Tools" (antes T1562), T1685.001 (antes T1562.002) y T1685.005
# (antes T1070.001); TA0005 ahora se llama "Stealth".
ATTACK_VERSION: Final = "20.1"
# Técnica y táctica de las alertas integradas (fáciles de cambiar en un solo sitio).
BUILTIN_TACTIC: Final = "TA0112"
BUILTIN_TECHNIQUE: Final = "T1685"

# time.thread_time_ns usa GetThreadTimes en Windows, con granularidad de ~15,6 ms
# (un tic del planificador): un presupuesto de 20 ms se mide, en la práctica, en
# múltiplos de ese tic. Es suficiente para detectar costes sostenidos; no sirve
# para medir una sola evaluación corta.
RULE_BUDGET_NS: Final = 20_000_000
BREAKER_STRIKES: Final = 3
BREAKER_WINDOW_SECONDS: Final = 600.0
BREAKER_COOLDOWN_SECONDS: Final = 600.0
BREAKER_MAX_COOLDOWN_SECONDS: Final = 3600.0
BREAKER_TRIP_DECAY_SECONDS: Final = 6 * 3600.0
BREAKER_RULE_ID: Final = "TG-TMP-009"
SUPPRESSION_RULE_ID: Final = "TG-TMP-010"
EVICTION_RULE_ID: Final = "TG-TMP-011"
BUILTIN_ALERT_INTERVAL_SECONDS: Final = 600.0
GROUP_ALERTS_PER_MINUTE: Final = 100
RULE_ALERTS_PER_MINUTE: Final = 300
CRITICAL_ALERTS_PER_MINUTE: Final = 1000
MAX_BUCKETS: Final = 4096
MAX_SEEN_GROUPS: Final = 4096
FIRST_ALERT_WINDOW_SECONDS: Final = 600.0
MAX_NOTICE_SAMPLES: Final = 10
EVIDENCE_COMPACT_THRESHOLD: Final = 3800
EVIDENCE_HALF: Final = 1800
_LOG_EVERY: Final = 100

_BREAKER_TITLE: Final = "Regla de detección desactivada temporalmente"
_BREAKER_RECOMMENDATION: Final = (
    "Una regla consumió demasiada CPU y se desactivó temporalmente. Puede ser "
    "una avalancha de eventos diseñada para cegar la detección: revisa qué "
    "origen genera tantos eventos y la carga del equipo."
)
_SUPPRESSION_TITLE: Final = "Alertas suprimidas por exceso de volumen"
_SUPPRESSION_RECOMMENDATION: Final = (
    "Una regla generó más alertas de las que se almacenan. Puede ser ruido "
    "legítimo o una inundación para ocultar una intrusión: revisa los eventos "
    "de esa regla y qué proceso los produce."
)
_EVICTION_TITLE: Final = "Memoria de correlación saturada"
_EVICTION_RECOMMENDATION: Final = (
    "Una regla de correlación está descartando grupos a gran velocidad. Puede "
    "ser un intento de saturar la detección (por ejemplo, miles de usuarios o "
    "direcciones distintas): revisa el origen de esos eventos."
)

_WS_RUN = re.compile(r"\s{4,}")


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True)
class EngineHealth:
    """Estado del motor (instantánea)."""

    rules_loaded: int
    rules_rejected: int
    rules_disabled_runtime: tuple[str, ...]
    rules_inactive_config: tuple[str, ...]
    suppressed: Mapping[str, int]
    correlation_evictions: int
    eval_errors: int
    eval_errors_by_rule: Mapping[str, int] = field(default_factory=dict)
    budget_overruns: Mapping[str, int] = field(default_factory=dict)
    inactive_tamper_rules: tuple[str, ...] = ()
    dropped_fields: int = 0


class _Bucket:
    """Cubo de fichas: ``per_minute`` alertas/min con ráfaga máxima igual a ``per_minute``."""

    def __init__(self, now: float, per_minute: int, initial: float | None = None) -> None:
        self.capacity = float(per_minute)
        self.tokens = self.capacity if initial is None else min(self.capacity, initial)
        self.last = now

    def refill(self, now: float) -> None:
        elapsed = max(now - self.last, 0.0)
        self.last = now
        self.tokens = min(self.capacity, self.tokens + elapsed * self.capacity / 60.0)

    def available(self) -> bool:
        return self.tokens >= 1.0

    def consume(self) -> None:
        self.tokens -= 1.0


class DetectionEngine:
    """Evalúa observaciones contra un ``RuleSet``."""

    def __init__(
        self,
        ruleset: RuleSet,
        config: DetectionConfig,
        *,
        clock: Callable[[], datetime] = _utc_now,
        monotonic: Callable[[], float] = time.monotonic,
        cpu_timer: Callable[[], int] = time.thread_time_ns,
    ) -> None:
        self._ruleset = ruleset
        self._config = config
        self._clock = clock
        self._monotonic = monotonic
        self._cpu = cpu_timer
        self._index = ruleset.index(config.disabled_rule_ids)
        indexed = {r.id for rules in self._index.values() for r in rules}
        inactive = [r for r in ruleset.rules if r.id not in indexed]
        self._inactive = tuple(sorted(r.id for r in inactive))
        self._inactive_tamper = tuple(sorted(r.id for r in inactive if r.rule.is_tamper))
        self._views = {key: _view_plan(rules) for key, rules in self._index.items()}
        self._state = CorrelationState(config.max_correlation_keys, clock)
        self._lock = threading.Lock()
        self._strikes: dict[str, deque[float]] = {}
        self._disabled_until: dict[str, float] = {}
        self._trips: dict[str, int] = {}
        self._last_trip: dict[str, float] = {}
        self._overruns: dict[str, int] = {}
        self._buckets: OrderedDict[tuple[str, str], _Bucket] = OrderedDict()
        self._rule_buckets: dict[str, _Bucket] = {}
        self._guarantee_buckets: dict[str, _Bucket] = {}
        self._seen_groups: OrderedDict[tuple[str, str], float] = OrderedDict()
        self._samples: dict[str, dict[tuple[str, str], None]] = {}
        self._suppressed: dict[str, int] = {}
        self._supp_alert_at: dict[str, float] = {}
        self._errors: dict[str, int] = {}
        self._errors_total = 0
        self._dropped_fields = 0

    # --- API pública -----------------------------------------------------

    def evaluate(self, obs: Observation) -> list[AlertRecord]:
        """Alertas generadas por ``obs`` (lista vacía si ninguna regla coincide)."""
        if not self._config.enabled:
            return []
        key = (obs.source, obs.event_id)
        rules = self._index.get(key, ())
        if not rules:
            return []
        alerts: list[AlertRecord] = []
        with self._lock:
            self._dropped_fields += obs.dropped_fields
            now = self._clock()
            for name, cased, nodiac in self._views[key]:  # fuera del cronómetro de cada regla
                obs.view(name, cased=cased, nodiacritics=nodiac)
            for rule in rules:
                rule_id = rule.id
                if self._is_disabled(rule_id):
                    continue
                started = self._cpu()
                alert: AlertRecord | None = None
                try:
                    alert = self._evaluate_rule(rule, obs, now)
                except Exception as exc:  # noqa: BLE001 - una regla nunca debe romper el motor
                    self._record_error(rule_id, exc)
                try:
                    tripped = self._check_budget(rule, self._cpu() - started, obs, now)
                except Exception as exc:  # noqa: BLE001
                    self._record_error(rule_id, exc)
                    tripped = None
                if alert is not None:
                    self._emit(alert, rule, obs, now, alerts)
                if tripped is not None:
                    alerts.append(tripped)  # las alertas de manipulación van tras los resultados normales
            for rule_id, count in self._state.take_storms():
                alerts.append(
                    self._builtin(
                        EVICTION_RULE_ID, _EVICTION_TITLE, _EVICTION_RECOMMENDATION, obs, now,
                        {"rule_id": rule_id, "evictions": str(count), "window_seconds": "600"},
                        rule_id,
                    )
                )
        return alerts

    def tick(self) -> None:
        """Poda el estado de correlación caducado (llamar periódicamente)."""
        with self._lock:
            self._state.tick()

    def health(self) -> EngineHealth:
        with self._lock:
            return EngineHealth(
                rules_loaded=len(self._ruleset.rules),
                rules_rejected=len(self._ruleset.rejected),
                rules_disabled_runtime=tuple(
                    sorted(r for r in list(self._disabled_until) if self._is_disabled(r))
                ),
                rules_inactive_config=self._inactive,
                suppressed=dict(self._suppressed),
                correlation_evictions=self._state.evicted,
                eval_errors=self._errors_total,
                eval_errors_by_rule=dict(self._errors),
                budget_overruns=dict(self._overruns),
                inactive_tamper_rules=self._inactive_tamper,
                dropped_fields=self._dropped_fields,
            )

    # --- internos --------------------------------------------------------

    def _emit(
        self,
        alert: AlertRecord,
        rule: CompiledRule,
        obs: Observation,
        now: datetime,
        out: list[AlertRecord],
    ) -> None:
        """Límites: tope por regla (300/min; 1000/min Crítica o ``is_tamper``) y, solo
        para reglas normales, tope por (regla, grupo) (100/min). Un grupo nuevo
        (p. ej. tras expulsarse del LRU) nace con las fichas que le queden al cubo
        de la regla, de modo que expulsar no crea fichas. El exceso se cuenta y
        genera, como mucho cada 10 min por regla, un aviso TG-TMP-010 que nunca se suprime.
        """
        spec = rule.rule
        mono = self._monotonic()
        critical = spec.severity >= Severity.CRITICAL or spec.is_tamper
        rule_bucket = self._rule_buckets.get(spec.id)
        if rule_bucket is None:
            rule_bucket = self._rule_buckets[spec.id] = _Bucket(
                mono, CRITICAL_ALERTS_PER_MINUTE if critical else RULE_ALERTS_PER_MINUTE
            )
        rule_bucket.refill(mono)
        allowed = rule_bucket.available()
        group_bucket: _Bucket | None = None
        if not critical:
            bucket_key = (spec.id, alert.group_key_hash)
            group_bucket = self._buckets.get(bucket_key)
            if group_bucket is None:
                group_bucket = self._buckets[bucket_key] = _Bucket(
                    mono, GROUP_ALERTS_PER_MINUTE, initial=rule_bucket.tokens
                )
                while len(self._buckets) > MAX_BUCKETS:
                    self._buckets.popitem(last=False)
            else:
                self._buckets.move_to_end(bucket_key)
                group_bucket.refill(mono)
            allowed = allowed and group_bucket.available()
        group_key = (spec.id, alert.group_key_hash)
        if critical and not allowed and self._first_in_window(group_key, mono):
            # Garantía: el primer alert crítico/tamper de un grupo nuevo en 10 min pasa
            # aunque el cubo de la regla esté vacío (un origen ruidoso no puede ocultar
            # a los demás). Tiene su propio tope por regla para no anular el límite.
            allowed = self._guarantee_bucket(spec.id, mono).available()
            if allowed:
                self._guarantee_bucket(spec.id, mono).consume()
                self._note_group(group_key, mono)
                out.append(alert)
                return
        if allowed:
            rule_bucket.consume()
            if group_bucket is not None:
                group_bucket.consume()
            if critical:
                self._note_group(group_key, mono)
            out.append(alert)
            return
        total = self._suppressed.get(spec.id, 0) + 1
        self._suppressed[spec.id] = total
        if critical:
            self._record_sample(spec.id, alert)
        last = self._supp_alert_at.get(spec.id)
        if last is None or mono - last >= BUILTIN_ALERT_INTERVAL_SECONDS:
            self._supp_alert_at[spec.id] = mono
            evidence = {"rule_id": spec.id, "suppressed": str(total)}
            samples = self._samples.pop(spec.id, {})
            for i, (gkey, digest) in enumerate(samples, start=1):
                evidence[f"sample_{i}"] = f"{gkey}:{digest}"
            out.append(
                self._builtin(
                    SUPPRESSION_RULE_ID, _SUPPRESSION_TITLE, _SUPPRESSION_RECOMMENDATION, obs, now,
                    evidence, spec.id,
                )
            )

    # Garantía del primer alert crítico/tamper por grupo y resumen de lo suprimido.

    def _first_in_window(self, key: tuple[str, str], mono: float) -> bool:
        seen = self._seen_groups.get(key)
        return seen is None or mono - seen >= FIRST_ALERT_WINDOW_SECONDS

    def _note_group(self, key: tuple[str, str], mono: float) -> None:
        self._seen_groups[key] = mono
        self._seen_groups.move_to_end(key)
        while len(self._seen_groups) > MAX_SEEN_GROUPS:
            self._seen_groups.popitem(last=False)

    def _guarantee_bucket(self, rule_id: str, mono: float) -> _Bucket:
        bucket = self._guarantee_buckets.get(rule_id)
        if bucket is None:
            bucket = self._guarantee_buckets[rule_id] = _Bucket(mono, CRITICAL_ALERTS_PER_MINUTE)
        bucket.refill(mono)
        return bucket

    def _record_sample(self, rule_id: str, alert: AlertRecord) -> None:
        """Guarda hasta 10 pares distintos (grupo, SHA-256 de la evidencia) desde el último aviso."""
        samples = self._samples.setdefault(rule_id, {})
        if len(samples) >= MAX_NOTICE_SAMPLES:
            return
        text = "\x00".join(f"{k}={v}" for k, v in sorted(alert.evidence.items()))
        digest = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()
        samples.setdefault((alert.group_key_hash, digest), None)

    def _builtin(
        self,
        rule_id: str,
        title: str,
        recommendation: str,
        obs: Observation,
        now: datetime,
        evidence: Mapping[str, str],
        group_part: str,
    ) -> AlertRecord:
        stamp = clamp_time(obs.time_utc, now)
        return AlertRecord(
            rule_id=rule_id,
            title=title,
            category=Category.MANIPULACION,
            severity=Severity.HIGH,
            group_key_hash=group_hash(rule_id, (group_part,)),
            first_seen=stamp,
            last_seen=stamp,
            mitre_tactic=BUILTIN_TACTIC,
            mitre_technique=BUILTIN_TECHNIQUE,
            recommendation=recommendation,
            event_id=obs.event_uid(),
            evidence=dict(evidence),
            is_tamper=True,
        )

    def _record_error(self, rule_id: str, exc: Exception) -> None:
        count = self._errors.get(rule_id, 0) + 1
        self._errors[rule_id] = count
        self._errors_total += 1
        if count == 1 or count % _LOG_EVERY == 0:
            _log.error("Error al evaluar la regla %s (%s); total %d.", rule_id, type(exc).__name__, count)

    def _is_disabled(self, rule_id: str) -> bool:
        """Semiabierto: tras el enfriamiento la regla vuelve a evaluarse."""
        until = self._disabled_until.get(rule_id)
        if until is None:
            return False
        if self._monotonic() >= until:
            del self._disabled_until[rule_id]
            self._strikes.pop(rule_id, None)
            return False
        return True

    def _check_budget(
        self, rule: CompiledRule, elapsed_ns: int, obs: Observation, now: datetime
    ) -> AlertRecord | None:
        if elapsed_ns <= RULE_BUDGET_NS:
            return None
        rule_id = rule.id
        self._overruns[rule_id] = self._overruns.get(rule_id, 0) + 1
        spec = rule.rule
        if spec.severity >= Severity.HIGH or spec.is_tamper:
            return None  # reglas críticas: nunca se desactivan, solo se cuentan
        mono = self._monotonic()
        strikes = self._strikes.setdefault(rule_id, deque())
        strikes.append(mono)
        while strikes and mono - strikes[0] > BREAKER_WINDOW_SECONDS:
            strikes.popleft()
        if len(strikes) < BREAKER_STRIKES:
            return None
        last_trip = self._last_trip.get(rule_id)
        if last_trip is not None and mono - last_trip > BREAKER_TRIP_DECAY_SECONDS:
            self._trips[rule_id] = 0  # 6 h sin disparos: el enfriamiento vuelve al inicial
        trips = self._trips.get(rule_id, 0) + 1
        self._trips[rule_id] = trips
        self._last_trip[rule_id] = mono
        cooldown = min(BREAKER_COOLDOWN_SECONDS * 2 ** (trips - 1), BREAKER_MAX_COOLDOWN_SECONDS)
        self._disabled_until[rule_id] = mono + cooldown
        strikes.clear()
        _log.error("Regla %s desactivada %d s por exceder el presupuesto de CPU.", rule_id, int(cooldown))
        return self._builtin(
            BREAKER_RULE_ID, _BREAKER_TITLE, _BREAKER_RECOMMENDATION, obs, now,
            {
                "rule_id": rule_id,
                "reason": "presupuesto de CPU excedido",
                "cooldown_seconds": str(int(cooldown)),
                "trips": str(trips),
            },
            rule_id,
        )

    def _evaluate_rule(self, rule: CompiledRule, obs: Observation, now: datetime) -> AlertRecord | None:
        if not rule.matches(obs):
            return None
        spec = rule.rule
        stamp = clamp_time(obs.time_utc, now)
        corr = spec.correlation
        extra: dict[str, str] = {}
        first = last = stamp
        if corr is None:
            values = tuple(obs.view(name) for name in spec.evidence_fields)
            gkey = group_hash(spec.id, values)
        elif isinstance(corr, CountCorrelation):
            values = group_values(obs, corr.group_by)
            gkey = group_hash(spec.id, values)
            fired = self._state.record(spec.id, gkey, stamp, corr.threshold, corr.window_seconds)
            if fired is None:
                return None
            first, last = fired.first, fired.last
            extra = {"correlation_count": str(fired.count), "window_seconds": str(corr.window_seconds)}
        else:
            assert isinstance(corr, AfterCorrelation)
            values = group_values(obs, corr.group_by)
            gkey = group_hash(spec.id, values)
            if not self._state.fired_within(
                corr.rule, group_hash(corr.rule, values), corr.window_seconds
            ):
                return None
            extra = {"after_rule": corr.rule, "window_seconds": str(corr.window_seconds)}
        if obs.dropped_fields:
            extra["_dropped_fields"] = str(obs.dropped_fields)
        title = spec.title
        if obs.fields.get("WriterUnverified") == "1" and obs.source != "powershell":
            # El colector no pudo comprobar qué proceso escribió el evento: la alerta se puede
            # haber originado en un evento falsificado. (En PowerShell 4104 es inherente.)
            title += " (escritor sin verificar)"
            extra["_writer_unverified"] = "1"
        return AlertRecord(
            rule_id=spec.id,
            title=title,
            category=spec.category,
            severity=spec.severity,
            group_key_hash=gkey,
            first_seen=first,
            last_seen=last,
            mitre_tactic=spec.mitre.tactic,
            mitre_technique=spec.mitre.technique,
            recommendation=spec.recommendation,
            event_id=obs.event_uid(),
            evidence=_evidence(obs, spec.evidence_fields, extra),
            is_tamper=spec.is_tamper,
        )


def _view_plan(rules: tuple[CompiledRule, ...]) -> tuple[tuple[str, bool, bool], ...]:
    """Vistas (campo, distingue mayúsculas) que necesitan las reglas de un (origen, id)."""
    plan: dict[tuple[str, bool, bool], None] = {}
    for rule in rules:
        for matchers in rule.selections.values():
            for m in matchers:
                if m.op != "exists":
                    plan[(m.field, m.cased, m.nodiacritics)] = None
        spec = rule.rule
        for name in spec.evidence_fields:
            plan[(name, False, False)] = None
        if spec.correlation is not None:
            for name in spec.correlation.group_by:
                plan[(name, False, False)] = None
    return tuple(plan)


def _compact(value: str) -> str:
    """Compacta un valor largo: sin Cf, racha de espacios -> `` ␠ ``, cabeza y cola de 1800."""
    text = "".join(c for c in value if unicodedata.category(c) != "Cf")
    text = _WS_RUN.sub(" ␠ ", text)
    if len(text) > 2 * EVIDENCE_HALF:
        text = text[:EVIDENCE_HALF] + " … " + text[-EVIDENCE_HALF:]
    return text


def _evidence(obs: Observation, names: tuple[str, ...], extra: Mapping[str, str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for name in names:
        value = obs.fields.get(name)
        if value is None:
            continue
        long = len(value) > EVIDENCE_COMPACT_THRESHOLD
        out[name] = _compact(value) if long else value
        if name in obs.truncated or long:
            out[f"{name}_len"] = str(obs.raw_len(name))
            out[f"{name}_sha256"] = obs.raw_sha256(name) or hashlib.sha256(
                value.encode("utf-8", "replace")
            ).hexdigest()
    out["source"] = obs.source
    out["channel"] = obs.channel
    out["event_id"] = str(obs.event_id)
    out["record_id"] = "" if obs.record_id is None else str(obs.record_id)
    out.update(extra)
    return out


__all__ = ["DetectionEngine", "EngineHealth"]
