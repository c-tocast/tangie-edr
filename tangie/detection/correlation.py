"""Estado de correlación en memoria, acotado.

* Clave de grupo = SHA-256 de ``id de regla`` + valores (vista de comparación,
  máx. 256 caracteres cada uno) de los campos ``group_by``.
* Máximo ``max_keys`` grupos por regla (sin expulsión entre reglas), con
  expulsión de la entrada con menos marcas entre las 64 más antiguas y
  contador ``evicted``; más de 100 expulsiones de una regla en 10 minutos
  generan un aviso (``take_storms``).
* Las marcas de tiempo de las observaciones (controladas por el atacante) se
  limitan a ``ahora_del_motor ± 5 min``; la poda usa siempre el reloj del
  motor, de modo que ninguna marca falsa (año 9999 o 1970) alarga una ventana
  más de 5 minutos.
* Los registros caducados se podan al acceder y con ``tick()``.
"""

from __future__ import annotations

import hashlib
from collections import OrderedDict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable, Final, Sequence

from tangie.detection.observation import Observation

MAX_WINDOW_SECONDS: Final = 86400
CLAMP_SECONDS: Final = 300.0
MAX_GROUP_VALUE_CHARS: Final = 256
STORM_THRESHOLD: Final = 100
STORM_WINDOW_SECONDS: Final = 600.0
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def to_seconds(value: datetime) -> float:
    """Segundos desde la época (sin pasar por ``timestamp()``, que falla en extremos)."""
    return (value - _EPOCH).total_seconds()


def from_seconds(value: float) -> datetime:
    return _EPOCH + timedelta(seconds=value)


def clamp_time(observed: datetime, now: datetime) -> datetime:
    """Limita ``observed`` a ``now ± 5 min``."""
    now_s = to_seconds(now)
    clamped = min(max(to_seconds(observed), now_s - CLAMP_SECONDS), now_s + CLAMP_SECONDS)
    return from_seconds(clamped)


def group_values(obs: Observation, group_by: Sequence[str]) -> tuple[str, ...]:
    """Valores (vista de comparación acotada) de los campos de agrupación."""
    return tuple(obs.view(name)[:MAX_GROUP_VALUE_CHARS] for name in group_by)


def group_hash(rule_id: str, values: Sequence[str]) -> str:
    """SHA-256 (hex) de la regla y los valores, con prefijo de longitud."""
    h = hashlib.sha256()
    h.update(rule_id.encode("ascii", "replace"))
    for value in values:
        data = value.encode("utf-8", "replace")
        h.update(b"\x00" + str(len(data)).encode("ascii") + b":" + data)
    return h.hexdigest()


@dataclass
class _Entry:
    window: float
    stamps: deque[float]
    expires: float = 0.0


class _BoundedLru:
    """Mapa (regla, grupo) -> entrada con tope propio por regla.

    No hay expulsión entre reglas (la capacidad global es la suma de las
    capacidades por regla). Al llenarse una regla se expulsa, entre las 64
    entradas más antiguas, la que tiene MENOS marcas (en caso de empate, la más
    antigua): una avalancha de grupos de una sola marca no desaloja al grupo
    de un atacante que ya acumula intentos.
    """

    CANDIDATES = 64

    def __init__(self, per_rule: int, on_evict: Callable[[str], None] | None = None) -> None:
        self.per_rule = per_rule
        self.all: OrderedDict[tuple[str, str], _Entry] = OrderedDict()
        self.by_rule: dict[str, OrderedDict[str, None]] = {}
        self.evicted = 0
        self._on_evict = on_evict

    def get(self, rule: str, group: str) -> _Entry | None:
        entry = self.all.get((rule, group))
        if entry is not None:
            self.all.move_to_end((rule, group))
            self.by_rule[rule].move_to_end(group)
        return entry

    def remove(self, rule: str, group: str) -> None:
        self.all.pop((rule, group), None)
        keys = self.by_rule.get(rule)
        if keys is not None:
            keys.pop(group, None)
            if not keys:
                del self.by_rule[rule]

    def _victim(self, rule: str, keys: OrderedDict[str, None]) -> str:
        best: str | None = None
        best_count = 0
        for i, group in enumerate(keys):
            if i >= self.CANDIDATES:
                break
            count = len(self.all[(rule, group)].stamps)
            if best is None or count < best_count:
                best, best_count = group, count
        assert best is not None
        return best

    def put(self, rule: str, group: str, entry: _Entry) -> None:
        keys = self.by_rule.setdefault(rule, OrderedDict())
        if group not in keys:
            while len(keys) >= self.per_rule:
                self.remove(rule, self._victim(rule, keys))
                self.evicted += 1
                if self._on_evict is not None:
                    self._on_evict(rule)
                keys = self.by_rule.setdefault(rule, OrderedDict())
        keys[group] = None
        keys.move_to_end(group)
        self.all[(rule, group)] = entry
        self.all.move_to_end((rule, group))

    def prune(self, now: float) -> None:
        for (rule, group), entry in list(self.all.items()):
            if entry.expires <= now:
                self.remove(rule, group)

    def __len__(self) -> int:
        return len(self.all)


@dataclass(frozen=True)
class CountFired:
    """Resultado de un umbral alcanzado."""

    first: datetime
    last: datetime
    count: int


class CorrelationState:
    """Contadores por ventana y registro de disparos (para correlación ``after``)."""

    def __init__(self, max_keys: int, clock: Callable[[], datetime] = _utc_now) -> None:
        if max_keys < 1:
            raise ValueError("max_keys debe ser positivo.")
        self._clock = clock
        self._counts = _BoundedLru(max_keys, self._note_eviction)
        self._fired = _BoundedLru(max_keys, self._note_eviction)
        self._evict_times: dict[str, deque[float]] = {}
        self._storm_alerted: dict[str, float] = {}
        self._storms: list[tuple[str, int]] = []

    def _note_eviction(self, rule_id: str) -> None:
        """Registra expulsiones; más de 100 en 10 min es una "tormenta" (aviso como mucho cada 10 min)."""
        now = self._now()
        times = self._evict_times.setdefault(rule_id, deque())
        times.append(now)
        while times and now - times[0] > STORM_WINDOW_SECONDS:
            times.popleft()
        last = self._storm_alerted.get(rule_id)
        if len(times) > STORM_THRESHOLD and (last is None or now - last >= STORM_WINDOW_SECONDS):
            self._storm_alerted[rule_id] = now
            self._storms.append((rule_id, len(times)))

    def take_storms(self) -> list[tuple[str, int]]:
        """Reglas con una tormenta de expulsiones desde la última consulta: ``[(regla, expulsiones)]``."""
        out, self._storms = self._storms, []
        return out

    @property
    def evicted(self) -> int:
        return self._counts.evicted + self._fired.evicted

    def __len__(self) -> int:
        return len(self._counts) + len(self._fired)

    def _now(self) -> float:
        return to_seconds(self._clock())

    def record(
        self,
        rule_id: str,
        group: str,
        observed: datetime,
        threshold: int,
        window_seconds: int,
    ) -> CountFired | None:
        """Cuenta una coincidencia; si se alcanza el umbral devuelve el disparo y reinicia el grupo."""
        now = self._now()
        window = float(min(max(window_seconds, 1), MAX_WINDOW_SECONDS))
        stamp = min(max(to_seconds(observed), now - CLAMP_SECONDS), now + CLAMP_SECONDS)
        entry = self._counts.get(rule_id, group)
        if entry is None:
            entry = _Entry(window=window, stamps=deque())
            self._counts.put(rule_id, group, entry)
        cutoff = now - window
        while entry.stamps and entry.stamps[0] < cutoff:
            entry.stamps.popleft()
        entry.stamps.append(stamp)
        entry.expires = max(entry.stamps) + window
        if len(entry.stamps) < threshold:
            return None
        fired = CountFired(
            first=from_seconds(min(entry.stamps)),
            last=from_seconds(max(entry.stamps)),
            count=len(entry.stamps),
        )
        self._counts.remove(rule_id, group)
        # El registro de disparo debe vivir lo que dure la ventana más larga de
        # cualquier regla ``after`` que lo consulte (como mucho 24 h).
        marker = _Entry(
            window=MAX_WINDOW_SECONDS,
            stamps=deque([now]),
            expires=now + MAX_WINDOW_SECONDS,
        )
        self._fired.put(rule_id, group, marker)
        return fired

    def fired_within(self, rule_id: str, group: str, window_seconds: int) -> bool:
        """¿Disparó la regla de conteo para este grupo en los últimos ``window_seconds``?"""
        entry = self._fired.get(rule_id, group)
        if entry is None:
            return False
        now = self._now()
        if entry.stamps[0] < now - min(window_seconds, MAX_WINDOW_SECONDS):
            return False
        return True

    def tick(self, now: datetime | None = None) -> None:
        """Poda los registros caducados."""
        current = to_seconds(now if now is not None else self._clock())
        self._counts.prune(current)
        self._fired.prune(current)
