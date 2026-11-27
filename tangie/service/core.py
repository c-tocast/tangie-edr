"""Núcleo del servicio: arranque, supervisión y parada (H1g). Independiente del SCM (testeable).

``ServiceCore`` compone lo construido en H1a-H1f: directorios seguros, configuración, registro,
escritor SQLite, motor de reglas, canalización y colectores. Todas las dependencias del sistema se
inyectan (``CoreDeps`` y ``makers``) para probarlo sin tocar el sistema.

Arranque (``startup``): ``secure_directory`` de data_root, data_dir y logs_dir (un directorio
preexistente inseguro se rechaza con ``InsecurePathError``) -> ``verify_secure_tree(data_root)`` ->
registro -> configuración (``load_config`` con verificación; sin archivo = valores por defecto) ->
escritor -> reglas y motor -> estado guardado (último latido, tipos de persistencia aprendidos,
red aprendida, marcadores, dispositivos y persistencia conocidos) -> canalización -> alertas de
arranque (se evalúan como observaciones sintéticas, así disparan las reglas).

Alertas de arranque (origen ``tamper``): hueco desde el último latido (7), base de datos dañada y
recreada (8), reglas rechazadas o manifiesto de expresiones ausente (8) y reglas de manipulación
desactivadas por configuración (8).

Supervisión (``tick``, cada ~5 s): reinicio de colectores muertos (máx. 5 por 10 min y colector; luego
se deja fallido y se avisa), relectura de un canal cuando el escritor descartó un evento Media+ por
presión dura y esta bajó, ``engine.tick``, latido cada 60 s, retención (``RunRetention`` cada
``storage.retention_interval_minutes``, repetida a los 5 s mientras quede trabajo; además se adelanta
con presión de espacio), persistencia del estado de aprendizaje y traducción de la salud a alertas.

Traducción de la salud a alertas de manipulación (como máximo UNA por motivo y hora, y una por
transición):

* presión de almacenamiento nivel 2 (se rechazan eventos) -> id 9;
* aumento de ``dropped`` / ``dropped_pressure`` (incluidos los Info/Low descartados por la
  canalización) -> id 10 con ``Count`` acumulado;
* escritor detenido -> id 10 "almacenamiento detenido" y el servicio termina con fallo (el SCM lo
  reinicia: acciones de recuperación);
* colector degradado por: proceso escritor no abrible (los eventos no se pueden verificar),
  trabajadores abandonados/bloqueados (``BoundedCaller`` saturado) o instantánea parcial por tiempo
  (WMI...) -> id 10 con el nombre del colector en ``Channel`` ("telemetría degradada"). Se usa el 10
  y no el 8: el 8 es "archivo de Tangie modificado"; aquí los eventos no se pierden pero se ve menos;
* colector que agotó sus reinicios -> id 10 "colector detenido".
* ``disk_check_errors`` solo deja una nota en la salud.
"""

from __future__ import annotations

import logging
import os
import stat
import sys
import tempfile
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Final, Mapping

from tangie.collectors.base import CollectorHealth, RateLimitedLog
from tangie.collectors.channels import CHANNELS, ChannelSpec
from tangie.collectors.evtlog import build_collectors
from tangie.collectors.validate import EventValidator
from tangie.common import acl, winpaths
from tangie.common.config import TangieConfig, load_config
from tangie.common.logging_setup import configure_logging
from tangie.common.paths import TangiePaths
from tangie.detection.engine import DetectionEngine
from tangie.detection.fields import (
    TAMPER_EVENTS_DROPPED,
    TAMPER_FILE_CHANGED,
    TAMPER_STORAGE_PRESSURE,
)
from tangie.detection.loader import RuleLoadError, RuleSet, load_rules
from tangie.detection.observation import Observation, make_observation
from tangie.service.pipeline import Pipeline
from tangie.storage import repository
from tangie.storage.bookmarks import load_bookmarks
from tangie.storage.commands import Heartbeat, RunRetention, SetServiceState
from tangie.storage.db import OpenReport, open_read_connection, open_write_connection
from tangie.storage.records import to_ms
from tangie.storage.writer import BatchWriter

log = logging.getLogger("tangie.service")

TICK_SECONDS: Final = 5.0
HEARTBEAT_SECONDS: Final = 60.0
FIRST_RETENTION_SECONDS: Final = 30.0
RETENTION_MORE_SECONDS: Final = 5.0
RETENTION_BUDGET_SECONDS: Final = 0.5
PRESSURE_RETENTION_SECONDS: Final = 60.0
MAX_RESTARTS: Final = 5
RESTART_WINDOW_SECONDS: Final = 600.0
REPLAY_MIN_SECONDS: Final = 60.0
ALERT_GATE_SECONDS: Final = 3600.0
MAX_PENDING_OBSERVATIONS: Final = 64
COLLECTOR_STOP_SECONDS: Final = 5.0
PROVIDER: Final = "Tangie-EDR.Service"
CHANNEL: Final = "Tangie-EDR"
DEV_RULES_DIR: Final = "dev-rules"
MAX_STAGED_FILES: Final = 500
MAX_STAGED_BYTES: Final = 64 * 1024  # igual que el tope por archivo de reglas (yamlsafe.MAX_YAML_BYTES)
_ATTR_REPARSE: Final = 0x400
KEY_LEARNED_KINDS: Final = "persistence_learned_kinds"
KEY_NETWORK_LEARNED: Final = "network_learned"

# Códigos estructurados de degradación (``CollectorHealth.codes``) que se traducen a una alerta (id 10).
_DEGRADATION_TEXT: Final = {
    "writer_unverifiable": "no se puede verificar el proceso escritor de los eventos",
    "workers_saturated": "demasiados trabajadores bloqueados: parte de la telemetría no se lee",
    "snapshot_partial": "lectura parcial por tiempo: parte de la telemetría no se lee",
}


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class StageError(OSError):
    """No se pudieron preparar las reglas de desarrollo."""


def stage_dev_rules(
    paths: TangiePaths,
    root: str,
    *,
    secure_directory: Callable[..., None] = acl.secure_directory,
) -> str:
    """Copia las reglas del árbol de desarrollo a ``data_root\\dev-rules`` (directorio seguro).

    El árbol de desarrollo lo puede escribir el usuario y no supera ``verify_secure_chain``; igual que
    ``sysmon apply --dev-source``, solo se carga una copia hecha por el administrador. Devuelve el
    directorio de destino. Requiere elevación (``secure_directory``).
    """
    src = os.path.join(paths.resources_dir, "rules")
    dst = os.path.join(paths.data_root, DEV_RULES_DIR)
    secure_directory(dst, False, root=root)
    wanted: dict[str, bytes] = {}
    try:
        names = sorted(
            n for n in os.listdir(src) if n.lower().endswith((".yml", ".json")) and n.isascii()
        )
    except OSError as exc:
        raise StageError(f"No se pudo listar las reglas de desarrollo: {exc}") from exc
    if len(names) > MAX_STAGED_FILES:
        raise StageError("Demasiados archivos de reglas.")
    for name in names:
        path = os.path.join(src, name)
        try:
            info = os.lstat(path)
            if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & _ATTR_REPARSE:
                raise StageError(f"{name} no es un archivo regular.")
            limit = 1024 * 1024 if name.lower().endswith(".json") else MAX_STAGED_BYTES
            with open(path, "rb") as fh:
                data = fh.read(limit + 1)
        except OSError as exc:
            raise StageError(f"No se pudo leer {name}: {exc}") from exc
        if len(data) > limit:
            raise StageError(f"{name} es demasiado grande.")
        wanted[name] = data
    for name, data in wanted.items():
        target = os.path.join(dst, name)
        try:
            fd, tmp = tempfile.mkstemp(dir=dst, prefix=".rules-", suffix=".tmp")
            try:
                with os.fdopen(fd, "wb") as fh:
                    fh.write(data)
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(tmp, target)
            except BaseException:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                raise
        except OSError as exc:
            raise StageError(f"No se pudo escribir {name}: {exc}") from exc
    try:  # lo que ya no existe en el origen se retira de la copia
        for name in os.listdir(dst):
            if name not in wanted and name.lower().endswith((".yml", ".json")):
                os.unlink(os.path.join(dst, name))
    except OSError as exc:
        raise StageError(f"No se pudo limpiar la copia de reglas: {exc}") from exc
    return dst


# --- piezas auxiliares ------------------------------------------------------------------


class AlertGate:
    """Como mucho una alerta por clave y ``interval`` segundos (la primera pasa siempre)."""

    def __init__(self, mono: Callable[[], float], interval: float = ALERT_GATE_SECONDS) -> None:
        self._mono = mono
        self._interval = interval
        self._last: dict[str, float] = {}

    def allow(self, key: str) -> bool:
        now = self._mono()
        last = self._last.get(key)
        if last is not None and now - last < self._interval:
            return False
        self._last[key] = now
        return True


class _SharedValidator:
    """Envuelve un ``EventValidator`` compartido: el colector no puede cerrarlo al terminar."""

    def __init__(self, real: EventValidator) -> None:
        self._real = real

    def __getattr__(self, name: str) -> Any:
        return getattr(self._real, name)

    def close(self) -> None:  # el servicio lo cierra al apagarse (``ValidatorPool.close``)
        return None


class ValidatorPool:
    """Un ``EventValidator`` por canal, conservado entre reinicios del colector."""

    def __init__(self, factory: Callable[[ChannelSpec], Any] = EventValidator) -> None:
        self._factory = factory
        self._real: dict[str, Any] = {}
        self._shared: dict[str, _SharedValidator] = {}
        self._lock = threading.Lock()

    def get(self, channel: str) -> Any:
        spec = next((s for s in CHANNELS if s.channel == channel), None)
        if spec is None:
            return None
        with self._lock:
            shared = self._shared.get(channel)
            if shared is None:
                real = self._factory(spec)
                self._real[channel] = real
                shared = self._shared[channel] = _SharedValidator(real)
            return shared

    def close(self) -> None:
        with self._lock:
            reals, self._real, self._shared = list(self._real.values()), {}, {}
        for real in reals:
            closer = getattr(real, "close", None)
            if callable(closer):
                try:
                    closer()
                except Exception:  # noqa: BLE001 - se sigue cerrando el resto
                    log.debug("No se pudo cerrar un validador.", exc_info=True)


@dataclass(frozen=True)
class StoredState:
    """Lo que el servicio recuerda de la ejecución anterior (leído de la base)."""

    last_seen: datetime | None = None
    learned_kinds: frozenset[str] = frozenset()
    network_learned: bool = False
    bookmarks: Mapping[str, str] = field(default_factory=dict)
    devices: Mapping[str, tuple[str, str | None]] = field(default_factory=dict)
    items: Mapping[tuple[str, str], str] = field(default_factory=dict)


@dataclass
class BuildContext:
    """Todo lo que necesita un fabricante de colectores (se reconstruye en cada reinicio)."""

    config: TangieConfig
    paths: TangiePaths
    sink: Pipeline
    state: StoredState
    validators: ValidatorPool
    clock: Callable[[], datetime]


Maker = Callable[[BuildContext], Any]


def _make_evtlog(source: str) -> Maker:
    def make(ctx: BuildContext) -> Any:
        found = build_collectors(
            ctx.config.collectors,
            ctx.sink,
            ctx.state.bookmarks,
            clock=ctx.clock,
            validators=ctx.validators,
            sources={source},
        )
        if len(found) != 1:
            raise RuntimeError(f"No se pudo construir el colector del canal {source}.")
        return found[0]

    return make


def _make_tamper(ctx: BuildContext) -> Any:
    from tangie.collectors.tamper import TamperMonitor  # noqa: PLC0415

    return TamperMonitor(ctx.config, ctx.sink, paths=ctx.paths, clock=ctx.clock)


def _make_arp(ctx: BuildContext) -> Any:
    from tangie.collectors.netinventory import NetInventoryCollector  # noqa: PLC0415

    return NetInventoryCollector(
        ctx.config,
        ctx.sink,
        known_devices=dict(ctx.state.devices),
        learned=ctx.state.network_learned,
        clock=ctx.clock,
    )


def _make_persistence(ctx: BuildContext) -> Any:
    from tangie.collectors.persistence import PersistenceCollector  # noqa: PLC0415

    return PersistenceCollector(
        ctx.config,
        ctx.sink,
        known_items=dict(ctx.state.items),
        learned_kinds=ctx.state.learned_kinds,
        clock=ctx.clock,
    )


def default_makers() -> dict[str, Maker]:
    makers: dict[str, Maker] = {f"evtlog-{spec.source}": _make_evtlog(spec.source) for spec in CHANNELS}
    makers.update({"tamper": _make_tamper, "arp": _make_arp, "persistence": _make_persistence})
    return makers


def enabled_collectors(config: TangieConfig) -> list[str]:
    """Nombres de los colectores activos según la configuración, en orden de arranque."""
    names = [f"evtlog-{s.source}" for s in CHANNELS if getattr(config.collectors, s.source, False)]
    if config.collectors.tamper:
        names.append("tamper")
    if config.network.enabled and config.collectors.arp:
        names.append("arp")
    if config.collectors.persistence:
        names.append("persistence")
    return names


@dataclass
class CoreDeps:
    """Dependencias del sistema (sustituibles en las pruebas)."""

    program_data_dir: Callable[[], str] = winpaths.program_data_dir
    secure_directory: Callable[..., None] = acl.secure_directory
    verify_secure_tree: Callable[[str, str], None] = acl.verify_secure_tree
    configure_logging: Callable[..., Any] = configure_logging
    load_config: Callable[..., TangieConfig] = load_config
    open_write: Callable[..., Any] = open_write_connection
    open_read: Callable[..., Any] = open_read_connection
    make_writer: Callable[..., BatchWriter] = BatchWriter
    load_rules: Callable[..., Any] = load_rules
    stage_rules: Callable[[TangiePaths, str], str] = stage_dev_rules


@dataclass
class _Slot:
    name: str
    maker: Maker
    channel: str | None
    instance: Any = None
    restarts: deque[float] = field(default_factory=deque)
    given_up: bool = False
    replay_after: float = 0.0
    started_ok: bool = False


@dataclass(frozen=True)
class ShutdownReport:
    clean: bool
    stuck: tuple[str, ...]
    writer_closed: bool
    flushed: bool


@dataclass(frozen=True)
class CoreHealth:
    """Instantánea de salud del servicio (la usará el IPC en H1h)."""

    collectors: Mapping[str, CollectorHealth]
    restarts: Mapping[str, int]
    gave_up: tuple[str, ...]
    writer: Any
    pipeline: Any
    engine: Any
    notes: Mapping[str, str]
    fatal: str | None
    ticks: int
    tick_errors: int


class ServiceCore:
    """Arranque, supervisión y parada del servicio (ver el docstring del módulo)."""

    def __init__(
        self,
        paths: TangiePaths,
        config: TangieConfig | None = None,
        *,
        clock: Callable[[], datetime] = _utc_now,
        mono: Callable[[], float] = time.monotonic,
        deps: CoreDeps | None = None,
        makers: Mapping[str, Maker] | None = None,
        frozen: bool | None = None,
        tick_seconds: float = TICK_SECONDS,
    ) -> None:
        self.paths = paths
        self._config = config
        self._clock = clock
        self._mono = mono
        self._deps = deps if deps is not None else CoreDeps()
        self._makers = {**default_makers(), **(makers or {})}
        self._frozen = bool(getattr(sys, "frozen", False)) if frozen is None else frozen
        self._tick_seconds = tick_seconds
        self._rid = to_ms(clock())
        self._gate = AlertGate(mono)
        self._wlog = RateLimitedLog(log, per_minute=10, monotonic=mono)
        self._validators = ValidatorPool()
        self._slots: list[_Slot] = []
        self._pending_obs: deque[Observation] = deque()
        self.fatal_on_stuck = False  # D3: en modo servicio un colector bloqueado termina el proceso (el SCM lo reinicia)
        self._alerts_dropped = 0
        self._seen_synthetic: dict[str, int] = {}
        self._pressure_suppressed = 0
        self._staged_rules = False
        self._notes: dict[str, str] = {}
        self._fatal: str | None = None
        self._stopping = False
        self._started = False
        self._root = ""
        self._ticks = 0
        self._tick_errors = 0
        self.writer: BatchWriter | None = None
        self.engine: DetectionEngine | None = None
        self.pipeline: Pipeline | None = None
        self.open_report: OpenReport | None = None
        self.state = StoredState()
        # planificación
        self._next_heartbeat = 0.0
        self._next_retention = 0.0
        self._retention_future: Any = None
        self._heartbeat_future: Any = None
        self._pressure_retention_after = 0.0
        # seguimiento de la salud
        self._last_level = 0
        self._seen_dropped = 0
        self._seen_dropped_pressure = 0
        self._seen_disk_errors = 0
        self._unreported = {"dropped": 0, "dropped_pressure": 0}
        self._sync: dict[str, tuple[str, Any]] = {}  # clave -> (último valor enviado, futuro)

    # ------------------------------------------------------------------ acceso
    @property
    def config(self) -> TangieConfig:
        if self._config is None:
            raise RuntimeError("La configuración aún no se cargó (llame a startup()).")
        return self._config

    @property
    def shutdown_timeout(self) -> float:
        """Plazo de parada (segundos) de la configuración; 20 si aún no se cargó."""
        return 20.0 if self._config is None else float(self._config.service.shutdown_timeout_seconds)

    @property
    def fatal(self) -> str | None:
        return self._fatal

    @property
    def slots(self) -> list[_Slot]:
        return self._slots

    # ----------------------------------------------------------------- arranque
    def startup(self) -> None:
        """Ver el docstring del módulo. Ante un fallo libera lo abierto y relanza la excepción."""
        try:
            self._startup()
        except BaseException:
            self._abort_startup()
            raise

    def _abort_startup(self) -> None:
        writer, self.writer = self.writer, None
        if writer is not None:
            try:
                writer.close(5.0)
            except Exception:  # noqa: BLE001
                log.exception("No se pudo cerrar el escritor tras un arranque fallido.")
        self._validators.close()

    def _startup(self) -> None:
        deps, p = self._deps, self.paths
        self._root = root = deps.program_data_dir()
        for directory in (p.data_root, p.data_dir, p.logs_dir):
            deps.secure_directory(directory, False, root=root)
        deps.verify_secure_tree(p.data_root, root)
        deps.configure_logging(p.logs_dir, "tangie", logging.INFO, root=root)
        if self._config is None:
            self._config = deps.load_config(p.config_path, root=root)
        cfg = self._config
        deps.configure_logging(p.logs_dir, "tangie", getattr(logging, cfg.service.log_level), root=root)
        log.info("Tangie-EDR: arrancando (%s).", "congelado" if self._frozen else "desarrollo")

        writer = deps.make_writer(
            lambda: deps.open_write(p.db_path, root, max_db_mb=cfg.storage.max_db_mb),
            retention=cfg.retention,
            max_db_mb=cfg.storage.max_db_mb,
            batch_size=cfg.storage.batch_size,
            batch_timeout_seconds=cfg.storage.batch_timeout_seconds,
            queue_size=cfg.storage.queue_size,
            dedup_window_seconds=cfg.detection.alert_dedup_window_seconds,
        )
        writer.start()
        self.writer = writer
        self.open_report = writer.open_report

        ruleset, rules_problem = self._load_rules(cfg)
        self.engine = DetectionEngine(ruleset, cfg.detection, clock=self._clock, monotonic=self._mono)
        self.state = self._read_state()
        self.pipeline = Pipeline(
            self.engine, writer, queue_capacity=cfg.storage.queue_size, mono=self._mono
        )
        self._startup_alerts(ruleset, rules_problem)
        self._build_slots()
        now = self._mono()
        self._next_heartbeat = now  # el primer latido se escribe en el primer ciclo
        self._next_retention = now + FIRST_RETENTION_SECONDS
        self._sync = {
            KEY_LEARNED_KINDS: (",".join(sorted(self.state.learned_kinds)), None),
            KEY_NETWORK_LEARNED: ("1" if self.state.network_learned else "", None),
        }
        self._started = True

    # --- reglas -------------------------------------------------------------------
    def _load_rules(self, cfg: TangieConfig) -> tuple[RuleSet, str]:
        """Carga las reglas; ``(RuleSet, problema)``: ``problema`` vacío si todo va bien."""
        p = self.paths
        try:
            if self._frozen:
                rules_dir, rules_root = os.path.join(p.resources_dir, "rules"), p.install_dir
            else:
                rules_dir, rules_root = self._deps.stage_rules(p, self._root), self._root
                self._staged_rules = True
            result = self._deps.load_rules(
                rules_dir, rules_root, disabled_ids=cfg.detection.disabled_rule_ids
            )
        except (RuleLoadError, acl.InsecurePathError, OSError) as exc:
            log.error("No se pudieron cargar las reglas (%s).", type(exc).__name__)
            return RuleSet(), "no se pudieron cargar"
        if result.rejected:
            return result.ruleset, str(len(result.rejected))
        return result.ruleset, ""

    # --- estado guardado --------------------------------------------------------------
    def _read_state(self) -> StoredState:
        conn = self._deps.open_read(self.paths.db_path, self._root)
        try:
            last_seen = _parse_time(repository.get_service_state(conn, "last_seen"))
            kinds = repository.get_service_state(conn, KEY_LEARNED_KINDS) or ""
            learned = repository.get_service_state(conn, KEY_NETWORK_LEARNED) == "1"
            return StoredState(
                last_seen=last_seen,
                learned_kinds=frozenset(k for k in kinds.split(",") if k),
                network_learned=learned,
                bookmarks=load_bookmarks(conn),
                devices=repository.device_map(conn),
                items=repository.list_persistence_items(conn),
            )
        finally:
            conn.close()

    # --- alertas ----------------------------------------------------------------------
    def _next_rid(self) -> int:
        self._rid += 1
        return self._rid

    def _emit_tamper(self, event_id: int, fields: Mapping[str, str]) -> None:
        clean = {k: v for k, v in fields.items() if v != ""}
        obs = make_observation(
            "tamper",
            event_id,
            clean,
            time_utc=self._clock(),
            channel=CHANNEL,
            provider=PROVIDER,
            record_id=self._next_rid(),
        )
        self._submit_obs(obs)

    def _submit_obs(self, obs: Observation) -> None:
        pipeline = self.pipeline
        assert pipeline is not None
        # SEC-02: cada observación del núcleo se evalúa al llegar; solo las que el escritor rechaza
        # (contrapresión) esperan a un reintento, nunca detrás de otra retenida.
        try:
            if pipeline.submit_observation(obs):
                return
        except Exception:  # noqa: BLE001 - una alerta no debe tumbar el servicio
            log.exception("No se pudo entregar una alerta del servicio.")
            return
        if len(self._pending_obs) >= MAX_PENDING_OBSERVATIONS:
            self._pending_obs.popleft()
            self._alerts_dropped += 1
            self._unreported["dropped"] += 1
            self._notes["alerts_dropped"] = (
                f"se descartaron {self._alerts_dropped} alertas del servicio por desbordar la cola local"
            )
        self._pending_obs.append(obs)

    def _retry_pending(self) -> None:
        pipeline = self.pipeline
        assert pipeline is not None
        waiting = list(self._pending_obs)
        self._pending_obs.clear()
        for obs in waiting:  # se intentan todas: una rechazada no frena a las demás
            try:
                accepted = pipeline.submit_observation(obs)
            except Exception:  # noqa: BLE001
                log.exception("No se pudo entregar una alerta del servicio.")
                continue
            if not accepted:
                self._pending_obs.append(obs)

    def _alert_once(self, key: str, event_id: int, fields: Mapping[str, str]) -> bool:
        if not self._gate.allow(key):
            return False
        self._emit_tamper(event_id, fields)
        return True

    def _startup_alerts(self, ruleset: RuleSet, rules_problem: str) -> None:
        from tangie.collectors.tamper import downtime_observation  # noqa: PLC0415

        now = self._clock()
        gap = downtime_observation(self.state.last_seen, now, record_id=self._next_rid())
        if gap is not None:
            self._submit_obs(gap)
        report = self.open_report
        if report is not None and report.recreated:
            self._emit_tamper(
                TAMPER_FILE_CHANGED,
                {
                    "Detail": "base de datos dañada y recreada",
                    "Path": os.path.basename(report.quarantine_path or ""),
                    "Expected": "base de datos íntegra",
                    "Actual": "se puso en cuarentena y se creó una nueva",
                },
            )
        if self._staged_rules:  # SEC-10: las reglas salen de una copia hecha del árbol de desarrollo
            self._emit_tamper(
                TAMPER_FILE_CHANGED,
                {
                    "Detail": "reglas de desarrollo sin verificar",
                    "Expected": "reglas de la instalación verificada",
                    "Actual": "copia de las reglas del árbol de desarrollo",
                },
            )
        if rules_problem:
            self._emit_tamper(
                TAMPER_FILE_CHANGED,
                {
                    "Detail": f"reglas de detección rechazadas: {rules_problem}",
                    "Expected": "todas las reglas cargadas y verificadas",
                    "Actual": f"{rules_problem} rechazadas",
                },
            )
        engine = self.engine
        assert engine is not None
        inactive = engine.health().inactive_tamper_rules
        if inactive:
            self._emit_tamper(
                TAMPER_FILE_CHANGED,
                {
                    "Detail": "reglas de manipulación desactivadas por configuración",
                    "Expected": "reglas de manipulación activas",
                    "Actual": ", ".join(inactive)[:200],
                    "Count": str(len(inactive)),
                },
            )

    # --- colectores -----------------------------------------------------------------
    def _context(self) -> BuildContext:
        assert self.pipeline is not None
        return BuildContext(
            config=self.config,
            paths=self.paths,
            sink=self.pipeline,
            state=self.state,
            validators=self._validators,
            clock=self._clock,
        )

    def _build_slots(self) -> None:
        self._slots = []
        for name in enabled_collectors(self.config):
            maker = self._makers[name]
            channel = next((s.channel for s in CHANNELS if f"evtlog-{s.source}" == name), None)
            self._slots.append(_Slot(name, maker, channel))

    def _start_slot(self, slot: _Slot) -> bool:
        try:
            instance = slot.maker(self._context())
            instance.start()
        except Exception:  # noqa: BLE001 - un colector que no arranca no impide los demás
            log.exception("No se pudo iniciar el colector %s.", slot.name)
            return False
        slot.instance = instance
        slot.started_ok = True
        return True

    def _start_collectors(self) -> None:
        for slot in self._slots:
            if not self._start_slot(slot):
                slot.restarts.append(self._mono())

    # --- ejecución ----------------------------------------------------------------------
    def run(self, stop_event: threading.Event) -> int:
        """Arranca los colectores y supervisa hasta ``stop_event``. Devuelve 0 o un código de fallo."""
        if not self._started:
            raise RuntimeError("Falta llamar a startup().")
        self._start_collectors()
        next_tick = self._mono()
        while not stop_event.is_set() and self._fatal is None:
            now = self._mono()
            if now >= next_tick:
                self.tick()
                next_tick = now + self._tick_seconds
            stop_event.wait(timeout=max(0.0, min(0.5, next_tick - self._mono())))
        return 0 if self._fatal is None else 1

    def tick(self) -> None:
        """Un ciclo de supervisión; cada paso está aislado (un error se registra y se cuenta)."""
        self._ticks += 1
        now = self._mono()
        for name, step in (
            ("alertas pendientes", self._retry_pending),
            ("colectores", lambda: self._supervise(now)),
            ("motor", self._engine_tick),
            ("latido", lambda: self._heartbeat_step(now)),
            ("retención", lambda: self._retention_step(now)),
            ("estado", self._state_step),
            ("salud", lambda: self._health_step(now)),
        ):
            try:
                step()
            except Exception:  # noqa: BLE001 - el bucle de supervisión nunca debe morir
                self._tick_errors += 1
                self._wlog.warning("Falló el paso '%s' de la supervisión.", name, exc_info=True)

    def _engine_tick(self) -> None:
        assert self.engine is not None
        self.engine.tick()

    # --- supervisión de colectores -----------------------------------------------------
    def _supervise(self, now: float) -> None:
        for slot in self._slots:
            if slot.given_up or self._stopping:
                continue
            health = self._slot_health(slot)
            if health is None or health.state in ("failed", "stopped"):
                self._restart(slot, now, counted=True)
                continue
            if health.state == "degraded":
                self._degradation_alerts(slot, health)
        self._replay_tainted(now)

    @staticmethod
    def _alive(instance: Any) -> bool:
        """¿Sigue vivo el hilo del colector? Falla cerrado: sin ``alive()`` o si falla, se asume vivo."""
        try:
            return bool(instance.alive())
        except Exception:  # noqa: BLE001 - incluye AttributeError
            return True

    @staticmethod
    def _slot_health(slot: _Slot) -> CollectorHealth | None:
        if slot.instance is None:
            return None
        try:
            return slot.instance.health()  # type: ignore[no-any-return]
        except Exception:  # noqa: BLE001
            log.exception("No se pudo consultar la salud del colector %s.", slot.name)
            return None

    def _restart(self, slot: _Slot, now: float, *, counted: bool) -> None:
        if counted:
            while slot.restarts and now - slot.restarts[0] > RESTART_WINDOW_SECONDS:
                slot.restarts.popleft()
            if len(slot.restarts) >= MAX_RESTARTS:
                slot.given_up = True
                log.error("El colector %s agotó sus reinicios; se deja detenido.", slot.name)
                self._emit_tamper(
                    TAMPER_EVENTS_DROPPED,
                    {
                        "Detail": "colector detenido: se agotaron los reinicios",
                        "Channel": slot.name,
                        "Count": str(len(slot.restarts)),
                    },
                )
                if slot.instance is not None and self._alive(slot.instance):
                    # D3: el hilo sigue vivo tras varios intentos de pararlo (bloqueado, no fallido).
                    self._notes[f"stuck:{slot.name}"] = f"colector bloqueado que no se puede detener: {slot.name}"
                    if self.fatal_on_stuck and self._fatal is None:
                        self._fatal = f"colector bloqueado: {slot.name}"
                        log.critical("El colector %s está bloqueado; el servicio terminará para reiniciarse.", slot.name)
                return
            slot.restarts.append(now)
            log.warning("El colector %s dejó de funcionar; se reinicia.", slot.name)
        old = slot.instance
        note_key = f"restart:{slot.name}"
        if old is not None:
            try:
                old.stop(1.0 if counted else COLLECTOR_STOP_SECONDS)
            except Exception:  # noqa: BLE001
                log.exception("No se pudo detener el colector %s antes de reiniciarlo.", slot.name)
            if self._alive(old):
                # SEC-04/14: nunca dos instancias sobre un mismo canal; se conserva la vieja y se reintenta.
                # (``health().state`` dice "stopped" en cuanto se pide la parada; solo ``alive()`` es fiable.)
                self._notes[note_key] = f"colector bloqueado al reiniciar: {slot.name}"
                log.error("El colector %s no se detuvo; se reintenta en el siguiente ciclo.", slot.name)
                return
        self._notes.pop(note_key, None)
        # Orden (SEC-12): 1) lo aprendido por la instancia vieja se encola, 2) se vacía el escritor
        # (marcadores y estado ya confirmados), 3) se relee el estado, 4) solo si el vaciado salió
        # bien se quita la marca del canal, 5) se arranca la nueva instancia.
        try:
            self._state_step()
        except Exception:  # noqa: BLE001
            log.exception("No se pudo guardar el aprendizaje de %s antes de reiniciarlo.", slot.name)
        slot.instance = None
        writer = self.writer
        flushed = writer.flush(5.0) if writer is not None else False
        try:
            self.state = self._read_state()
        except Exception:  # noqa: BLE001 - se usa el estado anterior
            log.exception("No se pudo releer el estado para reiniciar %s.", slot.name)
        if writer is not None and flushed and slot.channel is not None:
            writer.clear_channel_taint(slot.channel)
        self._start_slot(slot)

    def _replay_tainted(self, now: float) -> None:
        """Relee un canal si el escritor perdió un evento Media+ (SQLITE_FULL real) y ya hay espacio."""
        writer = self.writer
        if writer is None:
            return
        tainted = writer.tainted_channels()
        if not tainted or writer.health().pressure_level >= 2:
            return
        for slot in self._slots:
            if slot.channel in tainted and not slot.given_up and now >= slot.replay_after:
                slot.replay_after = now + REPLAY_MIN_SECONDS
                log.warning("Se relee el canal %s (se perdieron eventos por presión de espacio).", slot.name)
                self._restart(slot, now, counted=False)

    def _degradation_alerts(self, slot: _Slot, health: CollectorHealth) -> None:
        for code in sorted(health.codes & _DEGRADATION_TEXT.keys()):  # códigos, no texto (SEC-08)
            self._alert_once(
                f"degraded:{slot.name}:{code}",
                TAMPER_EVENTS_DROPPED,
                {
                    "Detail": f"colector degradado: {_DEGRADATION_TEXT[code]}",
                    "Channel": slot.name,
                },
            )

    # --- latido, retención y estado ------------------------------------------------------
    def _heartbeat_step(self, now: float) -> None:
        writer = self.writer
        assert writer is not None
        future = self._heartbeat_future
        if future is not None and future.done():
            if future.exception() is not None:
                self._wlog.warning("Falló el latido (%s).", type(future.exception()).__name__)
            self._heartbeat_future = None
        if now >= self._next_heartbeat and self._heartbeat_future is None:
            self._next_heartbeat = now + HEARTBEAT_SECONDS
            self._heartbeat_future = writer.submit_command(Heartbeat(self._clock()), internal=True)

    def _retention_step(self, now: float) -> None:
        writer = self.writer
        assert writer is not None
        interval = self.config.storage.retention_interval_minutes * 60.0
        future = self._retention_future
        if future is not None:
            if not future.done():
                return
            self._retention_future = None
            exc = future.exception()
            if exc is not None:
                self._wlog.warning("Falló la retención (%s).", type(exc).__name__)
                self._next_retention = now + 300.0
            else:
                report = future.result()
                self._next_retention = now + (
                    RETENTION_MORE_SECONDS if getattr(report, "more_pending", False) else interval
                )
            return
        pressure = writer.health().pressure_level >= 1 and now >= self._pressure_retention_after
        if now >= self._next_retention or pressure:
            if pressure:
                self._pressure_retention_after = now + PRESSURE_RETENTION_SECONDS
            self._retention_future = writer.submit_command(
                RunRetention(self._clock(), RETENTION_BUDGET_SECONDS), internal=True
            )

    def _state_step(self) -> None:
        """Persiste el aprendizaje (tipos de persistencia y red) cuando cambia."""
        writer = self.writer
        assert writer is not None
        learned = self._collector_value("persistence", "learned_kinds")
        if learned is not None:
            self._persist(KEY_LEARNED_KINDS, ",".join(sorted(learned)))
        net = self._collector_stats("arp")
        if net is not None and net.get("learning") is False:
            self._persist(KEY_NETWORK_LEARNED, "1")

    def _collector_value(self, name: str, attr: str) -> Any:
        slot = next((s for s in self._slots if s.name == name), None)
        return None if slot is None or slot.instance is None else getattr(slot.instance, attr, None)

    def _collector_stats(self, name: str) -> Mapping[str, Any] | None:
        slot = next((s for s in self._slots if s.name == name), None)
        stats = getattr(slot.instance, "stats", None) if slot is not None else None
        return stats() if callable(stats) else None

    def _persist(self, key: str, value: str) -> None:
        writer = self.writer
        assert writer is not None
        sent, future = self._sync.get(key, ("", None))
        if future is not None and future.done():
            if future.exception() is not None:
                sent = ""  # no se guardó: se vuelve a enviar
            future = None
        if future is None and value != sent and value:
            future = writer.submit_command(SetServiceState(key, value), internal=True)
            sent = value
        self._sync[key] = (sent, future)

    # --- salud -> alertas -------------------------------------------------------------
    def _health_step(self, now: float) -> None:
        writer, pipeline = self.writer, self.pipeline
        assert writer is not None and pipeline is not None
        h = writer.health()
        ps = pipeline.stats()
        if (h.failed or not h.running) and not self._stopping and self._fatal is None:
            self._fatal = "almacenamiento detenido"
            log.critical("El escritor de almacenamiento se detuvo; el servicio terminará para reiniciarse.")
            self._emit_tamper(
                TAMPER_EVENTS_DROPPED, {"Detail": "almacenamiento detenido", "Channel": "storage"}
            )
            return
        if h.pressure_level >= 2 and self._last_level < 2:
            fields = {
                "Detail": "presión de almacenamiento crítica: se descartan los eventos Info y Baja (el resto y las alertas se guardan)",
                "Expected": "espacio suficiente",
                "Actual": f"nivel {h.pressure_level}",
            }
            if self._pressure_suppressed:
                fields["Count"] = str(self._pressure_suppressed + 1)  # entradas anteriores suprimidas + esta
            if self._alert_once("pressure", TAMPER_STORAGE_PRESSURE, fields):
                self._pressure_suppressed = 0
            else:
                self._pressure_suppressed += 1  # SEC-08: se cuentan y se informan en la próxima
        if h.pressure_level != self._last_level:
            log.info("Presión de almacenamiento: nivel %d -> %d.", self._last_level, h.pressure_level)
        self._last_level = h.pressure_level
        dropped_pressure = h.dropped_pressure + ps.pressure_dropped
        self._unreported["dropped"] += max(0, h.dropped - self._seen_dropped)
        self._unreported["dropped_pressure"] += max(0, dropped_pressure - self._seen_dropped_pressure)
        self._seen_dropped, self._seen_dropped_pressure = h.dropped, dropped_pressure
        for slot in self._slots:  # observaciones sintéticas perdidas por desbordar la cola local de un colector
            snapshot = self._slot_health(slot)
            if snapshot is None:
                continue
            last = self._seen_synthetic.get(slot.name, 0)
            self._unreported["dropped"] += max(0, snapshot.synthetic_dropped - last)
            self._seen_synthetic[slot.name] = snapshot.synthetic_dropped
        details = {
            "dropped": "eventos descartados por saturación o fallo del almacenamiento",
            "dropped_pressure": "eventos descartados por presión de almacenamiento",
        }
        for key, text in details.items():
            count = self._unreported[key]
            if count > 0 and self._alert_once(
                key, TAMPER_EVENTS_DROPPED, {"Detail": text, "Count": str(count)}
            ):
                self._unreported[key] = 0
        if h.disk_check_errors > self._seen_disk_errors:
            self._notes["disk_check"] = (
                f"{h.disk_check_errors} errores al medir el espacio libre del volumen"
            )
        self._seen_disk_errors = h.disk_check_errors

    # ---------------------------------------------------------------------- salud
    def health(self) -> CoreHealth:
        collectors: dict[str, CollectorHealth] = {}
        for slot in self._slots:
            snapshot = self._slot_health(slot)
            if snapshot is not None:
                collectors[slot.name] = snapshot
        assert self.writer is not None and self.pipeline is not None and self.engine is not None
        return CoreHealth(
            collectors=collectors,
            restarts={s.name: len(s.restarts) for s in self._slots},
            gave_up=tuple(s.name for s in self._slots if s.given_up),
            writer=self.writer.health(),
            pipeline=self.pipeline.stats(),
            engine=self.engine.health(),
            notes=dict(self._notes),
            fatal=self._fatal,
            ticks=self._ticks,
            tick_errors=self._tick_errors,
        )

    # ------------------------------------------------------------------------ parada
    def shutdown(
        self, timeout: float = 20.0, progress: Callable[[str], None] | None = None
    ) -> ShutdownReport:
        """Detiene los colectores (orden inverso), vacía y cierra el escritor y los validadores.

        Todo está acotado por ``timeout`` (reparto: 60 % colectores, 20 % vaciado, el resto cierre).
        Siempre se intentan todos los pasos; ``progress`` recibe el nombre de cada etapa.
        """
        self._stopping = True
        started = self._mono()

        def note(text: str) -> None:
            if progress is not None:
                try:
                    progress(text)
                except Exception:  # noqa: BLE001
                    log.debug("Falló el aviso de progreso.", exc_info=True)

        stuck: list[str] = []
        live = [s for s in reversed(self._slots) if s.instance is not None]
        share = max(0.2, 0.6 * timeout / max(len(live), 1))
        for slot in live:
            note(f"deteniendo {slot.name}")
            budget = max(0.1, min(share, timeout * 0.6 - (self._mono() - started)))
            try:
                slot.instance.stop(budget)
            except Exception:  # noqa: BLE001
                log.exception("Falló la parada del colector %s.", slot.name)
            if self._alive(slot.instance):
                stuck.append(slot.name)
        flushed, closed = True, True  # sin escritor (arranque fallido) no hay nada que vaciar ni cerrar
        writer = self.writer
        if writer is not None:
            note("guardando datos")
            try:
                self._retry_pending()
            except Exception:  # noqa: BLE001
                log.exception("No se pudieron entregar las alertas pendientes al apagar.")
            writer.submit_command(Heartbeat(self._clock()), internal=True)  # reduce el "hueco" del próximo arranque
            remaining = max(0.5, timeout - (self._mono() - started))
            flushed = writer.flush(min(remaining, 0.2 * timeout + 1.0))
            note("cerrando el almacenamiento")
            remaining = max(0.5, timeout - (self._mono() - started))
            closed = writer.close(remaining)
        self._validators.close()
        note("detenido")
        return ShutdownReport(not stuck and flushed and closed, tuple(stuck), closed, flushed)


def _parse_time(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        moment = datetime.fromisoformat(value)
    except ValueError:
        return None
    if moment.tzinfo is None:
        return None
    return moment.astimezone(timezone.utc)
