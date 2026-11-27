"""Piezas comunes de los colectores sintéticos de H1f (inventario de red y persistencia).

* ``BoundedCaller``: ejecuta llamadas que pueden bloquearse (``SendARP``, ``DnsQuery_W``, WMI,
  abrir un archivo con un oplock de un tercero) en hilos desechables con un plazo duro. Si la llamada
  no termina, el hilo se ABANDONA (es demonio: no impide cerrar el proceso), se cuenta y el colector
  sigue. Hay un máximo de hilos abandonados vivos a la vez: pasado ese tope se rechazan llamadas
  nuevas (``WorkerBusy``) en lugar de acumular hilos bloqueados.
* ``SyntheticCollector``: ciclo de vida de un colector con un hilo acotado (no demonio), aislamiento
  de excepciones, salud, cola local de observaciones con contrapresión y ``record_id`` monótono
  (contador sembrado con la hora en ms, igual que el monitor de manipulación).
"""

from __future__ import annotations

import logging
import queue
import threading
import time
from collections import deque
from datetime import datetime, timezone
from typing import Any, Callable, Final, Iterable, Mapping

import pythoncom
import pywintypes
import win32event

from tangie.collectors.base import CollectorHealth, CollectorState, RateLimitedLog, RecordSink
from tangie.detection.observation import Observation, make_observation
from tangie.storage.records import DeviceRecord, PersistenceRecord, to_ms

MAX_PENDING: Final = 1024
RETRY_PENDING_SECONDS: Final = 2.0
CHANNEL: Final = "Tangie-EDR"


class WorkerTimeout(TimeoutError):
    """La llamada no terminó en su plazo; el hilo se abandonó."""


class WorkerBusy(RuntimeError):
    """Hay demasiados hilos abandonados vivos: no se lanzan más llamadas."""


class _Worker:
    """Hilo persistente (un solo hilo por ``BoundedCaller``): COM se inicializa una vez y los trabajos entran por una cola."""

    def __init__(
        self,
        com: bool,
        name: str,
        thread_init: Callable[[], bool] | None = None,
        thread_exit: Callable[[], None] | None = None,
    ) -> None:
        self.com = com
        self.thread_init = thread_init
        self.thread_exit = thread_exit
        self.queue: queue.SimpleQueue[tuple[Any, Callable[[Any], Any]] | None] = queue.SimpleQueue()
        self.retired = False
        self.thread = threading.Thread(target=self._run, name=name, daemon=True)
        self.thread.start()

    def _run(self) -> None:
        initialized = False
        entered = _enter(self.thread_init)
        try:
            if self.com:
                try:
                    pythoncom.CoInitializeEx(pythoncom.COINIT_MULTITHREADED)
                    initialized = True
                except pythoncom.com_error:
                    initialized = False
            while True:
                entry = self.queue.get()
                if entry is None:
                    return
                job, fn = entry
                try:
                    job.value = fn(job.item)
                except Exception as exc:  # noqa: BLE001 - se devuelve al llamador
                    job.error = exc
                finally:
                    del fn
                    job.done.set()
                if self.retired:
                    return  # el llamador lo abandonó: termina en cuanto acaba el trabajo bloqueado
        finally:
            if initialized:
                try:
                    pythoncom.CoUninitialize()
                except pythoncom.com_error:
                    pass
            _leave(entered, self.thread_exit)


def _enter(thread_init: Callable[[], bool] | None) -> bool:
    """Ejecuta el gancho de inicio del hilo (p. ej. un privilegio acotado al hilo); nunca propaga."""
    if thread_init is None:
        return False
    try:
        return bool(thread_init())
    except Exception:  # noqa: BLE001 - el trabajador debe arrancar aunque el gancho falle
        logging.getLogger("tangie.collectors.synthetic").warning(
            "Falló el gancho de inicio de un trabajador.", exc_info=True
        )
        return False


def _leave(entered: bool, thread_exit: Callable[[], None] | None) -> None:
    if not entered or thread_exit is None:
        return
    try:
        thread_exit()
    except Exception:  # noqa: BLE001
        logging.getLogger("tangie.collectors.synthetic").warning(
            "Falló el gancho de fin de un trabajador.", exc_info=True
        )


class _Job:
    __slots__ = ("item", "thread", "done", "value", "error", "deadline", "worker")

    def __init__(self, item: Any) -> None:
        self.item = item
        self.worker: _Worker | None = None
        self.thread: threading.Thread | None = None
        self.done = threading.Event()
        self.value: Any = None
        self.error: BaseException | None = None
        self.deadline = 0.0


class BoundedCaller:
    """Llamadas con plazo duro en hilos desechables (ver el docstring del módulo)."""

    def __init__(
        self,
        *,
        max_abandoned: int = 4,
        com: bool = False,
        name: str = "tangie-worker",
        clock: Callable[[], float] = time.monotonic,
        poll_seconds: float = 0.01,
        persistent: bool | None = None,
        thread_init: Callable[[], bool] | None = None,
        thread_exit: Callable[[], None] | None = None,
    ) -> None:
        # ``thread_init``/``thread_exit``: se ejecutan EN cada hilo trabajador (H1g: SeBackupPrivilege
        # acotado al hilo; ``thread_exit`` solo se llama si ``thread_init`` devolvió True).
        self._thread_init = thread_init
        self._thread_exit = thread_exit
        self._max_abandoned = max_abandoned
        self._com = com
        self._name = name
        self._clock = clock
        self._poll = poll_seconds
        # QA-01: los trabajadores COM son UN hilo persistente (no uno desechable por llamada: cada hilo
        # desechable de COM deja un identificador abierto). Los demás siguen siendo desechables.
        self._persistent = com if persistent is None else persistent
        self._worker: _Worker | None = None
        self._lock = threading.Lock()
        self._abandoned: list[threading.Thread] = []
        self._retired: list[_Worker] = []
        self.abandoned_total = 0

    def close(self) -> None:
        """Termina el hilo persistente y despierta a los retirados (cada uno sale al quedar libre)."""
        with self._lock:
            worker, self._worker = self._worker, None
            retired = [w for w in self._retired if w.thread.is_alive()]
            self._retired = []
        for w in ([worker] if worker is not None else []) + retired:
            w.queue.put(None)

    @property
    def abandoned_alive(self) -> int:
        with self._lock:
            self._abandoned = [t for t in self._abandoned if t.is_alive()]
            return len(self._abandoned)

    def _spawn(self, job: _Job, fn: Callable[[Any], Any], timeout: float) -> None:
        job.deadline = self._clock() + timeout

        def target() -> None:
            initialized = False
            entered = _enter(self._thread_init)
            try:
                if self._com:
                    pythoncom.CoInitializeEx(pythoncom.COINIT_MULTITHREADED)
                    initialized = True
                job.value = fn(job.item)
            except Exception as exc:  # noqa: BLE001 - se devuelve al llamador
                job.error = exc
            finally:
                if initialized:
                    try:
                        pythoncom.CoUninitialize()
                    except pythoncom.com_error:
                        pass
                _leave(entered, self._thread_exit)
                job.done.set()

        thread = threading.Thread(target=target, name=self._name, daemon=True)
        job.thread = thread
        thread.start()

    def _abandon(self, job: _Job) -> None:
        with self._lock:
            self.abandoned_total += 1
            if job.worker is not None:
                job.worker.retired = True
                # SEC-A: si el trabajo terminó justo en el plazo, el hilo ya volvió a ``queue.get()`` sin ver
                # ``retired``; el centinela lo despierta para que salga en cuanto esté libre.
                job.worker.queue.put(None)
                if self._worker is job.worker:
                    self._worker = None  # la siguiente llamada arranca un trabajador nuevo
                self._abandoned.append(job.worker.thread)
                self._retired = [w for w in self._retired if w.thread.is_alive()] + [job.worker]
            elif job.thread is not None:
                self._abandoned.append(job.thread)

    def _submit(self, job: _Job, fn: Callable[[Any], Any], timeout: float) -> None:
        if not self._persistent:
            self._spawn(job, fn, timeout)
            return
        job.deadline = self._clock() + timeout
        with self._lock:
            if self._worker is None:
                self._worker = _Worker(self._com, self._name, self._thread_init, self._thread_exit)
            worker = self._worker
        job.worker = worker
        worker.queue.put((job, fn))

    def call(
        self, fn: Callable[[Any], Any], arg: Any, *, timeout: float, stop: Callable[[], bool] | None = None
    ) -> Any:
        """Ejecuta ``fn(arg)``; ``WorkerTimeout`` si excede ``timeout`` o si ``stop()`` pasa a verdadero.

        ``stop`` se consulta cada 0,2 s (SEC-14): el trabajo se abandona en lugar de retrasar la parada.
        """
        if self.abandoned_alive >= self._max_abandoned:
            raise WorkerBusy("demasiados trabajadores abandonados siguen bloqueados")
        job = _Job(arg)
        self._submit(job, fn, timeout)
        end = self._clock() + max(0.0, timeout)
        while not job.done.wait(max(0.0, min(0.2, end - self._clock()))):
            if stop is not None and stop():
                self._abandon(job)
                raise WorkerTimeout("la llamada se abandonó por la parada")
            if self._clock() >= end:
                self._abandon(job)
                raise WorkerTimeout(f"la llamada superó {timeout:g} s")
        if job.error is not None:
            raise job.error
        return job.value

    def map(
        self,
        fn: Callable[[Any], Any],
        items: Iterable[Any],
        *,
        timeout: float,
        concurrency: int,
        stop: Callable[[], bool] | None = None,
    ) -> list[tuple[Any, Any, BaseException | None]]:
        """Ejecuta ``fn`` sobre cada elemento (≤ ``concurrency`` a la vez, ``timeout`` por elemento).

        Devuelve ``(elemento, valor, error)`` en orden de finalización. Si ``stop()`` se vuelve
        verdadero se deja de lanzar trabajo y se devuelve lo terminado; lo no lanzado se omite.
        """
        pending = deque(items)
        running: list[_Job] = []
        out: list[tuple[Any, Any, BaseException | None]] = []
        if self._persistent:  # un solo hilo: secuencial
            while pending:
                if stop is not None and stop():
                    break
                item = pending.popleft()
                try:
                    out.append((item, self.call(fn, item, timeout=timeout, stop=stop), None))
                except Exception as exc:  # noqa: BLE001 - se devuelve por elemento
                    out.append((item, None, exc))
            return out
        while pending or running:
            if stop is not None and stop():
                break
            while pending and len(running) < max(1, concurrency):
                if self.abandoned_alive >= self._max_abandoned:
                    if not running:
                        while pending:
                            out.append((pending.popleft(), None, WorkerBusy("trabajadores abandonados bloqueados")))
                    break
                job = _Job(pending.popleft())
                self._spawn(job, fn, timeout)
                running.append(job)
            now = self._clock()
            for job in list(running):
                if job.done.is_set():
                    running.remove(job)
                    out.append((job.item, job.value, job.error))
                elif now >= job.deadline:
                    running.remove(job)
                    self._abandon(job)
                    out.append((job.item, None, WorkerTimeout(f"la llamada superó {timeout:g} s")))
            if running or pending:
                time.sleep(self._poll)
        return out


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class SyntheticCollector:
    """Ciclo de vida común: hilo acotado, salud, cola local con contrapresión y ``record_id``."""

    name = ""
    SOURCE = ""
    PROVIDER = ""

    def __init__(
        self,
        sink: RecordSink,
        *,
        interval_seconds: float,
        logger: logging.Logger,
        clock: Callable[[], datetime] = utc_now,
        monotonic: Callable[[], float] = time.monotonic,
        win: Any = win32event,
        enabled: bool = True,
        disabled_reason: str = "desactivado en la configuración",
    ) -> None:
        self._sink = sink
        self._interval = float(interval_seconds)
        self._log = logger
        self._clock = clock
        self._mono = monotonic
        self._win = win
        self._enabled = enabled
        self._disabled_reason = disabled_reason
        self._wlog = RateLimitedLog(logger, per_minute=10, monotonic=monotonic)
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._stop_evt = win.CreateEvent(None, True, False, None)
        self._stopped = False
        self._failed = False
        self._cleaned = False
        self._reasons: dict[str, str] = {}
        self._codes: dict[str, str] = {}  # clave de motivo -> código estructurado (ver CollectorHealth.codes)
        self._notes: dict[str, str] = {}
        self._pending: deque[Observation] = deque()
        self._rid = to_ms(clock())
        self._events = 0
        self._backpressure = 0
        self._synthetic_dropped = 0
        self._last_event: datetime | None = None
        self.cycles = 0
        self.check_errors = 0
        self.record_backpressure = 0
        self.records_sent = 0
        self.records_invalid = 0

    # --- API pública ----------------------------------------------------------------

    @property
    def enabled(self) -> bool:
        return self._enabled

    def start(self) -> None:
        if not self._enabled:
            return
        with self._lock:
            if self._thread is not None:
                raise RuntimeError("El colector ya se inició.")
            self._thread = threading.Thread(target=self._run, name=f"tangie-{self.name}", daemon=False)
        self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        """Pide la parada y espera al hilo como máximo ``timeout`` segundos."""
        with self._lock:
            self._stopped = True
            thread = self._thread
        try:
            self._win.SetEvent(self._stop_evt)
        except pywintypes.error:
            self._log.debug("El evento de parada ya estaba cerrado.", exc_info=True)
        if thread is not None and thread is not threading.current_thread():
            thread.join(max(0.0, timeout))
            if thread.is_alive():
                self._log.error("El colector %s no terminó en %.1f s.", self.name, timeout)
                self._set_reason("stop", "el hilo no terminó a tiempo al detenerse")
                return
        self._cleanup()

    def alive(self) -> bool:
        """¿Sigue vivo el hilo del colector? (``health().state`` puede decir "stopped" antes de la unión)."""
        with self._lock:
            thread = self._thread
        return thread is not None and thread.is_alive()

    def health(self) -> CollectorHealth:
        with self._lock:
            if not self._enabled:
                return CollectorHealth(name=self.name, state="stopped", reason=self._disabled_reason)
            state: CollectorState
            if self._failed:
                state = "failed"
            elif self._stopped or self._thread is None:
                state = "stopped"
            elif self._reasons:
                state = "degraded"
            else:
                state = "running"
            texts = [*self._reasons.values(), *self._notes.values()]
            return CollectorHealth(
                name=self.name,
                state=state,
                reason="; ".join(texts),
                events=self._events,
                backpressure_waits=self._backpressure,
                last_event_utc=self._last_event,
                synthetic_dropped=self._synthetic_dropped,
                codes=frozenset(c for k, c in self._codes.items() if k in self._reasons),
            )

    def stats(self) -> dict[str, Any]:
        """Contadores propios del colector (los amplía cada subclase)."""
        with self._lock:
            return {
                "cycles": self.cycles,
                "check_errors": self.check_errors,
                "events": self._events,
                "pending": len(self._pending),
                "synthetic_dropped": self._synthetic_dropped,
                "record_backpressure": self.record_backpressure,
                "records_sent": self.records_sent,
                "records_invalid": self.records_invalid,
            }

    # --- ganchos para las subclases -----------------------------------------------------

    def _cycle(self) -> None:  # pragma: no cover - lo define cada colector
        raise NotImplementedError

    def _thread_init(self) -> None:
        """Se ejecuta en el hilo del colector antes del bucle (p. ej. ``CoInitializeEx``)."""

    def _thread_cleanup(self) -> None:
        """Se ejecuta en el hilo del colector al terminar (p. ej. ``CoUninitialize``)."""

    def _on_cleanup(self) -> None:
        """Libera recursos propios (idempotente)."""

    def _wait(self) -> bool:
        """Espera hasta el próximo ciclo; ``True`` = parar."""
        return self._sleep(RETRY_PENDING_SECONDS if self._pending else self._interval)

    # --- hilo -----------------------------------------------------------------------

    def _stopping(self) -> bool:
        try:
            return self._win.WaitForSingleObject(self._stop_evt, 0) == self._win.WAIT_OBJECT_0
        except pywintypes.error:
            return True  # el evento ya se cerró: se está terminando

    def _sleep(self, seconds: float) -> bool:
        """Espera interrumpible; ``True`` si se pidió parar."""
        ms = max(0, int(seconds * 1000))
        try:
            return self._win.WaitForSingleObject(self._stop_evt, ms) == self._win.WAIT_OBJECT_0
        except pywintypes.error:
            return True

    def _run(self) -> None:
        try:
            self._thread_init()
            while not self._stopping():
                self.run_cycle()
                try:
                    stop = self._wait()
                except Exception:  # noqa: BLE001 - fallback: espera por intervalo
                    self._wlog.warning("Falló la espera del colector %s.", self.name, exc_info=True)
                    self._set_reason("wait", "la espera falló (se consulta por intervalo)")
                    stop = self._sleep(min(self._interval, 5.0))
                if stop:
                    break
        except BaseException:  # noqa: BLE001 - se registra y se marca como fallido
            self._log.exception("El colector %s terminó con un error.", self.name)
            with self._lock:
                self._failed = True
            raise
        finally:
            try:
                self._thread_cleanup()
            finally:
                self._cleanup()

    def run_cycle(self) -> None:
        """Un ciclo completo con las excepciones aisladas (el hilo nunca muere por un ciclo)."""
        self.cycles += 1
        self._guard("cycle", self._cycle)
        self._flush()

    def _guard(self, name: str, fn: Callable[..., None], *args: Any) -> bool:
        """Ejecuta ``fn``; un fallo se cuenta, degrada la salud y no se propaga. ``True`` = correcto."""
        try:
            fn(*args)
        except Exception:  # noqa: BLE001 - una parte fallida no debe afectar a las demás
            self.check_errors += 1
            self._wlog.warning("Falló la parte '%s' del colector %s.", name, self.name, exc_info=True)
            self._set_reason(f"check_{name}", f"la parte '{name}' falló (se reintenta)")
            return False
        self._clear_reason(f"check_{name}")
        return True

    # --- emisión ----------------------------------------------------------------------

    def _emit(self, event_id: int, fields: Mapping[str, str]) -> None:
        clean = {k: v for k, v in fields.items() if v != ""}
        self._rid += 1
        obs = make_observation(
            self.SOURCE,
            event_id,
            clean,
            time_utc=self._clock(),
            channel=CHANNEL,
            provider=self.PROVIDER,
            record_id=self._rid,
        )
        if len(self._pending) >= MAX_PENDING:
            self._pending.popleft()
            with self._lock:
                self._synthetic_dropped += 1
            self._log.error("Cola de observaciones del colector %s desbordada.", self.name)
        self._pending.append(obs)

    def _flush(self) -> None:
        while self._pending:
            obs = self._pending[0]
            try:
                accepted = self._sink.submit_observation(obs)
            except Exception:  # noqa: BLE001 - el destino no debe matar al colector
                self._wlog.warning("El destino rechazó una observación.", exc_info=True)
                self._set_reason("sink", "el destino de observaciones falló (se reintenta)")
                return
            self._clear_reason("sink")
            if not accepted:
                with self._lock:
                    self._backpressure += 1
                return
            self._pending.popleft()
            with self._lock:
                self._events += 1
                self._last_event = obs.time_utc

    def _submit_records(self, records: Iterable[DeviceRecord | PersistenceRecord]) -> int:
        """Envía upserts; se detiene en la primera contrapresión. Devuelve cuántos se aceptaron."""
        sent = 0
        for record in records:
            if self._stopping():
                break
            try:
                accepted = self._sink.submit_record(record)
            except Exception:  # noqa: BLE001 - el destino no debe matar al colector
                self._wlog.warning("El destino rechazó un registro de inventario.", exc_info=True)
                self._set_reason("record_sink", "el destino de registros falló (se reintenta)")
                break
            if not accepted:
                self.record_backpressure += 1
                break
            sent += 1
        else:
            self._clear_reason("record_sink")
        self.records_sent += sent
        return sent

    # --- estado -------------------------------------------------------------------------

    def _set_reason(self, key: str, text: str, code: str | None = None) -> None:
        with self._lock:
            self._reasons[key] = text
            if code is None:
                self._codes.pop(key, None)
            else:
                self._codes[key] = code

    def _clear_reason(self, key: str) -> None:
        with self._lock:
            self._reasons.pop(key, None)

    def _set_note(self, key: str, text: str) -> None:
        with self._lock:
            self._notes[key] = text

    def _clear_note(self, key: str) -> None:
        with self._lock:
            self._notes.pop(key, None)

    def _cleanup(self) -> None:
        with self._lock:
            if self._cleaned:
                return
            self._cleaned = True
            self._stopped = True
        try:
            self._on_cleanup()
        except Exception:  # noqa: BLE001
            self._log.debug("No se pudieron liberar los recursos del colector.", exc_info=True)
        try:
            self._stop_evt.Close()
        except (pywintypes.error, AttributeError):
            self._log.debug("No se pudo cerrar el evento de parada.", exc_info=True)
