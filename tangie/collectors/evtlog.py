"""Colector de un canal de Windows Event Log (un hilo por canal).

Suscripción en modo "pull": ``EvtSubscribe`` con un evento de señal; el hilo espera
(con tiempo límite) la señal o la parada y vacía la suscripción con ``EvtNext(..., Timeout=0)``
hasta que no quedan eventos (una tupla vacía o ``ERROR_NO_MORE_ITEMS`` = 259).

Posición de lectura:

* con marcador guardado: ``EvtSubscribeStartAfterBookmark | EvtSubscribeStrict``;
* sin marcador (primera ejecución): se siembra un marcador en el último registro del canal y
  se suscribe DESPUÉS de él (``StartAfterBookmark | Strict``, sin hueco entre ambos); solo
  si no se puede sembrar (canal vacío o sin acceso a la consulta) se usa
  ``EvtSubscribeToFutureEvents``;
* si el marcador no sirve (``ERROR_NOT_FOUND`` 1168, registro obsoleto/posición no válida
  15011/15012 o XML mal formado 15008) se emite una observación de manipulación
  ``TAMPER_LOG_GAP`` ("marcador perdido: posible borrado o rotación del registro") y se
  vuelve a suscribir desde ``EvtSubscribeStartAtOldestRecord`` pero ACOTADO a los últimos
  ``LOOKBACK_RECORDS`` (5000) registros del canal: la consulta añade
  ``EventRecordID > (último - 5000)``, así que los anteriores ni se leen. Es un límite por
  número de registro (no por número de eventos coincidentes). Si no se puede averiguar
  el último registro se usa ``EvtSubscribeToFutureEvents``.

Garantías (el atacante controla contenido, volumen y momento de los eventos):

* un evento solo avanza el marcador (``EvtUpdateBookmark``) cuando el destino aceptó su
  observación; ante contrapresión (``submit_observation`` -> ``False``) el colector deja de
  vaciar, espera con retroceso acotado y reintenta EL MISMO evento; nunca lo salta;
* los eventos que no superan la validación (proveedor/escritor, ver ``validate.py``) no se
  emiten como reales: se emite una observación ``TAMPER_FORGED_EVENT`` en su lugar
  (con límite de ritmo; lo suprimido se cuenta en ``spoofed`` y se resume en ``Count``);
* los eventos que no se pueden leer del todo se emiten con ``RenderError`` (ver ``render.py``);
* un evento que no se puede procesar (excepción inesperada) no bloquea el canal: se emite
  como evento ilegible (``RenderError``) y el marcador avanza;
* cada ~5 s se compara el registro más antiguo del canal con lo ya leído: si es posterior,
  el registro circular sobrescribió eventos antes de leerlos y se emite ``TAMPER_LOG_GAP``
  ("registros sobrescritos antes de leerse");
* tras cada tanda se envía el marcador (``submit_bookmark``): el escritor lo confirma junto
  con los eventos enviados antes;
* las observaciones sintéticas que el destino rechaza se guardan (cola de 256) y se
  reintentan antes de seguir con los eventos; si la cola desborda se cuenta.

Un canal inexistente o sin acceso deja el colector "degradado" y se reintenta cada 60 s.
Cada 60 s se comprueba además si el canal sigue habilitado (``TAMPER_CHANNEL_DISABLED``
una vez por transición) y sus permisos de escritura (``access.py``).
"""

from __future__ import annotations

import logging
import re
import threading
import time
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Collection, Final, Mapping

import pywintypes
import win32event
import win32evtlog

from tangie.collectors import access as access_mod
from tangie.collectors.base import CollectorHealth, CollectorState, RateLimitedLog, Sink
from tangie.collectors.channels import CHANNELS, ChannelSpec
from tangie.collectors.enrich import SysmonEnricher
from tangie.collectors.render import Renderer, Rendered
from tangie.collectors.scriptblocks import ScriptBlockTracker
from tangie.collectors.validate import (
    UNOPENED_REASON,
    WRITER_UNVERIFIED_REASON,
    EventValidator,
    Verdict,
    boot_query,
)
from tangie.common.config import CollectorsConfig
from tangie.detection.fields import (
    TAMPER_CHANNEL_ACL_ALTERED,
    TAMPER_CHANNEL_DISABLED,
    TAMPER_FORGED_EVENT,
    TAMPER_LOG_GAP,
    field_cap,
)
from tangie.detection.observation import Observation, make_observation
from tangie.storage.records import to_ms

log = logging.getLogger("tangie.collectors.evtlog")

LOOKBACK_RECORDS: Final = 5000
BATCH_SIZE: Final = 64
RETRY_SECONDS: Final = 60.0
CONFIG_CHECK_SECONDS: Final = 60.0
WAIT_MS: Final = 1000
BACKOFF_START: Final = 0.05
BACKOFF_MAX: Final = 1.0
MAX_PENDING: Final = 256
FORGED_BURST: Final = 20
FORGED_PER_SECOND: Final = 1.0
_FIELD_TEXT_CAP: Final = 200

SCAN_CHECK_SECONDS: Final = 5.0  # cada cuánto se busca "sobrescrito antes de leerse"
DRAIN_BUDGET_SECONDS: Final = 1.0  # tiempo máximo por vaciado antes de volver a ``_step``
WRITER_REASON_TTL: Final = 600.0  # el motivo "escritor sin verificar" caduca sin nuevos casos
FORGED_SILENCE_SECONDS: Final = 60.0  # tras este silencio se emite el resumen de lo suprimido
OVERWRITE_DETAIL: Final = "registros sobrescritos antes de leerse"
FORGED_SUMMARY_DETAIL: Final = "eventos falsificados no detallados por límite de ritmo"

ERROR_ACCESS_DENIED: Final = 5
ERROR_NO_MORE_ITEMS: Final = 259
ERROR_INVALID_OPERATION: Final = 4317  # EvtNext sin nada pendiente en una suscripción pull
ERROR_NOT_FOUND: Final = 1168
ERROR_EVT_CHANNEL_NOT_FOUND: Final = 15007
ERROR_EVT_MALFORMED_XML_TEXT: Final = 15008
ERROR_EVT_QUERY_RESULT_STALE: Final = 15011
ERROR_EVT_QUERY_RESULT_INVALID_POSITION: Final = 15012
# El marcador guardado ya no sirve: registro borrado/rotado, XML dañado o manipulado.
BOOKMARK_LOST: Final = frozenset(
    {
        ERROR_NOT_FOUND,
        ERROR_EVT_MALFORMED_XML_TEXT,
        ERROR_EVT_QUERY_RESULT_STALE,
        ERROR_EVT_QUERY_RESULT_INVALID_POSITION,
    }
)

GAP_DETAIL: Final = "marcador perdido: posible borrado o rotación del registro"


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _close(handle: Any) -> None:
    closer = getattr(handle, "Close", None)
    if callable(closer):
        try:
            closer()
        except pywintypes.error:
            log.debug("No se pudo cerrar un identificador.", exc_info=True)


def _winerror(exc: pywintypes.error) -> int:
    return int(exc.winerror) if isinstance(exc.winerror, int) else -1


_BOOKMARK_RID_RE = re.compile(r"RecordId='(\d{1,19})'", re.ASCII)


@dataclass
class _Prepared:
    """Evento listo para enviar (``obs`` es ``None`` si es un falsificado suprimido por ritmo)."""

    obs: Observation | None
    real: bool  # observación real (cuenta en ``events``)
    record_id: int | None = None  # registro leído (avanza ``_scanned_upto``)


class EventLogCollector:
    """Colector de un canal. ``start()``/``stop()`` gestionan su hilo no demonio."""

    def __init__(
        self,
        spec: ChannelSpec,
        sink: Sink,
        *,
        bookmark_xml: str | None = None,
        clock: Callable[[], datetime] = _utc_now,
        evt: Any = win32evtlog,
        win: Any = win32event,
        renderer: Renderer | None = None,
        validator: EventValidator | None = None,
        monotonic: Callable[[], float] = time.monotonic,
        retry_seconds: float = RETRY_SECONDS,
        config_check_seconds: float = CONFIG_CHECK_SECONDS,
        wait_ms: int = WAIT_MS,
        lookback: int = LOOKBACK_RECORDS,
        batch_size: int = BATCH_SIZE,
        backoff_start: float = BACKOFF_START,
        backoff_max: float = BACKOFF_MAX,
        scan_check_seconds: float = SCAN_CHECK_SECONDS,
        drain_budget: float = DRAIN_BUDGET_SECONDS,
    ) -> None:
        self._spec = spec
        self._sink = sink
        self._evt = evt
        self._win = win
        self._clock = clock
        self._mono = monotonic
        self._retry = retry_seconds
        self._config_every = config_check_seconds
        self._wait_ms = wait_ms
        self._lookback = lookback
        self._batch = batch_size
        self._backoff0 = backoff_start
        self._backoff_max = backoff_max
        self._backoff = backoff_start
        self.name = f"evtlog-{spec.source}"
        self._renderer = renderer if renderer is not None else Renderer(spec, evt=evt, clock=clock)
        self._validator = validator if validator is not None else EventValidator(spec)
        self._enricher = SysmonEnricher() if spec.source == "sysmon" else None
        self._blocks = ScriptBlockTracker() if spec.source == "powershell" else None

        self._bookmark_xml = bookmark_xml or None  # último marcador confirmado/entregado
        self._need_bounded = False
        self._bm: Any = None
        self._sub: Any = None
        self._sig = win.CreateEvent(None, True, True, None)
        self._stop_evt = win.CreateEvent(None, True, False, None)
        self._queue: deque[Any] = deque()
        self._held: _Prepared | None = None
        self._dirty = False
        self._pending: deque[Observation] = deque()
        self._pending_bookmark: str | None = None
        self._retry_at = 0.0
        self._next_config = 0.0
        self._was_enabled = True
        self._forged_tokens = float(FORGED_BURST)
        self._forged_at = monotonic()
        self._forged_suppressed = 0
        self._last_forged = monotonic()
        self._scan_every = scan_check_seconds
        self._drain_budget = drain_budget
        self._next_scan = 0.0
        self._scanned_upto: int | None = None  # último registro entregado o comprobado vacío
        self._last_gap_oldest: int | None = None
        self._drained_empty = False
        self._boot_resolved = False
        self._was_altered = False
        self._last_unverified = 0.0
        self._poisoned = 0
        self._rid = to_ms(clock())
        self._wlog =RateLimitedLog(log, per_minute=10, monotonic=monotonic)

        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._stopped = False
        self._failed = False
        self._reasons: dict[str, str] = {}
        self._user_writable: bool | None = None
        self._events = 0
        self._dropped_fields = 0
        self._gaps = 0
        self._spoofed = 0
        self._backpressure = 0
        self._synthetic_dropped = 0
        self._writer_unverified = 0
        self._last_event: datetime | None = None
        self._cleaned = False

    # --- API pública -------------------------------------------------------

    def start(self) -> None:
        with self._lock:
            if self._thread is not None:
                raise RuntimeError("El colector ya se inició.")
            self._thread = threading.Thread(
                target=self._run, name=f"tangie-{self.name}", daemon=False
            )
        self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        """Pide la parada, cierra la suscripción y espera al hilo (como máximo ``timeout`` s)."""
        with self._lock:
            self._stopped = True
            thread = self._thread
        try:
            self._win.SetEvent(self._stop_evt)
        except pywintypes.error:
            log.debug("El evento de parada ya estaba cerrado.", exc_info=True)
        if thread is not None and thread is not threading.current_thread():
            thread.join(max(0.0, timeout))
            if thread.is_alive():
                log.error("El colector %s no terminó en %.1f s.", self.name, timeout)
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
            state: CollectorState
            if self._failed:
                state = "failed"
            elif self._stopped or self._thread is None:
                state = "stopped"
            elif self._reasons:
                state = "degraded"
            else:
                state = "running"
            reason = "; ".join(self._reasons.values())
            return CollectorHealth(
                name=self.name,
                state=state,
                reason=reason,
                events=self._events,
                dropped_fields=self._dropped_fields,
                render_errors=self._renderer.render_errors + self._poisoned,
                parse_errors=self._renderer.parse_errors,
                gaps=self._gaps,
                spoofed=self._spoofed,
                backpressure_waits=self._backpressure,
                last_event_utc=self._last_event,
                user_writable=self._user_writable,
                synthetic_dropped=self._synthetic_dropped,
                writer_unverified=self._writer_unverified,
                enrich_evictions=0 if self._enricher is None else self._enricher.guids.evictions,
                enrich_expired=0 if self._enricher is None else self._enricher.guids.expired,
                codes=frozenset(
                    {"writer_unverifiable"} if self._reasons.keys() & {"writer_open", "writer"} else ()
                ),
            )

    # --- hilo --------------------------------------------------------------

    def _stopping(self) -> bool:
        return self._win.WaitForSingleObject(self._stop_evt, 0) == self._win.WAIT_OBJECT_0

    def _sleep(self, seconds: float) -> bool:
        """Espera interrumpible; ``True`` si se pidió parar."""
        ms = max(0, int(seconds * 1000))
        return self._win.WaitForSingleObject(self._stop_evt, ms) == self._win.WAIT_OBJECT_0

    def _run(self) -> None:
        try:
            while not self._stopping():
                try:
                    delay = self._step()
                except Exception:  # noqa: BLE001 - el hilo nunca debe morir por un evento
                    log.exception("Error inesperado en el colector %s; se reintenta.", self.name)
                    self._set_reason("internal", "error interno del colector (se reintenta)")
                    delay = min(self._retry, 5.0)
                if delay > 0 and self._sleep(delay):
                    break
        except BaseException:  # noqa: BLE001 - se registra y se marca como fallido
            log.exception("El colector %s terminó con un error.", self.name)
            with self._lock:
                self._failed = True
            raise
        finally:
            self._cleanup()

    def _step(self) -> float:
        """Una iteración sin esperas largas; devuelve los segundos a esperar antes de la siguiente."""
        delay = self._step_inner()
        self._clear_reason("internal")  # una iteración completa sin error: el fallo era pasajero
        self._housekeeping(self._mono())
        return delay

    def _step_inner(self) -> float:
        now = self._mono()
        if self._sub is None:
            if now < self._retry_at:
                return self._retry_at - now
            if not self._open():
                self._retry_at = self._mono() + self._retry
                return self._retry
        if now >= self._next_config:
            self._check_config()
            self._next_config = now + self._config_every
        if not self._flush_pending():  # lo sintético va siempre antes que los eventos
            if now >= self._next_scan:
                self._overwrite_check(now)
            return self._blocked()
        due = now >= self._next_scan
        newest = None
        if due:
            # Invariante: se compara el registro más antiguo con la posición de lectura
            # ANTES de cualquier salto de esa posición.
            self._overwrite_check(now)
            newest = self._newest_record_id()
        self._drained_empty = False
        delay = self._pump(force=due)  # al vencer el plazo se comprueba que la suscripción esté vacía
        if due and self._drained_empty and newest is not None:
            self._overwrite_check(now)  # con lo leído en este vaciado, antes de saltar a newest
            self._advance_scanned(newest)  # la suscripción estaba al día con ese registro
        return delay

    def _housekeeping(self, now: float) -> None:
        if "writer" in self._reasons and now - self._last_unverified >= WRITER_REASON_TTL:
            self._clear_reason("writer")  # sin casos nuevos en 10 min
        if (
            self._forged_suppressed
            and not self._queue
            and now - self._last_forged >= FORGED_SILENCE_SECONDS
        ):
            self._emit_tamper(
                TAMPER_FORGED_EVENT,
                {
                    "Channel": self._spec.channel,
                    "Detail": FORGED_SUMMARY_DETAIL,
                    "Count": str(self._forged_suppressed),
                },
            )
            self._forged_suppressed = 0

    # --- registros sobrescritos antes de leerse --------------------------------

    def _advance_scanned(self, record_id: int) -> None:
        if self._scanned_upto is None or record_id > self._scanned_upto:
            self._scanned_upto = record_id

    def _scan_reference(self) -> int | None:
        """Último registro del que se sabe que se leyó o se descartó legítimamente."""
        ref = self._scanned_upto
        held = self._held.record_id if self._held is not None else None
        if held is not None:  # bajo contrapresión: lo anterior al evento retenido ya se recorrió
            ref = held - 1 if ref is None else max(ref, held - 1)
        return ref

    def _check_batch_start(self, first_event: Any) -> None:
        """Antes de procesar una tanda: si salta registros respecto a la posición de lectura
        (``primero > leído + 1``) se comprueba el más antiguo del canal. Si ``EvtNext``
        salta en silencio los registros sobrescritos, esta es la única señal directa."""
        ref = self._scan_reference()
        if ref is None:
            return
        first = self._renderer.record_id(first_event)
        if first is not None and first > ref + 1:
            self._overwrite_check(self._mono())

    def _overwrite_check(self, now: float) -> None:
        """Cada ~5 s (y al saltar registros en una tanda) compara el registro más antiguo del
        canal con la posición de lectura.

        Si el más antiguo es posterior a ``leído + 1``, el registro circular sobrescribió
        eventos antes de que se leyeran (p. ej. una avalancha): se emite ``TAMPER_LOG_GAP``
        una vez por cada valor distinto del más antiguo y la posición pasa a ``más antiguo - 1``.
        Es esencial comparar ANTES de mover la posición: la comprobación se ejecuta (1) al
        vencer el plazo, antes de medir el registro más reciente; (2) antes de saltar a ese
        registro cuando el vaciado termina vacío; y (3) antes de procesar una tanda que
        empieza más allá de ``leído + 1``. Así, aunque ``EvtNext`` salte en silencio los
        registros perdidos (comportamiento no verificado empíricamente: salta, devuelve error
        o repite), la pérdida se detecta contra la posición anterior al salto.
        Limitación: los registros no coincidentes con la consulta que se sobrescriben entre
        dos comprobaciones también cuentan como hueco (no se distinguen).
        """
        self._next_scan = now + self._scan_every
        ref = self._scan_reference()
        if ref is None:
            return
        oldest = self._oldest_record_id()
        if oldest is None or oldest <= ref + 1 or oldest == self._last_gap_oldest:
            return
        self._last_gap_oldest = oldest
        with self._lock:
            self._gaps += 1
        log.warning("Registros de %s sobrescritos antes de leerse (hasta %s).", self._spec.channel, oldest)
        self._emit_tamper(
            TAMPER_LOG_GAP,
            {
                "Channel": self._spec.channel,
                "Detail": OVERWRITE_DETAIL,
                "Expected": f"registro {ref + 1} o anterior",
                "Actual": f"más antiguo: {oldest}",
            },
        )
        self._scanned_upto = oldest - 1  # lo perdido ya está avisado; solo se avisa de más pérdidas

    # --- suscripción -------------------------------------------------------

    def _subscribe(self, flags: int, query: str, bookmark: Any = None) -> Any:
        kwargs: dict[str, Any] = {"SignalEvent": self._sig, "Query": query}
        if bookmark is not None:
            kwargs["Bookmark"] = bookmark
        return self._evt.EvtSubscribe(self._spec.channel, flags, **kwargs)

    def _open(self) -> bool:
        """(Re)crea la suscripción. ``False`` si el canal no está disponible (se reintentará)."""
        self._close_sub()
        self._resolve_boot()
        evt = self._evt
        after = evt.EvtSubscribeStartAfterBookmark | evt.EvtSubscribeStrict
        sub = None
        bm = None
        scanned: int | None = None
        stored = self._pending_bookmark or self._bookmark_xml  # el más reciente que se conoce
        mode = "bookmark" if stored else ("bounded" if self._need_bounded else "future")
        try:
            if mode == "bookmark":
                try:
                    bm = evt.EvtCreateBookmark(stored)
                    sub = self._subscribe(after, self._spec.query(), bm)
                    match = _BOOKMARK_RID_RE.search(stored or "")
                    scanned = int(match.group(1)) if match else None
                except pywintypes.error as exc:
                    if _winerror(exc) not in BOOKMARK_LOST:
                        raise
                    _close(bm)
                    bm = None
                    self._on_gap(exc)
                    mode = "bounded"
            if sub is None and mode == "bounded":
                rid = self._newest_record_id()
                if rid is None:
                    mode = "future"
                else:
                    floor = max(0, rid - self._lookback)
                    bm = evt.EvtCreateBookmark(None)
                    sub = self._subscribe(
                        evt.EvtSubscribeStartAtOldestRecord, self._spec.query(min_record_id=floor)
                    )
                    scanned = floor  # lo anterior se omite a propósito (acotado)
            if sub is None:  # primera ejecución (o sin último registro)
                bm, seeded, seed_rid = self._seed_bookmark()
                if seeded:
                    # Con marcador sembrado se suscribe DESPUÉS de él: sin hueco entre el
                    # marcador y la suscripción (a diferencia de ToFutureEvents).
                    try:
                        sub = self._subscribe(after, self._spec.query(), bm)
                        scanned = seed_rid
                    except pywintypes.error as exc:
                        if _winerror(exc) not in BOOKMARK_LOST:
                            raise
                if sub is None:
                    sub = self._subscribe(evt.EvtSubscribeToFutureEvents, self._spec.query())
        except pywintypes.error as exc:
            _close(bm)
            self._bm = None
            self._open_failed(exc)
            return False
        self._sub = sub
        self._bm = bm if bm is not None else evt.EvtCreateBookmark(None)
        self._need_bounded = False
        if scanned is not None:
            self._scanned_upto = scanned
        self._last_gap_oldest = None
        self._win.SetEvent(self._sig)
        self._clear_reason("open")
        return True

    def _on_gap(self, exc: pywintypes.error) -> None:
        log.warning("Marcador del canal %s no válido (error %s).", self._spec.channel, _winerror(exc))
        with self._lock:
            self._gaps += 1
        self._bookmark_xml = None
        self._pending_bookmark = None
        self._need_bounded = True
        # Un borrado del registro puede reiniciar la numeración: se vuelve a localizar el primer
        # registro de este arranque (mientras tanto solo cuenta la hora).
        self._boot_resolved = False
        self._validator.set_boot_record_id(None)
        self._resolve_boot()
        self._emit_tamper(
            TAMPER_LOG_GAP,
            {"Channel": self._spec.channel, "Detail": GAP_DETAIL, "Actual": f"error de Windows {_winerror(exc)}"},
        )

    def _edge_event(self, *, newest: bool, query: str = "*") -> Any:
        """Primer evento (``newest=False``) o último (``True``) del canal; ``None`` si no se puede.

        El identificador devuelto lo cierra quien llama.
        """
        evt = self._evt
        direction = evt.EvtQueryReverseDirection if newest else evt.EvtQueryForwardDirection
        handle = None
        try:
            handle = evt.EvtQuery(self._spec.channel, evt.EvtQueryChannelPath | direction, query)
            handles = evt.EvtNext(handle, 1, Timeout=0)
        except pywintypes.error as exc:
            if _winerror(exc) not in (ERROR_NO_MORE_ITEMS, ERROR_INVALID_OPERATION):
                log.debug("No se pudo leer un extremo de %s.", self._spec.channel, exc_info=True)
            return None
        finally:
            _close(handle)
        return handles[0] if handles else None

    def _newest_event(self) -> Any:
        return self._edge_event(newest=True)

    def _record_of_edge(self, *, newest: bool, query: str = "*") -> int | None:
        event = self._edge_event(newest=newest, query=query)
        if event is None:
            return None
        try:
            return self._renderer.record_id(event)
        finally:
            _close(event)

    def _newest_record_id(self) -> int | None:
        return self._record_of_edge(newest=True)

    def _oldest_record_id(self) -> int | None:
        return self._record_of_edge(newest=False)

    def _resolve_boot(self) -> None:
        """Primer registro de este arranque (los de ``EventRecordID`` menor son de arranques previos).

        Solo hace falta en los canales con comprobación de proceso escritor."""
        if self._boot_resolved:
            return
        self._boot_resolved = True
        if not any(e.writer for e in self._spec.events):
            return
        try:
            rid = self._record_of_edge(
                newest=False, query=boot_query(self._validator.boot_epoch())
            )
            self._validator.set_boot_record_id(rid)
        except Exception:  # noqa: BLE001 - sin esto se usa la hora de arranque
            log.warning("No se pudo localizar el primer registro de este arranque.", exc_info=True)

    def _seed_bookmark(self) -> tuple[Any, bool, int | None]:
        """Marcador en el último registro actual (mejor esfuerzo).

        Devuelve ``(marcador, sembrado, registro)``."""
        evt = self._evt
        bm = evt.EvtCreateBookmark(None)
        handle = self._newest_event()
        if handle is None:
            return bm, False, None
        try:
            rid = self._renderer.record_id(handle)
            evt.EvtUpdateBookmark(bm, handle)
            self._bm = bm
            self._queue_bookmark()
            return bm, True, rid
        except pywintypes.error:
            log.debug("No se pudo sembrar el marcador de %s.", self._spec.channel, exc_info=True)
            return bm, False, None
        finally:
            _close(handle)

    def _open_failed(self, exc: pywintypes.error) -> None:
        code = _winerror(exc)
        if code == ERROR_EVT_CHANNEL_NOT_FOUND:
            text = "el canal no existe en este equipo"
        elif code == ERROR_ACCESS_DENIED:
            text = "acceso denegado al canal (se requieren privilegios de administrador)"
        else:
            text = f"no se pudo suscribir al canal (error de Windows {code})"
        if self._reasons.get("open") != text:
            log.warning("Canal %s: %s.", self._spec.channel, text)
        self._set_reason("open", text)

    def _close_sub(self) -> None:
        for handle in list(self._queue):
            _close(handle)
        self._queue.clear()
        self._held = None
        _close(self._sub)
        self._sub = None
        _close(self._bm)
        self._bm = None

    # --- configuración del canal (habilitado + permisos) ---------------------

    def _check_config(self) -> None:
        evt = self._evt
        enabled: bool | None = None
        sddl: Any = ""
        try:
            cfg = evt.EvtOpenChannelConfig(self._spec.channel, None, 0)
        except pywintypes.error:
            log.debug("No se pudo abrir la configuración de %s.", self._spec.channel, exc_info=True)
            cfg = None
        if cfg is not None:
            try:
                try:
                    enabled = bool(evt.EvtGetChannelConfigProperty(cfg, evt.EvtChannelConfigEnabled)[0])
                except pywintypes.error:
                    log.debug("No se pudo leer si %s está habilitado.", self._spec.channel, exc_info=True)
                try:
                    sddl = evt.EvtGetChannelConfigProperty(cfg, evt.EvtChannelConfigAccess)[0]
                except pywintypes.error:
                    log.debug("No se pudo leer el SDDL de %s.", self._spec.channel, exc_info=True)
            finally:
                _close(cfg)
        # Los permisos se evalúan SIEMPRE: un SDDL ilegible nunca borra el motivo (fallo seguro).
        result = access_mod.evaluate(self._spec, sddl if isinstance(sddl, str) else "")
        self._user_writable = (
            None if result.reason == access_mod.UNREADABLE_REASON else result.user_writable
        )
        if result.reason:
            self._set_reason("access", result.reason)
        else:
            self._clear_reason("access")
        if result.altered and not self._was_altered:  # transición a "alterado": una sola vez
            writers = ", ".join(result.non_admin_writers) or "(descriptor ilegible)"
            self._emit_tamper(
                TAMPER_CHANNEL_ACL_ALTERED,
                {
                    "Channel": self._spec.channel,
                    "Detail": result.reason,
                    "Actual": writers[:_FIELD_TEXT_CAP],
                },
            )
        self._was_altered = result.altered
        self._check_writer_handles()
        if enabled is None:
            return
        if not enabled and self._was_enabled:
            self._emit_tamper(
                TAMPER_CHANNEL_DISABLED,
                {"Channel": self._spec.channel, "Detail": "canal de eventos desactivado"},
            )
        self._was_enabled = enabled
        if enabled:
            self._clear_reason("disabled")
        else:
            self._set_reason("disabled", "el canal de eventos está desactivado")

    def _check_writer_handles(self) -> None:
        """Salud: ¿se pudo abrir el proceso de cada escritor esperado? (si no, nada se verifica)."""
        probe = getattr(self._validator, "unopened_kinds", None)
        kinds = probe() if callable(probe) else ()
        if kinds:
            self._set_reason("writer_open", UNOPENED_REASON.format(kind=", ".join(kinds)))
        else:
            self._clear_reason("writer_open")

    # --- vaciado -------------------------------------------------------------

    def _pump(self, force: bool = False) -> float:
        if not self._queue and not force:
            idx = self._win.WaitForMultipleObjects([self._sig, self._stop_evt], False, self._wait_ms)
            if idx != self._win.WAIT_OBJECT_0:
                return 0.0  # tiempo agotado o parada
        return self._drain()

    def _next_batch(self) -> list[Any]:
        try:
            handles = self._evt.EvtNext(self._sub, self._batch, Timeout=0)
        except pywintypes.error as exc:
            if _winerror(exc) in (ERROR_NO_MORE_ITEMS, ERROR_INVALID_OPERATION):
                return []  # 4317: nada pendiente en una suscripción pull; no es un error de lectura
            raise
        return list(handles) if handles else []

    def _drain(self) -> float:
        """Procesa lo disponible. Devuelve el retroceso (s) si el destino aplica contrapresión."""
        verified_empty = False
        deadline = self._mono() + self._drain_budget
        while not self._stopping():
            if self._mono() >= deadline:
                self._win.SetEvent(self._sig)  # sigue habiendo trabajo: la señal permanece activa
                return 0.0
            if not self._queue:
                try:
                    batch = self._next_batch()
                except pywintypes.error as exc:
                    self._commit_bookmark()
                    self._subscription_error(exc)
                    return 0.0
                if not batch:
                    if verified_empty:
                        self._drained_empty = True
                        break
                    self._win.ResetEvent(self._sig)  # se reinicia y se vuelve a comprobar una vez
                    verified_empty = True
                    continue
                verified_empty = False
                self._check_batch_start(batch[0])
                self._queue.extend(batch)
            blocked = self._process_queue(deadline)
            self._commit_bookmark()
            if blocked:
                return self._blocked()
        return 0.0

    def _subscription_error(self, exc: pywintypes.error) -> None:
        """La suscripción falló en marcha: se cierra y se reabre con el último marcador."""
        code = _winerror(exc)
        log.warning("Error al leer el canal %s (error %s); se reabre.", self._spec.channel, code)
        self._close_sub()
        self._set_reason("open", f"error al leer el canal (error de Windows {code}); se reintenta")
        self._retry_at = self._mono() + min(self._retry, 5.0)

    def _blocked(self) -> float:
        with self._lock:
            self._backpressure += 1
        delay = self._backoff
        self._backoff = min(self._backoff * 2, self._backoff_max)
        return delay

    def _poison(self, handle: Any, exc: Exception) -> _Prepared:
        """Un evento que no se puede procesar NO bloquea el canal: se emite como ilegible."""
        with self._lock:
            self._poisoned += 1
        self._wlog.warning(
            "Evento ilegible en %s (%s); se emite con RenderError.", self._spec.channel,
            type(exc).__name__,
        )
        event_id, record_id = self._renderer.identify(handle)
        try:
            obs = make_observation(
                self._spec.source, event_id, {"RenderError": "1"}, time_utc=self._clock(),
                channel=self._spec.channel, provider="", record_id=record_id,
            )
        except ValueError:
            obs = make_observation(
                self._spec.source, 0, {"RenderError": "1"}, time_utc=self._clock(),
                channel=self._spec.channel, provider="", record_id=None,
            )
            record_id = None
        return _Prepared(obs, True, record_id)

    def _process_queue(self, deadline: float | None = None) -> bool:
        """Envía los eventos en cola en orden. ``True`` si el destino aplicó contrapresión."""
        while self._queue:
            if deadline is not None and self._mono() >= deadline:
                return False  # presupuesto agotado: la cola se conserva para el siguiente paso
            handle = self._queue[0]
            if self._held is None:
                try:
                    self._held = self._prepare(handle)
                except Exception as exc:  # noqa: BLE001 - aislar un evento imposible de procesar
                    self._held = self._poison(handle, exc)
            held = self._held
            if held.obs is not None and not self._sink.submit_observation(held.obs):
                return True  # NO se avanza el marcador: se reintenta el mismo evento
            self._backoff = self._backoff0
            if held.real and held.obs is not None:
                with self._lock:
                    self._events += 1
                    self._dropped_fields += held.obs.dropped_fields
                    self._last_event = held.obs.time_utc
            if held.record_id is not None:
                self._advance_scanned(held.record_id)
            try:
                self._evt.EvtUpdateBookmark(self._bm, handle)
                self._dirty = True
            except pywintypes.error:
                log.warning("No se pudo actualizar el marcador de %s.", self._spec.channel, exc_info=True)
            self._queue.popleft()
            self._held = None
            _close(handle)
            if self._stopping():
                break
        return False

    def _commit_bookmark(self) -> None:
        if self._dirty:
            self._dirty = False
            self._queue_bookmark()
        self._flush_bookmark()

    def _queue_bookmark(self) -> None:
        try:
            xml = self._evt.EvtRender(self._bm, self._evt.EvtRenderBookmark)
        except pywintypes.error:
            log.warning("No se pudo generar el marcador de %s.", self._spec.channel, exc_info=True)
            return
        if isinstance(xml, str) and xml:
            self._pending_bookmark = xml

    def _flush_bookmark(self) -> None:
        xml = self._pending_bookmark
        if xml is not None and self._sink.submit_bookmark(self._spec.channel, xml):
            self._pending_bookmark = None
            self._bookmark_xml = xml

    def _flush_pending(self) -> bool:
        """Reintenta lo sintético pendiente y el marcador. ``False`` si el destino sigue ocupado."""
        while self._pending:
            if not self._sink.submit_observation(self._pending[0]):
                return False
            self._pending.popleft()
        self._flush_bookmark()
        return True

    # --- construcción de observaciones --------------------------------------

    def _next_rid(self) -> int:
        """``record_id`` monótono por instancia (sembrado con la hora en ms, como ``synthetic._emit``)."""
        rid = self._rid
        self._rid += 1
        return rid

    def _emit_tamper(self, event_id: int, fields: Mapping[str, str]) -> None:
        now = self._clock()
        obs = make_observation(
            "tamper", event_id, fields, time_utc=now, channel=self._spec.channel,
            record_id=self._next_rid(),
        )
        if len(self._pending) >= MAX_PENDING:
            self._pending.popleft()
            with self._lock:
                self._synthetic_dropped += 1
            log.error("Cola de observaciones sintéticas de %s desbordada.", self.name)
        self._pending.append(obs)

    def _forged_allowed(self) -> bool:
        now = self._mono()
        self._forged_tokens = min(
            float(FORGED_BURST), self._forged_tokens + (now - self._forged_at) * FORGED_PER_SECOND
        )
        self._forged_at = now
        if self._forged_tokens >= 1.0:
            self._forged_tokens -= 1.0
            return True
        return False

    def _prepare(self, handle: Any) -> _Prepared:
        rendered = self._renderer.render(handle)
        verdict = self._validator.check(rendered)
        if verdict.unverified:
            rendered.fields["WriterUnverified"] = "1"
            if not verdict.inherent:  # lo inherente (PowerShell 4104) no degrada ni infla el contador
                with self._lock:
                    self._writer_unverified += 1
                self._last_unverified = self._mono()
                if not verdict.quiet:  # lo antiguo se cuenta pero no degrada
                    self._set_reason("writer", verdict.reason or WRITER_UNVERIFIED_REASON)
        if not verdict.ok:
            return self._prepare_forged(rendered, verdict)
        return _Prepared(self._real_observation(rendered), True, rendered.record_id)

    def _stamp(self, rendered: Rendered) -> datetime:
        return rendered.time_utc if rendered.time_utc is not None else self._clock()

    def _real_observation(self, rendered: Rendered) -> Observation:
        fields = rendered.fields
        spec = self._spec
        if self._enricher is not None:
            self._enricher.apply(rendered.event_id, fields)
        elif self._blocks is not None and rendered.event_id == 4104:
            cap = field_cap("ScriptBlockText")
            text = fields.get("ScriptBlockText", "")[:cap]
            fields["ScriptBlockJoined"] = self._blocks.join(
                fields.get("ScriptBlockId", ""), fields.get("MessageNumber", ""),
                fields.get("MessageTotal", ""), text,
            )
        try:
            return make_observation(
                spec.source, rendered.event_id, fields, time_utc=self._stamp(rendered),
                channel=spec.channel, provider=rendered.provider, record_id=rendered.record_id,
            )
        except ValueError:
            log.warning("Observación no válida en %s; se emite sin campos.", spec.channel, exc_info=True)
            return make_observation(
                spec.source, rendered.event_id if 0 <= rendered.event_id <= 65535 else 0,
                {"RenderError": "1"}, time_utc=self._clock(), channel=spec.channel,
                provider=rendered.provider, record_id=None,
            )

    def _prepare_forged(self, rendered: Rendered, verdict: Verdict) -> _Prepared:
        with self._lock:
            self._spoofed += 1
        self._last_forged = self._mono()
        if not self._forged_allowed():
            self._forged_suppressed += 1  # el atacante controla el volumen: ni emitir ni registrar todo
            return _Prepared(None, False, rendered.record_id)
        log.warning(
            "Evento falsificado en %s (id %s, registro %s): %s.",
            self._spec.channel, rendered.event_id, rendered.record_id, verdict.detail,
        )
        now = self._stamp(rendered)
        fields = {
            "Channel": self._spec.channel,
            "Detail": f"{verdict.detail} (registro {rendered.record_id})"[:_FIELD_TEXT_CAP],
            "Expected": verdict.expected[:_FIELD_TEXT_CAP],
            "Actual": verdict.actual[:_FIELD_TEXT_CAP],
        }
        if self._forged_suppressed:
            fields["Count"] = str(self._forged_suppressed)
            self._forged_suppressed = 0
        rid = rendered.record_id if rendered.record_id is not None else self._next_rid()
        obs = make_observation(
            "tamper", TAMPER_FORGED_EVENT, fields, time_utc=now, channel=self._spec.channel,
            record_id=rid,
        )
        return _Prepared(obs, False, rendered.record_id)

    # --- estado --------------------------------------------------------------

    def _set_reason(self, key: str, text: str) -> None:
        with self._lock:
            self._reasons[key] = text

    def _clear_reason(self, key: str) -> None:
        with self._lock:
            self._reasons.pop(key, None)

    def _cleanup(self) -> None:
        """Cierra todo (idempotente)."""
        with self._lock:
            if self._cleaned:
                return
            self._cleaned = True
            self._stopped = True
        self._close_sub()
        self._renderer.close()
        closer = getattr(self._validator, "close", None)
        if callable(closer):
            closer()  # libera los identificadores de proceso de los escritores
        _close(self._sig)
        _close(self._stop_evt)


def build_collectors(
    config: CollectorsConfig,
    sink: Sink,
    bookmarks: Mapping[str, str],
    *,
    clock: Callable[[], datetime] = _utc_now,
    validators: Any = None,
    sources: Collection[str] | None = None,
) -> list[EventLogCollector]:
    """Un colector por canal habilitado en la configuración (``config.<origen>``).

    ``validators`` (opcional): objeto con ``get(canal)`` que devuelve el ``EventValidator`` compartido
    de ese canal (el servicio lo conserva entre reinicios del colector). ``sources`` limita los
    orígenes construidos (p. ej. para reiniciar un solo canal).
    """
    return [
        EventLogCollector(
            spec,
            sink,
            bookmark_xml=bookmarks.get(spec.channel),
            clock=clock,
            validator=None if validators is None else validators.get(spec.channel),
        )
        for spec in CHANNELS
        if getattr(config, spec.source, False) and (sources is None or spec.source in sources)
    ]
