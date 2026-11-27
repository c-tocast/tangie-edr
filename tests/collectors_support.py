"""Dobles de prueba para los colectores de Event Log (sin suscripciones reales)."""

from __future__ import annotations

import re
import threading
from collections import deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pywintypes
import win32evtlog
import win32security

from tangie.collectors.channels import CHANNELS, ChannelSpec
from tangie.collectors.render import Renderer
from tangie.collectors.validate import EventValidator, WriterResolver
from tangie.detection.observation import Observation

T0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
ROOT = Path(__file__).resolve().parent.parent
RESOURCES = ROOT / "tangie" / "resources"
SYSTEM_SID = "S-1-5-18"
USER_SID = "S-1-5-21-1-2-3-1001"


def spec_of(source: str) -> ChannelSpec:
    return next(s for s in CHANNELS if s.source == source)


def werr(code: int, func: str = "fake") -> pywintypes.error:
    return pywintypes.error(code, func, "error simulado")


def sid(text: str) -> Any:
    return win32security.ConvertStringSidToSid(text)


class Clock:
    def __init__(self, start: datetime = T0) -> None:
        self.now = start

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)


class Mono:
    def __init__(self, t: float = 1000.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


# --- eventos y manejadores ------------------------------------------------------


class FakeHandle:
    """Un evento: propiedades del sistema, datos con nombre y XML opcional."""

    def __init__(
        self,
        record_id: int,
        event_id: int,
        provider: str,
        data: dict[str, Any] | None = None,
        *,
        pid: int = 100,
        user: str | None = SYSTEM_SID,
        time_utc: datetime = T0,
        xml: str | None = None,
        fail_values: bool = False,
        fail_system: bool = False,
    ) -> None:
        self.record_id = record_id
        self.event_id = event_id
        self.provider = provider
        self.data = data or {}
        self.pid = pid
        self.user = user
        self.time_utc = time_utc
        self.xml = xml
        self.fail_values = fail_values
        self.fail_system = fail_system
        self.closed = False

    def Close(self) -> None:  # noqa: N802 - API de pywin32
        self.closed = True

    def system_values(self) -> list[tuple[Any, int]]:
        vals: list[tuple[Any, int]] = [(None, 0)] * win32evtlog.EvtSystemPropertyIdEND
        vals[win32evtlog.EvtSystemProviderName] = (self.provider, 1)
        vals[win32evtlog.EvtSystemEventID] = (self.event_id, 6)
        vals[win32evtlog.EvtSystemEventRecordId] = (self.record_id, 10)
        vals[win32evtlog.EvtSystemTimeCreated] = (self.time_utc, 17)
        vals[win32evtlog.EvtSystemProcessID] = (self.pid, 8)
        if self.user:
            vals[win32evtlog.EvtSystemUserID] = (sid(self.user), 19)
        return vals


class FakeBookmark:
    def __init__(self, xml: str | None, channel: str) -> None:
        self.channel = channel
        self.record_id: int | None = None
        self.updates: list[int] = []
        self.closed = False
        if xml:
            m = re.search(r"RecordId='(\d+)'", xml)
            self.record_id = int(m.group(1)) if m else None

    def xml(self) -> str:
        if self.record_id is None:
            return "<BookmarkList/>"
        return (
            f"<BookmarkList>\n  <Bookmark Channel='{self.channel}' RecordId='{self.record_id}' "
            "IsCurrent='true'/>\n</BookmarkList>"
        )

    def Close(self) -> None:  # noqa: N802
        self.closed = True


class FakeSub:
    def __init__(self, record: dict[str, Any]) -> None:
        self.record = record
        self.closed = False

    def Close(self) -> None:  # noqa: N802
        self.closed = True


class FakeQuery:
    def __init__(self, newest: FakeHandle | None) -> None:
        self.newest = newest
        self.closed = False

    def Close(self) -> None:  # noqa: N802
        self.closed = True


class FakeCfg:
    def Close(self) -> None:  # noqa: N802
        pass


class FakeValuesCtx:
    def __init__(self, paths: list[str]) -> None:
        self.paths = list(paths)


class FakeContexts:
    """Sustituye a ``WevtapiContexts``."""

    def __init__(self) -> None:
        self.created: list[list[str]] = []
        self.closed: list[Any] = []

    def create(self, paths: Any) -> FakeValuesCtx:
        self.created.append(list(paths))
        return FakeValuesCtx(list(paths))

    def close(self, handle: Any) -> None:
        self.closed.append(handle)


_KEY_RE = re.compile(r"Name='([^']+)'")


def _key_of(path: str) -> str:
    m = _KEY_RE.search(path)
    return m.group(1) if m else path.rsplit("/", 1)[-1]


class FakeEvt:
    """Doble de ``win32evtlog`` con lo que usan el lector y el colector."""

    def __init__(self, channel: str = "Test") -> None:
        for name in dir(win32evtlog):
            value = getattr(win32evtlog, name)
            if name.startswith("Evt") and isinstance(value, int):
                setattr(self, name, value)
        self.channel = channel
        self.events: deque[FakeHandle] = deque()
        self.newest: FakeHandle | None = None
        self.oldest: FakeHandle | None = None
        self.boot_first: FakeHandle | None = None
        self.query_calls: list[tuple[int, str]] = []
        self.subscribe_calls: list[dict[str, Any]] = []
        self.subscribe_errors: deque[Exception | None] = deque()
        self.subs: list[FakeSub] = []
        self.bookmarks: list[FakeBookmark] = []
        self.bookmark_xml_given: list[str | None] = []
        self.next_error: Exception | None = None
        self.empty_raises = False
        self.enabled = True
        self.sddl = "O:BAG:SYD:(A;;0xf0005;;;SY)(A;;0x5;;;BA)(A;;0x1;;;S-1-5-32-573)"
        self.config_error: Exception | None = None
        self.delivered: list[FakeHandle] = []

    # --- suscripción ---
    def EvtSubscribe(self, channel: str, flags: int, **kwargs: Any) -> FakeSub:  # noqa: N802
        record = {"channel": channel, "flags": flags, **kwargs}
        self.subscribe_calls.append(record)
        if self.subscribe_errors:
            err = self.subscribe_errors.popleft()
            if err is not None:
                raise err
        sub = FakeSub(record)
        self.subs.append(sub)
        return sub

    def EvtNext(self, handle: Any, count: int, Timeout: int = -1, Flags: int = 0) -> tuple[Any, ...]:  # noqa: N802
        if isinstance(handle, FakeQuery):
            if handle.newest is None:
                return ()
            newest, handle.newest = handle.newest, None
            return (newest,)
        if self.next_error is not None:
            err, self.next_error = self.next_error, None
            raise err
        out = []
        while self.events and len(out) < count:
            ev = self.events.popleft()
            self.delivered.append(ev)
            out.append(ev)
        if not out and self.empty_raises:
            raise werr(259, "EvtNext")
        return tuple(out)

    def EvtQuery(self, channel: str, flags: int, query: str) -> FakeQuery:  # noqa: N802
        self.query_calls.append((flags, query))
        if "TimeCreated" in query:
            return FakeQuery(self.boot_first)
        if flags & self.EvtQueryReverseDirection:
            return FakeQuery(self.newest)
        return FakeQuery(self.oldest)

    # --- marcadores ---
    def EvtCreateBookmark(self, xml: str | None = None) -> FakeBookmark:  # noqa: N802
        self.bookmark_xml_given.append(xml)
        if xml is not None and "garbage" in xml:
            raise werr(15008, "EvtCreateBookmark")
        bm = FakeBookmark(xml, self.channel)
        self.bookmarks.append(bm)
        return bm

    def EvtUpdateBookmark(self, bm: FakeBookmark, handle: FakeHandle) -> None:  # noqa: N802
        bm.record_id = handle.record_id
        bm.updates.append(handle.record_id)

    # --- lectura ---
    def EvtCreateRenderContext(self, flags: int) -> str:  # noqa: N802
        return "SYSCTX"

    def EvtRender(self, handle: Any, flags: int, Context: Any = None) -> Any:  # noqa: N802
        if flags == self.EvtRenderBookmark:
            return handle.xml()
        if flags == self.EvtRenderEventXml:
            if handle.xml is None:
                raise werr(1, "EvtRender")
            return handle.xml
        if Context == "SYSCTX":
            if handle.fail_system:
                raise werr(1, "EvtRender")
            return handle.system_values()
        if handle.fail_values:
            raise werr(87, "EvtRender")
        out = []
        for path in Context.paths:
            value = handle.data.get(_key_of(path))
            if value is None:
                out.append((None, 0))
            elif isinstance(value, tuple):
                out.append(value)
            else:
                out.append((value, 1))
        return out

    # --- configuración del canal ---
    def EvtOpenChannelConfig(self, channel: str, session: Any = None, flags: int = 0) -> FakeCfg:  # noqa: N802
        if self.config_error is not None:
            raise self.config_error
        return FakeCfg()

    def EvtGetChannelConfigProperty(self, cfg: Any, prop: int, flags: int = 0) -> tuple[Any, int]:  # noqa: N802
        if prop == self.EvtChannelConfigEnabled:
            return (self.enabled, 13)
        return (self.sddl, 1)


# --- señales (win32event) -------------------------------------------------------


class FakeSignal:
    def __init__(self, initial: bool) -> None:
        self.ev = threading.Event()
        if initial:
            self.ev.set()
        self.closed = False


class FakeWin:
    WAIT_OBJECT_0 = 0
    WAIT_TIMEOUT = 258

    def _live(self, h: FakeSignal) -> FakeSignal:
        if h.closed:
            raise werr(6, "event")
        return h

    def CreateEvent(self, attrs: Any, manual: bool, initial: bool, name: Any) -> FakeSignal:  # noqa: N802
        return FakeSignal(initial)

    def SetEvent(self, h: FakeSignal) -> None:  # noqa: N802
        self._live(h).ev.set()

    def ResetEvent(self, h: FakeSignal) -> None:  # noqa: N802
        self._live(h).ev.clear()

    def WaitForSingleObject(self, h: FakeSignal, ms: int) -> int:  # noqa: N802
        self._live(h)
        if h.ev.is_set():
            return 0
        if ms and h.ev.wait(min(ms, 30) / 1000):
            return 0
        return self.WAIT_TIMEOUT

    def WaitForMultipleObjects(self, handles: list[FakeSignal], all_: bool, ms: int) -> int:  # noqa: N802
        for i, h in enumerate(handles):
            if self._live(h).ev.is_set():
                return i
        threading.Event().wait(min(ms, 30) / 1000)
        for i, h in enumerate(handles):
            if h.ev.is_set():
                return i
        return self.WAIT_TIMEOUT


def _close_signal(self: FakeSignal) -> None:
    self.closed = True


FakeSignal.Close = _close_signal  # type: ignore[attr-defined]


# --- destino -----------------------------------------------------------------------


class FakeSink:
    def __init__(self) -> None:
        self.obs: list[Observation] = []
        self.bookmarks: list[tuple[str, str]] = []
        self.log: list[tuple[str, Any]] = []
        self.reject_obs = 0
        self.reject_bookmarks = 0
        self.attempts = 0

    def submit_observation(self, obs: Observation) -> bool:
        self.attempts += 1
        if self.reject_obs > 0:
            self.reject_obs -= 1
            return False
        self.obs.append(obs)
        self.log.append(("obs", obs))
        return True

    def submit_bookmark(self, channel: str, xml: str) -> bool:
        if self.reject_bookmarks > 0:
            self.reject_bookmarks -= 1
            return False
        self.bookmarks.append((channel, xml))
        self.log.append(("bm", xml))
        return True


class FakeProcessApi:
    """Sustituye a ``Win32ProcessApi``: procesos simulados sin identificadores reales.

    ``exits[pid] = hora`` marca que el proceso terminó en ese instante; ``fail`` = PID que no
    se pueden abrir; ``created[pid]`` = hora de creación que informa el identificador."""

    def __init__(self) -> None:
        self.exits: dict[int, float] = {}
        self.fail: set[int] = set()
        self.created: dict[int, float] = {}
        self.opened: list[Any] = []
        self.closed: list[Any] = []

    def open(self, pid: int) -> Any:
        if pid in self.fail:
            raise werr(5, "OpenProcess")
        handle = _FakeProc(pid)
        self.opened.append(handle)
        return handle

    def creation_time(self, handle: Any) -> float | None:
        return self.created.get(handle.pid)

    def exit_time(self, handle: Any) -> float | None:
        return self.exits.get(handle.pid)

    def close(self, handle: Any) -> None:
        self.closed.append(handle)


class _FakeProc:
    def __init__(self, pid: int) -> None:
        self.pid = pid


def make_renderer(spec: ChannelSpec, evt: FakeEvt, contexts: FakeContexts | None = None) -> Renderer:
    return Renderer(spec, evt=evt, contexts=contexts or FakeContexts(), clock=Clock())


def make_validator(
    spec: ChannelSpec, *, eventlog_pid: int | None = 100, scm_pid: int | None = 200,
    defender_pid: int | None = 300, boot_time: float = 0.0, mono: Mono | None = None,
) -> EventValidator:
    resolver = WriterResolver(
        eventlog_pid=lambda: eventlog_pid, scm_pid=lambda: scm_pid,
        defender_pid=lambda: defender_pid,
        boot_time=lambda: boot_time, monotonic=mono or Mono(), process_api=FakeProcessApi(),
    )
    return EventValidator(spec, resolver, clock=lambda: 0.0)  # vigilando desde siempre


def load_shipped_ruleset() -> Any:
    from tangie.common import acl
    from tangie.detection.loader import load_rules

    with __import__("pytest").MonkeyPatch.context() as mp:
        mp.setattr(acl, "_check_sd", lambda sd, label: None)
        result = load_rules(str(RESOURCES / "rules"), str(RESOURCES))
    assert result.rejected == ()
    return result.ruleset


def make_engine(ruleset: Any | None = None) -> Any:
    from tangie.common.config import DetectionConfig
    from tangie.detection.engine import DetectionEngine

    return DetectionEngine(ruleset or load_shipped_ruleset(), DetectionConfig(), clock=Clock())
