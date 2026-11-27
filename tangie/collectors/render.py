"""Lectura de eventos de Windows Event Log SIN analizar XML en la ruta normal.

Ruta rápida (la que se usa siempre que funciona):

* propiedades del sistema (proveedor por NOMBRE, EventID, EventRecordID, hora,
  proceso, SID de seguridad) con ``EvtRenderContextSystem``;
* campos del evento con un contexto de valores (``EvtRenderContextValues`` y rutas
  XPath como ``Event/EventData/Data[@Name='CommandLine']``) creado una sola vez por
  (canal, evento) y reutilizado.

``win32evtlog.EvtCreateRenderContext`` de pywin32 solo admite el parámetro ``Flags``
(no acepta rutas), así que los contextos de valores se crean con ``EvtCreateRenderContext``
de ``wevtapi.dll`` vía ctypes (cargada con ``load_system_dll``) y el identificador se
pasa a ``win32evtlog.EvtRender`` como entero (comprobado). Se cierran con ``EvtClose``.

Respaldo (solo si falla la lectura de valores): ``EvtRender(EvtRenderEventXml)`` y
``xml.etree.ElementTree.XMLParser`` con rechazo de cualquier ``DOCTYPE`` (no hay
entidades externas ni expansión) y entrada ≤ 1 MiB. Si el XML no se puede analizar
(p. ej. un carácter de control como ``&#x1;``) se cuenta en ``parse_errors`` y el
evento se emite igualmente con las propiedades del sistema y ``RenderError="1"``:
nunca se descarta un evento. No se usa ``EvtFormatMessage``.

Todos los valores se convierten a ``str`` de forma determinista: enteros en decimal,
booleanos ``true``/``false``, GUID ``{XXXXXXXX-...}`` en mayúsculas, SID en texto
canónico, FILETIME/SYSTEMTIME como UTC ``AAAA-MM-DDThh:mm:ss.ffffffZ``, binario en
hexadecimal mayúsculas y ``None`` (valor ausente) se omite.
"""

from __future__ import annotations

import ctypes
import logging
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Final, Mapping, Protocol, Sequence

import pywintypes
import win32evtlog
import win32security

from tangie.collectors.base import RateLimitedLog
from tangie.collectors.channels import ChannelSpec, EventSpec
from tangie.common.winpaths import load_system_dll

log = logging.getLogger("tangie.collectors.render")

MAX_XML_CHARS: Final = 1 << 20  # 1 MiB
MAX_BINARY_BYTES: Final = 32768
MAX_ARRAY_ITEMS: Final = 64
MAX_OBJECT_TEXT: Final = 65536
RENDER_ERROR_FIELD: Final = "RenderError"
_ARRAY_FLAG: Final = 0x80
_VT_NULL: Final = 0
_VT_BOOLEAN: Final = 13
_UTC = timezone.utc
_TIME_RE = re.compile(
    r"(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?Z?", re.ASCII
)


class DoctypeRejected(ValueError):
    """El XML contiene un DOCTYPE (no se admite nunca)."""


class ValuesContexts(Protocol):
    """Crea y cierra contextos de valores (rutas XPath)."""

    def create(self, paths: Sequence[str]) -> Any: ...

    def close(self, handle: Any) -> None: ...


class WevtapiContexts:
    """Contextos de valores vía ``wevtapi.dll`` (pywin32 no acepta rutas)."""

    def __init__(self) -> None:
        self._dll: ctypes.WinDLL | None = None

    def _api(self) -> ctypes.WinDLL:
        if self._dll is None:
            dll = load_system_dll("wevtapi")
            dll.EvtCreateRenderContext.argtypes = [
                ctypes.c_uint32, ctypes.POINTER(ctypes.c_wchar_p), ctypes.c_uint32,
            ]
            dll.EvtCreateRenderContext.restype = ctypes.c_void_p
            dll.EvtClose.argtypes = [ctypes.c_void_p]
            dll.EvtClose.restype = ctypes.c_int
            self._dll = dll
        return self._dll

    def create(self, paths: Sequence[str]) -> int:
        dll = self._api()
        array = (ctypes.c_wchar_p * len(paths))(*paths)
        handle = dll.EvtCreateRenderContext(len(paths), array, 0)  # 0 = EvtRenderContextValues
        if not handle:
            raise OSError(
                f"No se pudo crear el contexto de lectura (error Win32 {ctypes.get_last_error()})."
            )
        return int(handle)

    def close(self, handle: Any) -> None:
        if handle:
            self._api().EvtClose(ctypes.c_void_p(int(handle)))


@dataclass
class Rendered:
    """Resultado de leer un evento (todo texto ya convertido, aún sin límites de campo)."""

    provider: str = ""
    event_id: int = 0
    record_id: int | None = None
    time_utc: datetime | None = None
    process_id: int | None = None
    user_sid: str | None = None
    fields: dict[str, str] = field(default_factory=dict)
    system_ok: bool = True  # False si ni siquiera se pudieron leer las propiedades del sistema
    render_error: bool = False  # los campos no se pudieron leer (solo propiedades del sistema)


# --- conversión de valores -----------------------------------------------------


def _format_time(value: datetime) -> str | None:
    try:
        utc = value.astimezone(_UTC) if value.tzinfo is not None else value.replace(tzinfo=_UTC)
    except (OverflowError, ValueError, OSError):
        return None
    return (
        f"{utc.year:04d}-{utc.month:02d}-{utc.day:02d}T{utc.hour:02d}:{utc.minute:02d}:"
        f"{utc.second:02d}.{utc.microsecond:06d}Z"
    )


def to_aware_utc(value: Any) -> datetime | None:
    """Convierte lo que devuelve pywin32 para FILETIME/SYSTEMTIME a ``datetime`` UTC."""
    if not isinstance(value, datetime):
        return None
    try:
        return value.astimezone(_UTC) if value.tzinfo is not None else value.replace(tzinfo=_UTC)
    except (OverflowError, ValueError, OSError):
        return None


def sid_text(value: Any) -> str | None:
    """SID (``PySID``) en texto canónico ``S-1-5-...``; ``None`` si no se puede."""
    try:
        return str(win32security.ConvertSidToStringSid(value))
    except (pywintypes.error, TypeError, ValueError):
        return None


def to_text(value: Any, vtype: int = -1) -> str | None:
    """Convierte un valor de ``EvtRender`` a texto determinista (``None`` = ausente)."""
    if value is None or vtype == _VT_NULL:
        return None
    if isinstance(value, str):
        return value
    if isinstance(value, bool) or vtype == _VT_BOOLEAN:
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return format(value, ".17g")
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value[:MAX_BINARY_BYTES]).hex().upper()
    if isinstance(value, datetime):
        return _format_time(value)
    if isinstance(value, pywintypes.SIDType):
        return sid_text(value)
    if isinstance(value, pywintypes.IIDType):
        return str(value).upper()
    if isinstance(value, (tuple, list)):
        parts = [to_text(v, vtype & ~_ARRAY_FLAG if vtype > 0 else -1) for v in value[:MAX_ARRAY_ITEMS]]
        return ";".join(p for p in parts if p is not None)
    return str(value)[:MAX_OBJECT_TEXT]


# --- XML de respaldo -----------------------------------------------------------


class _GuardedBuilder(ET.TreeBuilder):
    """``TreeBuilder`` cuyo ``doctype`` aborta: expat llama a este método desde su
    ``StartDoctypeDeclHandler`` ANTES de procesar ninguna declaración de entidad, así que
    no hay entidades (ni externas ni de expansión) ni DTD."""

    def doctype(self, name: Any, pubid: Any, system: Any) -> None:
        raise DoctypeRejected("DOCTYPE no permitido.")


def parse_event_xml(xml: str) -> ET.Element:
    """Analiza el XML de un evento con rechazo de DOCTYPE. Lanza ``ET.ParseError``/``DoctypeRejected``."""
    if len(xml) > MAX_XML_CHARS:
        raise ET.ParseError("XML demasiado grande.")
    parser = ET.XMLParser(target=_GuardedBuilder())
    parser.feed(xml)
    return parser.close()


def _local(tag: Any) -> str:
    return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""


def _child(parent: ET.Element, name: str) -> ET.Element | None:
    for el in parent:
        if _local(el.tag) == name:
            return el
    return None


def _xml_fields(root: ET.Element, event: EventSpec) -> dict[str, str]:
    out: dict[str, str] = {}
    data = _child(root, "EventData")
    named: dict[str, str] = {}
    if data is not None:
        for el in data:
            key = el.get("Name")
            if _local(el.tag) == "Data" and key is not None and key not in named:
                named[key] = "".join(el.itertext())
    user = _child(root, "UserData")
    for spec in event.fields:
        if spec.area == "data":
            value = named.get(spec.key)
        else:
            value = None
            container = _child(user, spec.element) if user is not None else None
            leaf = _child(container, spec.key) if container is not None else None
            if leaf is not None:
                value = "".join(leaf.itertext())
        if value is not None:
            out[spec.name] = value
    return out


def _xml_system(root: ET.Element, rendered: Rendered) -> None:
    """Rellena las propiedades del sistema desde el XML (solo si falló EvtRenderContextSystem)."""
    system = _child(root, "System")
    if system is None:
        return
    prov = _child(system, "Provider")
    if prov is not None:
        rendered.provider = prov.get("Name") or ""
    ident = _child(system, "EventID")
    if ident is not None and (ident.text or "").strip().isdigit():
        rendered.event_id = min(int(ident.text.strip()), 65535)  # type: ignore[union-attr]
    rec = _child(system, "EventRecordID")
    if rec is not None and (rec.text or "").strip().isdigit():
        rendered.record_id = int(rec.text.strip())  # type: ignore[union-attr]
    created = _child(system, "TimeCreated")
    stamp = created.get("SystemTime") if created is not None else None
    match = _TIME_RE.fullmatch(stamp or "")
    if match:
        frac = (match.group(7) or "0")[:6].ljust(6, "0")
        try:
            rendered.time_utc = datetime(*(int(g) for g in match.groups()[:6]), int(frac), tzinfo=_UTC)
        except ValueError:
            pass
    execution = _child(system, "Execution")
    pid = execution.get("ProcessID") if execution is not None else None
    if pid is not None and pid.isdigit():
        rendered.process_id = int(pid)
    security = _child(system, "Security")
    if security is not None:
        rendered.user_sid = security.get("UserID")
    rendered.system_ok = bool(rendered.provider and ident is not None)


# --- lector ---------------------------------------------------------------------


class Renderer:
    """Lee eventos de un canal. Un ``Renderer`` por colector (un solo hilo)."""

    def __init__(
        self,
        spec: ChannelSpec,
        *,
        evt: Any = win32evtlog,
        contexts: ValuesContexts | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._spec = spec
        self._evt = evt
        self._contexts: ValuesContexts = contexts if contexts is not None else WevtapiContexts()
        self._clock = clock
        self._system_ctx: Any = None
        self._values: dict[int, Any] = {}
        self.render_errors = 0
        self.parse_errors = 0
        # Un atacante controla cuántos eventos ilegibles se producen: los avisos llevan tope.
        self._wlog = RateLimitedLog(log, per_minute=10)

    @property
    def warnings_suppressed(self) -> int:
        return self._wlog.suppressed

    # propiedades del sistema: índices dentro de la lista que devuelve EvtRender
    def _idx(self) -> Mapping[str, int]:
        e = self._evt
        return {
            "provider": e.EvtSystemProviderName, "event_id": e.EvtSystemEventID,
            "record": e.EvtSystemEventRecordId, "time": e.EvtSystemTimeCreated,
            "pid": e.EvtSystemProcessID, "user": e.EvtSystemUserID,
        }

    def render(self, handle: Any) -> Rendered:
        """Lee un evento. Nunca lanza por contenido del evento ni lo descarta."""
        out = Rendered()
        self._render_system(handle, out)
        if not out.system_ok:
            self._render_xml_only(handle, out)
            return out
        event = self._spec.event(out.event_id)
        if event is None:
            # Evento no previsto en la tabla: se emite igual, solo con las propiedades del sistema.
            out.render_error = True
            out.fields = {RENDER_ERROR_FIELD: "1"}
            self.render_errors += 1
            self._wlog.warning("Evento %s no previsto en %s.", out.event_id, self._spec.channel)
            return out
        if event.fields:
            self._render_values(handle, event, out)
        return out

    def record_id(self, handle: Any) -> int | None:
        """``EventRecordID`` de un evento (solo propiedades del sistema)."""
        out = Rendered()
        self._render_system(handle, out)
        return out.record_id if out.system_ok else None

    def identify(self, handle: Any) -> tuple[int, int | None]:
        """``(EventID, EventRecordID)`` si se pueden leer; ``(0, None)`` si no. Nunca lanza."""
        try:
            out = Rendered()
            self._render_system(handle, out)
            return (out.event_id, out.record_id) if out.system_ok else (0, None)
        except Exception:  # noqa: BLE001 - se usa al aislar un evento que ya falló
            return (0, None)

    def close(self) -> None:
        """Libera los contextos (llamar al terminar el hilo)."""
        for ctx in self._values.values():
            self._safe_close(ctx)
        self._values.clear()
        if self._system_ctx is not None:
            closer = getattr(self._system_ctx, "Close", None)
            if callable(closer):
                try:
                    closer()
                except pywintypes.error:
                    log.debug("No se pudo cerrar el contexto del sistema.", exc_info=True)
            self._system_ctx = None

    def _safe_close(self, ctx: Any) -> None:
        try:
            self._contexts.close(ctx)
        except (OSError, pywintypes.error):
            log.debug("No se pudo cerrar un contexto de valores.", exc_info=True)

    # --- sistema ---

    def _render_system(self, handle: Any, out: Rendered) -> None:
        try:
            if self._system_ctx is None:
                self._system_ctx = self._evt.EvtCreateRenderContext(self._evt.EvtRenderContextSystem)
            values = self._evt.EvtRender(handle, self._evt.EvtRenderEventValues, Context=self._system_ctx)
            idx = self._idx()
            provider = values[idx["provider"]][0]
            event_id = values[idx["event_id"]][0]
            if type(event_id) is not int or not 0 <= event_id <= 65535:
                raise ValueError("EventID no válido")
            out.provider = provider if isinstance(provider, str) else ""
            out.event_id = event_id
            record = values[idx["record"]][0]
            out.record_id = record if type(record) is int and 0 <= record < 2**63 else None
            out.time_utc = to_aware_utc(values[idx["time"]][0])
            pid = values[idx["pid"]][0]
            out.process_id = pid if type(pid) is int else None
            user = values[idx["user"]][0]
            out.user_sid = to_text(user) if user is not None else None
        except (pywintypes.error, ValueError, IndexError, TypeError, OSError, ArithmeticError):
            self.render_errors += 1
            out.system_ok = False
            out.provider = ""
            self._wlog.warning(
                "No se pudieron leer las propiedades del sistema de un evento.", exc_info=True
            )

    # --- valores ---

    def _values_context(self, event: EventSpec) -> Any:
        ctx = self._values.get(event.event_id)
        if ctx is None:
            ctx = self._contexts.create(event.xpaths)
            self._values[event.event_id] = ctx
        return ctx

    def _render_values(self, handle: Any, event: EventSpec, out: Rendered) -> None:
        try:
            ctx = self._values_context(event)
            values = self._evt.EvtRender(handle, self._evt.EvtRenderEventValues, Context=ctx)
            if len(values) != len(event.fields):
                raise ValueError("Número de valores inesperado.")
            fields: dict[str, str] = {}
            for spec, item in zip(event.fields, values):
                text = to_text(item[0], item[1])
                if text is not None:
                    fields[spec.name] = text
            out.fields = fields
            return
        except (pywintypes.error, ValueError, IndexError, TypeError, OSError, ArithmeticError):
            self.render_errors += 1
            self._wlog.warning(
                "Lectura de valores fallida (evento %s); se usa el XML.", event.event_id, exc_info=True
            )
        root = self._parse(handle, out)
        if root is not None:
            out.fields = _xml_fields(root, event)

    def _parse(self, handle: Any, out: Rendered) -> ET.Element | None:
        """XML de respaldo. Si no se puede leer o analizar: ``parse_errors`` y ``RenderError``."""
        try:
            xml = self._evt.EvtRender(handle, self._evt.EvtRenderEventXml)
            return parse_event_xml(xml)
        except (
            ET.ParseError, DoctypeRejected, pywintypes.error, TypeError, ValueError, OSError,
            ArithmeticError,
        ):
            self.parse_errors += 1
            out.render_error = True
            out.fields = {RENDER_ERROR_FIELD: "1"}
            self._wlog.warning("XML de respaldo no analizable; se emite solo con propiedades del sistema.")
            return None

    def _render_xml_only(self, handle: Any, out: Rendered) -> None:
        """Sin propiedades del sistema: se intenta recuperar todo del XML."""
        root = self._parse(handle, out)
        if root is not None:
            _xml_system(root, out)
            event = self._spec.event(out.event_id) if out.system_ok else None
            out.fields = _xml_fields(root, event) if event is not None else {}
        if not out.fields or not out.system_ok:
            out.render_error = True
            out.fields = {**out.fields, RENDER_ERROR_FIELD: "1"}
        if out.time_utc is None and self._clock is not None:
            out.time_utc = self._clock()
