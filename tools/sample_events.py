"""Herramienta de desarrollo: muestra cómo se leen los eventos reales de cada canal.

Uso (PowerShell de administrador, desde la raíz del repositorio)::

    .venv\\Scripts\\python.exe tools\\sample_events.py            # 3 eventos por canal
    .venv\\Scripts\\python.exe tools\\sample_events.py -n 10 --channel security --full

Para cada canal de ``tangie.collectors.channels.CHANNELS`` toma los últimos N eventos
(sin Sysmon/Security no hay acceso sin elevación) y los lee con la MISMA ruta de lectura que
el colector (``tangie.collectors.render``), mostrando proveedor, EventID, registro, proceso,
validación de proveedor/escritor y los campos extraídos. Sirve para comprobar en tu equipo
que los nombres de campo coinciden con los que usan las reglas; los campos esperados que
faltan se listan como ``ausentes``.

Comprobación manual del escritor (pendiente de verificación por el usuario): para los
eventos con comprobación de proceso escritor se imprime ``escritor: pid <PID del evento>
en {PID esperados}``. En eventos reales (SCM, EventLog, Defender) el PID del evento debe
estar en el conjunto esperado; si en tu equipo no coincide, el supuesto de que
``Execution ProcessID`` es el proceso que llama (para escritores ReportEvent) no se cumple y
hay que revisarlo ANTES de confiar en la validación. La herramienta no escribe eventos.

Por defecto los valores se acortan a 60 caracteres y las líneas de comandos, bloques de
script y rutas completas NO se imprimen enteras; ``--full`` imprime todo (puede contener
datos sensibles). Todo lo impreso procede de eventos que controla un atacante: los
caracteres de control y de dirección Unicode se escapan. No forma parte de las pruebas ni
del servicio.
"""

from __future__ import annotations

import argparse
import sys
import unicodedata
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_SENSITIVE = frozenset(
    {"CommandLine", "ParentCommandLine", "ScriptBlockText", "ScriptBlockJoined", "TaskContent",
     "Details", "Contents", "Configuration", "CallTrace"}
)
_SHORT = 60
# Categorías Unicode que no se imprimen tal cual: control, formato (incluye marcas bidi),
# separadores de línea/párrafo, sustitutos, uso privado y no asignados.
_ESCAPED = frozenset({"Cc", "Cf", "Zl", "Zp", "Cs", "Co", "Cn"})


def _safe(text: object) -> str:
    """Escapa los caracteres de control y de dirección (``\\uXXXX``) de un texto externo."""
    out: list[str] = []
    for ch in str(text):
        if unicodedata.category(ch) in _ESCAPED:
            cp = ord(ch)
            out.append(f"\\u{cp:04x}" if cp <= 0xFFFF else f"\\U{cp:08x}")
        else:
            out.append(ch)
    return "".join(out)


def _show(name: str, value: str, full: bool) -> str:
    if full:
        return _safe(value)
    if name in _SENSITIVE:
        return f"<{len(value)} caracteres, use --full>"
    return _safe(value if len(value) <= _SHORT else value[:_SHORT] + f"... (+{len(value) - _SHORT})")


def _close(handle: object) -> None:
    closer = getattr(handle, "Close", None)
    if callable(closer):
        try:
            closer()
        except Exception:  # noqa: BLE001 - herramienta de desarrollo: cerrar es mejor esfuerzo
            pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Muestra eventos reales leídos como lo hace el colector.")
    parser.add_argument("-n", "--count", type=int, default=3, help="eventos por canal (1-50)")
    parser.add_argument("--channel", choices=["sysmon", "security", "system", "defender", "powershell"])
    parser.add_argument("--full", action="store_true", help="imprime los valores completos")
    args = parser.parse_args(argv)
    count = max(1, min(50, args.count))

    sys.path.insert(0, str(ROOT))
    import pywintypes
    import win32evtlog

    from tangie.collectors.channels import CHANNELS
    from tangie.collectors.render import Renderer
    from tangie.collectors.validate import EventValidator

    status = 0
    for spec in CHANNELS:
        if args.channel and spec.source != args.channel:
            continue
        print(f"\n=== {_safe(spec.source)}: {_safe(spec.channel)}")
        query = None
        handles: tuple = ()
        try:
            query = win32evtlog.EvtQuery(
                spec.channel,
                win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection,
                spec.query(),
            )
            handles = tuple(win32evtlog.EvtNext(query, count, Timeout=0) or ())
        except pywintypes.error as exc:
            print(f"  no disponible (error de Windows {exc.winerror}): ¿falta elevación o el canal?")
            status = 1
            _close(query)
            continue
        _close(query)
        if not handles:
            print("  sin eventos de interés")
            continue
        renderer = Renderer(spec)
        validator = EventValidator(spec)
        try:
            for handle in handles:
                out = renderer.render(handle)
                verdict = validator.check(out)
                flag = "OK" if verdict.ok else f"FALSIFICADO ({verdict.detail})"
                if verdict.unverified:
                    flag += " [escritor sin verificar]"
                print(
                    f"  - id {out.event_id} registro {out.record_id} "
                    f"proveedor {_safe(repr(out.provider))} pid {out.process_id} "
                    f"usuario {_safe(out.user_sid)} {flag}"
                )
                writers = validator.writer_set(out.event_id)
                if writers is not None:
                    inside = "dentro" if out.process_id in writers else "FUERA"
                    print(f"      escritor: pid {out.process_id} {inside} de {sorted(writers)}")
                event = spec.event(out.event_id)
                for name, value in sorted(out.fields.items()):
                    print(f"      {_safe(name)} = {_show(name, value, args.full)}")
                if event is not None:
                    missing = sorted({f.name for f in event.fields} - set(out.fields))
                    if missing:
                        print(f"      ausentes: {_safe(', '.join(missing))}")
                if out.render_error:
                    print("      ERROR DE LECTURA (RenderError)")
                    status = 1
        finally:
            renderer.close()
            for handle in handles:
                _close(handle)
    return status


if __name__ == "__main__":
    raise SystemExit(main())
