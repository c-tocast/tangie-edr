"""CLI del servicio de Tangie: ``python -I tools\\service_cli.py debug|status``.

(``python -I -m tangie.service`` NO funciona: el modo aislado no incluye el repositorio en ``sys.path``;
``tools\\service_cli.py`` lo añade y llama a ``main``.)

* ``status``: solo lectura. Estado del servicio en el SCM (si está registrado), directorio de datos,
  estadísticas de la base, antigüedad del último latido y colectores configurados.
* ``debug``: ejecuta el núcleo del servicio en primer plano en un terminal ELEVADO, con aviso de modo
  de desarrollo; Ctrl+C lo detiene de forma ordenada. Así se prueba antes del instalador (H4).
* Sin argumentos y congelado (``TangieService.exe``): entrada del SCM (``StartServiceCtrlDispatcher``).

No hay comandos para instalar ni quitar el servicio (H4).

Este módulo importa lo mínimo (sin pywin32) hasta haber llamado a ``harden_process``.

Códigos de salida: 0 correcto, 1 fallo de la operación, 2 uso o entorno no válidos.
"""

from __future__ import annotations

import argparse
import sys
import threading
from datetime import datetime, timezone
from typing import Callable, Sequence

from tangie.service.runtime import HardeningError, harden_process

HEARTBEAT_FRESH_SECONDS = 180


def _out(text: str) -> None:
    from tangie.sysmon.apply import safe_text  # noqa: PLC0415 - importa pywin32 (tras harden_process)

    print(safe_text(text, 4000))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -I tools\\service_cli.py",
        description="Servicio de Tangie-EDR (H1g). La instalación como servicio llega en H4.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("status", help="Muestra el estado (solo lectura).")
    sub.add_parser(
        "debug",
        help="Ejecuta el servicio en primer plano (terminal ELEVADO; Ctrl+C para detenerlo).",
    )
    return parser


def _age_text(seconds: float) -> str:
    seconds = max(0.0, seconds)
    if seconds < 120:
        return f"{int(seconds)} s"
    if seconds < 7200:
        return f"{int(seconds // 60)} min"
    return f"{seconds / 3600:.1f} h"


def cmd_status(
    paths: object,
    *,
    out: Callable[[str], None] = _out,
    now: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
) -> int:
    """Informe de solo lectura. Devuelve 0 si se pudo leer todo, 1 si algo no se pudo leer."""
    import os  # noqa: PLC0415

    from tangie.common import acl, winpaths  # noqa: PLC0415
    from tangie.common.config import ConfigError, load_config  # noqa: PLC0415
    from tangie.service.core import enabled_collectors  # noqa: PLC0415
    from tangie.service.install_spec import SERVICE_NAME  # noqa: PLC0415
    from tangie.storage import repository  # noqa: PLC0415
    from tangie.storage.db import open_read_connection  # noqa: PLC0415
    from tangie.storage.errors import StorageError  # noqa: PLC0415
    from tangie.sysmon.locate import LocateError, query_service_state  # noqa: PLC0415

    ok = True
    try:
        root = winpaths.program_data_dir()
        state = query_service_state(SERVICE_NAME)
        out(f"Servicio {SERVICE_NAME}: {'no está instalado' if state is None else state}")
    except (LocateError, OSError) as exc:
        out(f"Servicio {SERVICE_NAME}: no se pudo consultar ({exc})")
        ok = False
        root = winpaths.program_data_dir()
    out(f"Directorio de datos: {paths.data_root}")  # type: ignore[attr-defined]
    try:
        config = load_config(paths.config_path, root=root)  # type: ignore[attr-defined]
    except ConfigError as exc:
        out(f"Configuración: no válida o insegura ({exc})")
        return 1
    present = "personalizada" if os.path.lexists(paths.config_path) else "por defecto"  # type: ignore[attr-defined]
    out(f"Configuración: {present}")
    cols = config.collectors
    out(
        "Colectores activos: "
        + (", ".join(enabled_collectors(config)) or "ninguno")
        + f" (intervalo de persistencia {cols.persistence_interval_seconds} s, "
        f"de manipulación {cols.tamper_interval_seconds} s)"
    )
    db_path = paths.db_path  # type: ignore[attr-defined]
    if not os.path.lexists(db_path):
        out("Base de datos: no existe o no es accesible (¿el servicio aún no se ha ejecutado, o terminal sin elevar?)")
        return 0 if ok else 1
    try:
        conn = open_read_connection(db_path, root)
    except (acl.InsecurePathError, StorageError, OSError) as exc:
        out(f"Base de datos: no se pudo abrir en solo lectura ({exc}). ¿Terminal sin elevar?")
        return 1
    try:
        counts = repository.counts(conn)
        open_alerts = sum(c.count for c in counts.open_alerts)
        events = sum(counts.events_24h.values())
        out(f"Base de datos: {open_alerts} alertas abiertas, {events} eventos en las últimas 24 h")
        for alert in counts.open_alerts:
            out(f"  - alertas {alert.category} (severidad {alert.severity}): {alert.count}")
        last_seen = repository.get_service_state(conn, "last_seen")
        pressure = repository.get_service_state(conn, "storage_pressure")
        devices = len(repository.device_map(conn))
        items = len(repository.list_persistence_items(conn))
    except Exception as exc:  # noqa: BLE001 - es un informe: se muestra el motivo y se sigue
        out(f"Base de datos: error de lectura ({type(exc).__name__})")
        return 1
    finally:
        conn.close()
    if last_seen is None:
        out("Último latido: ninguno")
    else:
        try:
            age = (now() - datetime.fromisoformat(last_seen)).total_seconds()
        except (ValueError, TypeError):
            out("Último latido: valor no válido")
            ok = False
        else:
            fresh = "activo" if age <= HEARTBEAT_FRESH_SECONDS else "SIN LATIDO RECIENTE"
            out(f"Último latido: hace {_age_text(age)} ({fresh})")
    out(f"Presión de almacenamiento: {pressure or 'ninguna'}")
    out(f"Línea base: {devices} dispositivos de red, {items} elementos de persistencia")
    return 0 if ok else 1


def _install_console_log() -> None:
    import logging  # noqa: PLC0415

    from tangie.common.logging_setup import _UtcFormatter  # noqa: PLC0415

    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(_UtcFormatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    root = logging.getLogger("tangie")
    root.addHandler(handler)
    if root.level == logging.NOTSET or root.level > logging.INFO:
        root.setLevel(logging.INFO)


def cmd_debug() -> int:
    import signal  # noqa: PLC0415

    from tangie.service.service import run_service  # noqa: PLC0415

    stop = threading.Event()

    def request_stop(signum: int, frame: object) -> None:
        stop.set()

    signal.signal(signal.SIGINT, request_stop)
    if hasattr(signal, "SIGBREAK"):
        signal.signal(signal.SIGBREAK, request_stop)
    _install_console_log()

    def report(state: str, hint: int) -> None:
        if state == "running":
            print("Tangie-EDR en marcha (modo depuración). Ctrl+C para detener.", file=sys.stderr)

    def on_error(code: int, message: str) -> None:
        print(f"ERROR ({code}): {message}", file=sys.stderr)

    code = run_service(stop, hosted_by_scm=False, report=report, on_error=on_error)
    print("Tangie-EDR detenido." if code == 0 else f"Tangie-EDR terminó con el código {code}.", file=sys.stderr)
    return 0 if code == 0 else 1


def main(argv: Sequence[str] | None = None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    if not args_list and getattr(sys, "frozen", False):
        try:
            harden_process()
        except HardeningError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        from tangie.service.service import run_scm_dispatcher  # noqa: PLC0415

        return run_scm_dispatcher()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    args = build_parser().parse_args(args_list)
    try:
        harden_process()
    except HardeningError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if args.command == "debug":
        return cmd_debug()
    from tangie.common.paths import get_paths  # noqa: PLC0415

    try:
        paths = get_paths()
    except OSError as exc:
        print(f"ERROR: no se pudieron resolver las rutas ({exc}).", file=sys.stderr)
        return 2
    return cmd_status(paths)


if __name__ == "__main__":
    sys.exit(main())
