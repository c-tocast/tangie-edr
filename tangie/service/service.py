"""Servicio de Windows (pywin32 ``ServiceFramework``) y su lógica de ejecución (H1g).

``run_service`` contiene la secuencia completa (endurecer -> comprobar confianza -> arrancar el núcleo
-> ejecutar -> parar) sin depender del SCM, para poder probarla. ``TangieService`` solo la conecta con
el SCM: informa ``START_PENDING`` durante el arranque, ``RUNNING`` cuando el núcleo está listo,
``STOP_PENDING`` (con ``waitHint``) al parar y, si falla, ``SERVICE_STOPPED`` con un código de salida
ESPECÍFICO del servicio distinto de cero y una entrada en el registro de eventos de Windows
(``servicemanager.LogErrorMsg``; el texto no contiene datos del atacante).

No hay instalación ni desinstalación en H1g (H4): la configuración recomendada está en
``install_spec.py``.
"""

from __future__ import annotations

import logging
import os
import sys
import threading
from typing import Any, Callable, Final

from tangie.common.acl import InsecurePathError
from tangie.common.config import ConfigError
from tangie.common.paths import TangiePaths, get_paths
from tangie.service.core import ServiceCore
from tangie.service.runtime import (
    HardeningError,
    UntrustedRuntimeError,
    assert_trusted_runtime,
    harden_process,
)
from tangie.storage.errors import StorageError

log = logging.getLogger("tangie.service")

SERVICE_NAME: Final = "TangieService"
SERVICE_DISPLAY_NAME: Final = "Tangie EDR"
SERVICE_DESCRIPTION: Final = (
    "Tangie EDR: supervisa eventos de seguridad de este equipo (Sysmon, Seguridad, Defender, "
    "PowerShell), la persistencia y la red local, y genera alertas."
)

EXIT_OK: Final = 0
EXIT_STARTUP: Final = 1
EXIT_UNTRUSTED: Final = 2
EXIT_INSECURE_PATH: Final = 3
EXIT_CONFIG: Final = 4
EXIT_STORAGE: Final = 5
EXIT_RUNTIME: Final = 6
START_WAIT_HINT_MS: Final = 60_000

# (estado, wait_hint en ms): el SCM los recibe como START_PENDING / RUNNING / STOP_PENDING.
Reporter = Callable[[str, int], None]


def _describe(exc: BaseException) -> tuple[int, str]:
    """Código de salida y mensaje (sin datos del atacante: solo texto fijo y el tipo de error)."""
    if isinstance(exc, UntrustedRuntimeError):
        return EXIT_UNTRUSTED, f"entorno de ejecución no confiable: {exc}"
    if isinstance(exc, HardeningError):
        return EXIT_UNTRUSTED, f"no se pudo endurecer el proceso: {exc}"
    if isinstance(exc, InsecurePathError):
        return EXIT_INSECURE_PATH, "un directorio de datos no es seguro"
    if isinstance(exc, ConfigError):
        return EXIT_CONFIG, "la configuración no es válida"
    if isinstance(exc, StorageError):
        return EXIT_STORAGE, "no se pudo abrir el almacenamiento"
    return EXIT_STARTUP, f"error de arranque ({type(exc).__name__})"


def run_service(
    stop_event: threading.Event,
    *,
    hosted_by_scm: bool,
    report: Reporter | None = None,
    paths_fn: Callable[[], TangiePaths] = get_paths,
    core_factory: Callable[[TangiePaths], ServiceCore] = ServiceCore,
    harden: Callable[[], Any] = harden_process,
    check_runtime: Callable[..., Any] = assert_trusted_runtime,
    on_error: Callable[[int, str], None] | None = None,
    exit_fn: Callable[[int], Any] | None = None,
) -> int:
    """Ejecuta el servicio hasta ``stop_event``. Devuelve el código de salida (0 = correcto).

    Con ``exit_fn`` (el servicio real pasa ``os._exit``) un fallo termina el proceso con ese código
    tras informar ``failed`` al SCM; sin ella (depuración, pruebas) solo se devuelve el código.
    """
    say = report if report is not None else (lambda state, hint: None)
    say("start_pending", START_WAIT_HINT_MS)
    core: ServiceCore | None = None
    code = EXIT_OK
    try:
        harden()
        paths = paths_fn()
        check_runtime(paths, hosted_by_scm=hosted_by_scm)
        core = core_factory(paths)
        core.fatal_on_stuck = hosted_by_scm  # D3: solo como servicio (en depuración basta la alerta)
        core.startup()
        say("running", 0)
        result = core.run(stop_event)
        if result != 0:
            code = EXIT_RUNTIME if core.fatal != "almacenamiento detenido" else EXIT_STORAGE
            _fail(code, f"el servicio se detuvo: {core.fatal or 'error de ejecución'}", on_error)
    except Exception as exc:  # noqa: BLE001 - cualquier fallo termina con un código y un mensaje claros
        code, message = _describe(exc)
        log.error("El servicio no pudo continuar (%s).", type(exc).__name__)
        _fail(code, message, on_error)
    finally:
        if core is not None:
            timeout = core.shutdown_timeout
            hint = int((timeout + 5) * 1000)
            say("stop_pending", hint)
            try:
                core.shutdown(timeout, progress=lambda text: say("stop_pending", hint))
            except Exception:  # noqa: BLE001
                log.exception("Falló la parada ordenada.")
    if code != EXIT_OK and exit_fn is not None:
        # SEC-05: se informa SERVICE_STOPPED con el código específico y se sale del proceso aquí
        # mismo: pywin32 no puede sobrescribir el código y el SCM aplica las acciones de recuperación.
        say("failed", code)
        logging.shutdown()
        exit_fn(code)
    return code


def _fail(code: int, message: str, on_error: Callable[[int, str], None] | None) -> None:
    log.error("%s (código %d).", message, code)
    if on_error is not None:
        try:
            on_error(code, message)
        except Exception:  # noqa: BLE001
            log.exception("No se pudo registrar el error en el visor de eventos.")


try:  # pywin32 solo existe en Windows; el módulo se importa igualmente en las pruebas
    import servicemanager
    import win32service
    import win32serviceutil
    import winerror
except ImportError:  # pragma: no cover - entornos sin pywin32
    win32serviceutil = None  # type: ignore[assignment]


if win32serviceutil is not None:

    class TangieService(win32serviceutil.ServiceFramework):  # type: ignore[misc]
        """Servicio del SCM (ver el docstring del módulo)."""

        _svc_name_ = SERVICE_NAME
        _svc_display_name_ = SERVICE_DISPLAY_NAME
        _svc_description_ = SERVICE_DESCRIPTION

        def __init__(self, args: Any) -> None:
            super().__init__(args)
            self._stop_event = threading.Event()

        def _stop_requested(self) -> None:
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING, waitHint=25_000)
            self._stop_event.set()

        def SvcStop(self) -> None:  # noqa: N802 - nombre fijado por pywin32
            self._stop_requested()

        def SvcShutdown(self) -> None:  # noqa: N802
            self._stop_requested()

        def SvcRun(self) -> None:  # noqa: N802
            # No se llama a la implementación base: informaría RUNNING antes de arrancar el núcleo.
            self.ReportServiceStatus(win32service.SERVICE_START_PENDING, waitHint=START_WAIT_HINT_MS)
            self.SvcDoRun()

        def _report(self, state: str, hint: int) -> None:
            if state == "failed":  # ``hint`` lleva el código de salida específico del servicio
                self.ReportServiceStatus(
                    win32service.SERVICE_STOPPED,
                    win32ExitCode=winerror.ERROR_SERVICE_SPECIFIC_ERROR,
                    svcExitCode=hint,
                )
            elif state == "running":
                self.ReportServiceStatus(win32service.SERVICE_RUNNING)
            elif state == "stop_pending":
                self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING, waitHint=hint)
            else:
                self.ReportServiceStatus(win32service.SERVICE_START_PENDING, waitHint=hint)

        def SvcDoRun(self) -> None:  # noqa: N802
            self.exit_code = EXIT_OK

            def on_error(code: int, message: str) -> None:
                self.exit_code = code
                servicemanager.LogErrorMsg(f"{SERVICE_DISPLAY_NAME}: {message} (código {code}).")

            # Ante un fallo ``run_service`` informa STOPPED (código específico) y termina el proceso con
            # ``os._exit(code)``: no vuelve aquí.
            code = run_service(
                self._stop_event,
                hosted_by_scm=True,
                report=self._report,
                on_error=on_error,
                exit_fn=os._exit,
            )
            if code == EXIT_OK:
                self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)


def run_scm_dispatcher() -> int:
    """Entrada del ejecutable congelado cuando lo lanza el SCM (sin argumentos)."""
    if win32serviceutil is None:  # pragma: no cover
        print("pywin32 no está disponible.", file=sys.stderr)
        return EXIT_STARTUP
    servicemanager.Initialize()
    servicemanager.PrepareToHostSingle(TangieService)
    servicemanager.StartServiceCtrlDispatcher()
    return EXIT_OK
