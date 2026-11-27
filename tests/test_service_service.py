"""Servicio de Windows (lógica ``run_service``), datos de instalación para H4 y la CLI."""

from __future__ import annotations

import subprocess
import sys
import threading
from pathlib import Path

import pytest
import win32security

from service_support import Env, paths_for
from tangie.common.acl import InsecurePathError
from tangie.common.config import ConfigError, TangieConfig
from tangie.service import install_spec as spec
from tangie.service import service as svc
from tangie.service.core import ServiceCore
from tangie.service.runtime import HardeningError, UntrustedRuntimeError
from tangie.storage.errors import StorageError

ROOT = Path(__file__).resolve().parent.parent
LAUNCHER = ROOT / "tools" / "service_cli.py"


class FakeCore:
    def __init__(self, *, startup_error: Exception | None = None, run_result: int = 0, fatal: str | None = None) -> None:
        self.startup_error = startup_error
        self.run_result = run_result
        self.fatal = fatal
        self.log: list[str] = []
        self.shutdown_timeout = 12.0

    def startup(self) -> None:
        self.log.append("startup")
        if self.startup_error is not None:
            raise self.startup_error

    def run(self, stop: threading.Event) -> int:
        self.log.append("run")
        return self.run_result

    def shutdown(self, timeout: float, progress=None):
        self.log.append(f"shutdown {timeout}")
        if progress:
            progress("x")


def run(core: FakeCore | None = None, *, harden=None, check=None, hosted: bool = True, paths_error: Exception | None = None):
    states: list[tuple[str, int]] = []
    errors: list[tuple[int, str]] = []
    order: list[str] = []
    core = core or FakeCore()

    def paths_fn():
        order.append("paths")
        if paths_error:
            raise paths_error
        return paths_for("C:\\x")

    def factory(paths):
        order.append("core")
        return core

    def default_check(paths, *, hosted_by_scm):
        order.append(f"check scm={hosted_by_scm}")

    code = svc.run_service(
        threading.Event(),
        hosted_by_scm=hosted,
        report=lambda s, h: states.append((s, h)),
        paths_fn=paths_fn,
        core_factory=factory,
        harden=harden or (lambda: order.append("harden")),
        check_runtime=check or default_check,
        on_error=lambda c, m: errors.append((c, m)),
    )
    return code, states, errors, order, core


def test_secuencia_normal_endurece_comprueba_arranca_ejecuta_y_para() -> None:
    code, states, errors, order, core = run()
    assert code == 0 and not errors
    assert order == ["harden", "paths", "check scm=True", "core"]  # endurecer ANTES de cualquier otra cosa
    assert core.log == ["startup", "run", "shutdown 12.0"]
    assert [s for s, _ in states] == ["start_pending", "running", "stop_pending", "stop_pending"]
    assert states[0][1] == svc.START_WAIT_HINT_MS and states[2][1] == 17_000  # waitHint = plazo + 5 s


def test_entorno_no_confiable_no_llega_a_crear_el_nucleo() -> None:
    def check(paths, *, hosted_by_scm):
        raise UntrustedRuntimeError("sys.path: fuera")

    code, states, errors, order, core = run(check=check)
    assert code == svc.EXIT_UNTRUSTED and "core" not in order and core.log == []
    assert errors and errors[0][0] == svc.EXIT_UNTRUSTED and "confiable" in errors[0][1]
    assert [s for s, _ in states] == ["start_pending"]


def test_fallo_al_endurecer_termina_con_codigo_de_entorno() -> None:
    def harden():
        raise HardeningError("sin DLL")

    code, _, errors, order, _ = run(harden=harden)
    assert code == svc.EXIT_UNTRUSTED and order == []


@pytest.mark.parametrize(
    "error,expected",
    [
        (InsecurePathError("x"), svc.EXIT_INSECURE_PATH),
        (ConfigError("x"), svc.EXIT_CONFIG),
        (StorageError("x"), svc.EXIT_STORAGE),
        (RuntimeError("x"), svc.EXIT_STARTUP),
    ],
)
def test_fallos_de_arranque_tienen_codigo_especifico_y_paran_el_nucleo(error: Exception, expected: int) -> None:
    code, states, errors, _, core = run(FakeCore(startup_error=error))
    assert code == expected and errors[0][0] == expected
    assert "shutdown 12.0" in core.log  # se limpia lo que se hubiera abierto
    assert "running" not in [s for s, _ in states]


def test_el_mensaje_de_error_no_incluye_datos_del_error_original() -> None:
    secreto = "C:\\Users\\victima\\clave-secreta"
    _, _, errors, _, _ = run(FakeCore(startup_error=InsecurePathError(secreto)))
    _, _, errors2, _, _ = run(FakeCore(startup_error=RuntimeError(secreto)))
    assert secreto not in errors[0][1] and secreto not in errors2[0][1]


def test_escritor_detenido_termina_con_codigo_de_almacenamiento() -> None:
    code, _, errors, _, core = run(FakeCore(run_result=1, fatal="almacenamiento detenido"))
    assert code == svc.EXIT_STORAGE and errors[0][0] == svc.EXIT_STORAGE and core.log[-1] == "shutdown 12.0"


def test_fallo_de_ejecucion_generico() -> None:
    code, _, _, _, _ = run(FakeCore(run_result=1, fatal=None))
    assert code == svc.EXIT_RUNTIME


def test_depuracion_no_es_servicio_del_scm() -> None:
    _, _, _, order, _ = run(hosted=False)
    assert "check scm=False" in order


def test_error_de_rutas_se_trata_como_fallo_de_arranque() -> None:
    code, _, errors, _, _ = run(paths_error=OSError("x"))
    assert code == svc.EXIT_STARTUP and errors


def test_clase_del_servicio_tiene_los_nombres_acordados() -> None:
    cls = svc.TangieService
    assert cls._svc_name_ == "TangieService" and cls._svc_display_name_ == "Tangie EDR"
    assert "Tangie" in cls._svc_description_ and "eventos" in cls._svc_description_
    for name in ("SvcDoRun", "SvcStop", "SvcShutdown", "SvcRun"):
        assert name in cls.__dict__  # sobrescritos por Tangie
    assert svc.SERVICE_NAME == spec.SERVICE_NAME


def test_el_servicio_real_usa_el_nucleo_real_por_defecto() -> None:
    import inspect

    assert inspect.signature(svc.run_service).parameters["core_factory"].default is ServiceCore


# ------------------------------------------------------------------ install_spec
def test_ruta_del_binario_entrecomillada() -> None:
    assert spec.DEFAULT_BINARY_PATH == '"C:\\Program Files\\Tangie-EDR\\TangieService.exe"'
    assert spec.binary_path("C:\\Program Files\\Tangie-EDR") == spec.DEFAULT_BINARY_PATH
    assert spec.binary_path("C:\\Program Files\\Tangie-EDR\\") == spec.DEFAULT_BINARY_PATH
    for bad in ("", 'C:\\a"b', "C:\\a\x00"):
        with pytest.raises(ValueError):
            spec.binary_path(bad)


def test_configuracion_recomendada() -> None:
    assert spec.SERVICE_NAME == "TangieService" and spec.DISPLAY_NAME == "Tangie EDR"
    assert spec.SERVICE_AUTO_START == 2 and spec.DELAYED_AUTO_START is False
    assert spec.ACCOUNT == "LocalSystem" and spec.SERVICE_WIN32_OWN_PROCESS == 0x10
    assert spec.FAILURE_ACTIONS == ((1, 5000), (1, 30000), (1, 120000))
    assert spec.FAILURE_RESET_PERIOD_SECONDS == 86400 and spec.FAILURE_ACTIONS_ON_NON_CRASH_FAILURES is True
    assert spec.SERVICE_SID_TYPE_UNRESTRICTED == 1


def test_las_constantes_de_win32_coinciden_con_pywin32() -> None:
    import win32service

    assert spec.SERVICE_AUTO_START == win32service.SERVICE_AUTO_START
    assert spec.SERVICE_WIN32_OWN_PROCESS == win32service.SERVICE_WIN32_OWN_PROCESS
    assert spec.SERVICE_SID_TYPE_UNRESTRICTED == win32service.SERVICE_SID_TYPE_UNRESTRICTED
    assert spec.SC_ACTION_RESTART == win32service.SC_ACTION_RESTART
    assert spec.SERVICE_ERROR_NORMAL == win32service.SERVICE_ERROR_NORMAL


def test_privilegios_requeridos_justificados_y_sin_solapes() -> None:
    names = [n for n, _ in spec.REQUIRED_PRIVILEGES]
    assert names == ["SeChangeNotifyPrivilege", "SeBackupPrivilege"]  # SEC-11: sin SeSecurityPrivilege
    assert [n for n, _ in spec.CONDITIONAL_PRIVILEGES] == ["SeSecurityPrivilege"]
    assert "solo si la prueba de H4 lo exige" in spec.CONDITIONAL_PRIVILEGES[0][1]
    assert all(
        len(why) > 30
        for _, why in spec.REQUIRED_PRIVILEGES + spec.EXCLUDED_PRIVILEGES + spec.CONDITIONAL_PRIVILEGES
    )
    excluded = {n for n, _ in spec.EXCLUDED_PRIVILEGES}
    assert "SeAuditPrivilege" in excluded and not excluded & set(names)
    assert len(set(names)) == len(names) and "SeImpersonatePrivilege" in spec.H1H_CANDIDATE_PRIVILEGES


def test_el_sddl_del_servicio_es_valido_y_concede_lo_previsto() -> None:
    assert spec.SERVICE_DACL_SDDL == (
        "D:(A;;CCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLORC;;;AU)"
    )
    assert spec.SERVICE_SACL_SDDL == "S:(AU;SAFA;DCWDWOSDWP;;;WD)"
    assert spec.SERVICE_SDDL == spec.SERVICE_DACL_SDDL + spec.SERVICE_SACL_SDDL
    sd = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
        spec.SERVICE_SDDL, win32security.SDDL_REVISION_1
    )
    dacl = sd.GetSecurityDescriptorDacl()
    assert dacl.GetAceCount() == 3
    import win32service as ws

    masks = {}
    for i in range(3):
        (_, _), mask, sid = dacl.GetAce(i)
        masks[win32security.ConvertSidToStringSid(sid)] = mask
    assert set(masks) == {"S-1-5-18", "S-1-5-32-544", "S-1-5-11"}
    admins = masks["S-1-5-32-544"]
    assert masks["S-1-5-18"] == admins
    assert not admins & ws.SERVICE_CHANGE_CONFIG  # ni ellos cambian la configuración sin WRITE_DAC
    assert admins & ws.SERVICE_START and admins & ws.SERVICE_STOP
    users = masks["S-1-5-11"]
    assert users & ws.SERVICE_QUERY_STATUS and users & ws.SERVICE_QUERY_CONFIG
    assert not users & (ws.SERVICE_START | ws.SERVICE_STOP | ws.SERVICE_CHANGE_CONFIG | 0x10000)
    assert not users & ws.SERVICE_USER_DEFINED_CONTROL  # SEC-11: sin "CR" para usuarios autenticados
    assert admins & ws.SERVICE_USER_DEFINED_CONTROL
    sacl = sd.GetSecurityDescriptorSacl()
    assert sacl is not None and sacl.GetAceCount() == 1  # SEC-11: SACL de auditoría


def test_sec11_preapagado_como_dato_para_h4() -> None:
    assert spec.SERVICE_ACCEPT_PRESHUTDOWN == 0x100
    import win32service as ws

    assert spec.SERVICE_ACCEPT_PRESHUTDOWN == ws.SERVICE_ACCEPT_PRESHUTDOWN
    assert spec.PRESHUTDOWN_TIMEOUT_MS == 25_000  # 20 s de la configuración por defecto + 5 s
    assert spec.preshutdown_timeout_ms(120) == 125_000
    assert TangieConfig().service.shutdown_timeout_seconds + 5 <= spec.PRESHUTDOWN_TIMEOUT_MS // 1000
    for bad in (4, 121, "20", True):
        with pytest.raises(ValueError):
            spec.preshutdown_timeout_ms(bad)  # type: ignore[arg-type]


# --- SEC-05: el servicio sale del proceso con el código específico
def test_sec05_un_fallo_informa_failed_cierra_el_registro_y_sale_con_el_codigo(monkeypatch: pytest.MonkeyPatch) -> None:
    order: list[str] = []
    monkeypatch.setattr(svc.logging, "shutdown", lambda: order.append("logging.shutdown"))
    states: list[tuple[str, int]] = []

    def report(state: str, hint: int) -> None:
        states.append((state, hint))
        order.append(state)

    code = svc.run_service(
        threading.Event(), hosted_by_scm=True, report=report,
        paths_fn=lambda: paths_for("C:\\x"), core_factory=lambda p: FakeCore(startup_error=ConfigError("x")),
        harden=lambda: None, check_runtime=lambda p, **k: None,
        exit_fn=lambda c: order.append(f"exit {c}"),
    )  # fmt: skip
    assert code == svc.EXIT_CONFIG
    assert ("failed", svc.EXIT_CONFIG) in states
    assert order[-3:] == ["failed", "logging.shutdown", f"exit {svc.EXIT_CONFIG}"]  # tras la parada ordenada


def test_sec05_sin_fallo_no_se_llama_a_exit(monkeypatch: pytest.MonkeyPatch) -> None:
    called: list[int] = []
    code = svc.run_service(
        threading.Event(), hosted_by_scm=True, paths_fn=lambda: paths_for("C:\\x"),
        core_factory=lambda p: FakeCore(), harden=lambda: None, check_runtime=lambda p, **k: None,
        exit_fn=called.append,
    )  # fmt: skip
    assert code == 0 and called == []


def test_sec05_el_servicio_real_usa_os_exit() -> None:
    import inspect

    src = inspect.getsource(svc.TangieService.SvcDoRun)
    assert "exit_fn=os._exit" in src


# ------------------------------------------------------------------------ CLI
def _cli(*args: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [sys.executable, "-I", str(LAUNCHER), *args],
        cwd=str(ROOT.parent),  # fuera del repositorio: no debe depender del directorio actual
        capture_output=True, stdin=subprocess.DEVNULL, timeout=90, check=False,
    )  # fmt: skip


def test_cli_ayuda_con_python_i() -> None:
    proc = _cli("--help")
    out = proc.stdout.decode("utf-8", "replace")
    assert proc.returncode == 0 and "status" in out and "debug" in out and "service_cli.py" in out
    assert "install" not in out.lower().replace("instalaci", "")  # sin comandos de instalación en H1g


def test_cli_debug_help_no_ejecuta_nada() -> None:
    proc = _cli("debug", "--help")
    out = proc.stdout.decode("utf-8", "replace")
    assert proc.returncode == 0 and "usage" in out.lower() and "Traceback" not in proc.stderr.decode("utf-8", "replace")


def test_cli_status_real_sin_elevar_es_de_solo_lectura() -> None:
    proc = _cli("status")
    out = proc.stdout.decode("utf-8", "replace") + proc.stderr.decode("utf-8", "replace")
    assert "Traceback" not in out and "ModuleNotFoundError" not in out, out
    assert "TangieService" in out and "Colectores activos" in out, out
    assert proc.returncode in (0, 1)  # 1 = sin elevar / algo no legible; nunca 2 ni un fallo del intérprete


def test_cli_exige_un_comando() -> None:
    assert _cli().returncode == 2
    assert _cli("install").returncode == 2  # no existe: es cosa de H4
    assert _cli("remove").returncode == 2
