"""Configuración recomendada del servicio para el instalador (H4). Solo datos: no instala nada.

H1g NO registra, inicia ni modifica ningún servicio. Este módulo fija, en un solo sitio y con la
justificación de cada decisión, lo que el instalador de H4 debe aplicar (``CreateService`` /
``ChangeServiceConfig2``).
"""

from __future__ import annotations

from typing import Final

SERVICE_NAME: Final = "TangieService"
DISPLAY_NAME: Final = "Tangie EDR"
EXECUTABLE_NAME: Final = "TangieService.exe"
INSTALL_DIR_NAME: Final = "Tangie-EDR"

# Ruta del binario ENTRECOMILLADA (evita la ruta sin comillas con espacios, una elevación clásica).
# Debe estar bajo Program Files: solo SYSTEM, Administradores y TrustedInstaller pueden escribir allí.
DEFAULT_BINARY_PATH: Final = r'"C:\Program Files\Tangie-EDR\TangieService.exe"'


def binary_path(install_dir: str) -> str:
    """``"<install_dir>\\TangieService.exe"`` entrecomillado (sin argumentos: así lo lanza el SCM)."""
    if not install_dir or '"' in install_dir or "\x00" in install_dir:
        raise ValueError("install_dir no válido.")
    return f'"{install_dir.rstrip(chr(92))}\\{EXECUTABLE_NAME}"'


# Inicio automático (no retrasado): la telemetría debe empezar lo antes posible tras el arranque; un
# inicio retrasado deja un hueco que un atacante podría aprovechar. Constantes de Win32.
SERVICE_WIN32_OWN_PROCESS: Final = 0x10
SERVICE_AUTO_START: Final = 0x2
SERVICE_ERROR_NORMAL: Final = 0x1
DELAYED_AUTO_START: Final = False

# Cuenta: LocalSystem (necesita leer Seguridad, claves y archivos de todos los usuarios y escribir en
# ProgramData con ACL propia). El servicio nunca ejecuta código de directorios escribibles por usuarios.
ACCOUNT: Final = "LocalSystem"

# Acciones de recuperación: reiniciar tras 5 s, 30 s y 120 s; el contador se reinicia al día. Con
# ``FailureActionsOnNonCrashFailures`` también se aplican cuando el servicio termina con un código de
# salida distinto de cero (p. ej. el escritor de almacenamiento se detuvo), no solo si el proceso muere.
SC_ACTION_RESTART: Final = 1
FAILURE_ACTIONS: Final[tuple[tuple[int, int], ...]] = (
    (SC_ACTION_RESTART, 5_000),
    (SC_ACTION_RESTART, 30_000),
    (SC_ACTION_RESTART, 120_000),
)
FAILURE_RESET_PERIOD_SECONDS: Final = 86_400
FAILURE_ACTIONS_ON_NON_CRASH_FAILURES: Final = True

# Privilegios que conserva el servicio (``SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO``): el SCM retira
# del token del proceso todos los demás de LocalSystem.
REQUIRED_PRIVILEGES: Final[tuple[tuple[str, str], ...]] = (
    ("SeChangeNotifyPrivilege", "Recorrido de rutas sin comprobar cada directorio intermedio (casi toda E/S de archivos)."),
    (
        "SeBackupPrivilege",
        "Leer claves de registro y archivos de inicio que un usuario ha ocultado a SYSTEM (persistencia). "
        "No se activa en el proceso: el colector de persistencia lo activa solo en sus hilos "
        "(ImpersonateSelf) y solo con REG_OPTION_BACKUP_RESTORE / FILE_OPEN_FOR_BACKUP_INTENT.",
    ),
)

# Privilegios que NO se piden hasta que una prueba de H4 demuestre que hacen falta (SEC-11): leer el
# canal Security lo permite la ACL del canal a SYSTEM; añadir solo si la prueba de H4 lo exige.
CONDITIONAL_PRIVILEGES: Final[tuple[tuple[str, str], ...]] = (
    (
        "SeSecurityPrivilege",
        "Leer el canal Security y su descriptor con la API de eventos: añadir solo si la prueba de H4 lo exige.",
    ),
)

# Privilegios descartados a propósito (el SCM los retira del token):
EXCLUDED_PRIVILEGES: Final[tuple[tuple[str, str], ...]] = (
    ("SeAuditPrivilege", "Solo sirve para GENERAR entradas de auditoría; Tangie solo las lee."),
    ("SeDebugPrivilege", "No se abren procesos ajenos con acceso de depuración: basta PROCESS_QUERY_LIMITED_INFORMATION."),
    ("SeTcbPrivilege", "Actuar como parte del sistema operativo no es necesario."),
    ("SeLoadDriverPrivilege", "Tangie no carga controladores (Sysmon los instala el administrador)."),
    ("SeRestorePrivilege", "El servicio nunca restaura ni escribe fuera de sus directorios."),
)

# Privilegios a decidir en H1h (IPC por tubería con nombre): ImpersonateNamedPipeClient exige
# SeImpersonatePrivilege si se quiere un token de suplantación; con nivel de identificación basta
# GetNamedPipeClientProcessId + token en nivel Identification. No se incluye hasta decidirlo.
H1H_CANDIDATE_PRIVILEGES: Final[tuple[str, ...]] = ("SeImpersonatePrivilege",)

# SID de servicio SIN restringir (SERVICE_SID_TYPE_UNRESTRICTED = 1): permite conceder permisos
# explícitos a NT SERVICE\TangieService en las ACL sin cambiar el token (el restringido rompería la
# lectura de registro y archivos de terceros).
SERVICE_SID_TYPE_UNRESTRICTED: Final = 1

# DACL del servicio (SDDL). Derechos: CC consultar configuración, LC consultar estado, SW enumerar
# dependientes, RP iniciar, WP detener, DT pausar/reanudar, LO interrogar, CR control definido por el
# usuario, SD borrar, RC leer permisos, WD cambiar permisos, WO cambiar propietario.
# * SYSTEM y Administradores: todo lo anterior SALVO "DC" (cambiar la configuración): para cambiarla
#   hay que usar WRITE_DAC explícitamente (queda constancia) y para desinstalar basta SD.
# * Usuarios autenticados: solo consultar (configuración, estado, dependientes, interrogar) y leer los
#   permisos; no pueden iniciar, detener ni modificar el servicio.
# SEC-11: Usuarios autenticados SIN "CR" (control definido por el usuario).
SERVICE_DACL_SDDL: Final = (
    "D:(A;;CCLCSWRPWPDTLOCRSDRCWDWO;;;SY)"
    "(A;;CCLCSWRPWPDTLOCRSDRCWDWO;;;BA)"
    "(A;;CCLCSWLORC;;;AU)"
)
# SACL de auditoría: registra los intentos fallidos (SAFA) de cambiar permisos, propietario, borrar o
# escribir propiedades del servicio por cualquiera (WD = todos).
SERVICE_SACL_SDDL: Final = "S:(AU;SAFA;DCWDWOSDWP;;;WD)"
SERVICE_SDDL: Final = SERVICE_DACL_SDDL + SERVICE_SACL_SDDL

# Preapagado (``SERVICE_ACCEPT_PRESHUTDOWN``): el SCM avisa al servicio ANTES de apagar el equipo y
# espera hasta ``SERVICE_PRESHUTDOWN_INFO.dwPreshutdownTimeout`` ms, para vaciar el almacenamiento. Debe
# ser >= ``service.shutdown_timeout_seconds`` (20 por defecto, máximo 120) + 5 s de margen.
SERVICE_ACCEPT_PRESHUTDOWN: Final = 0x100
DEFAULT_SHUTDOWN_TIMEOUT_SECONDS: Final = 20


def preshutdown_timeout_ms(shutdown_timeout_seconds: int = DEFAULT_SHUTDOWN_TIMEOUT_SECONDS) -> int:
    """Tiempo de preapagado (ms) para un ``service.shutdown_timeout_seconds`` dado (+ 5 s de margen)."""
    if type(shutdown_timeout_seconds) is not int or not 5 <= shutdown_timeout_seconds <= 120:
        raise ValueError("shutdown_timeout_seconds debe estar entre 5 y 120.")
    return (shutdown_timeout_seconds + 5) * 1000


PRESHUTDOWN_TIMEOUT_MS: Final = preshutdown_timeout_ms()
