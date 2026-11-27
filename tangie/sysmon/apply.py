"""Aplicación de la configuración de Sysmon (paso de administrador).

IMPORTANTE: este paso lo ejecuta el USUARIO o el instalador (H4), con privilegios, mediante
``python -I tools\\sysmon_cli.py apply``. El servicio de Tangie (LocalSystem) nunca aplica ni
modifica la configuración de Sysmon: solo la vigila (``collectors/tamper.py``). Nunca se
descarga nada.

Flujo de ``apply_config``:

1. exige elevación;
2. localiza Sysmon y lo verifica (``verify_sysmon``); si no es de confianza se rechaza;
3. obtiene el XML:
   * instalado (congelado): ``resources\\sysmon\\tangie-sysmon.xml`` leído por un handle
     verificado (``open_verified_read``) con ancla en Program Files;
   * desarrollo (no congelado): el árbol del repositorio NO es solo-administrador, así que se
     exigen ``--dev-source`` y ``--expect-sha256`` (el SHA-256 del XML que revisó; se recomienda
     ejecutar con ``python -I tools\\sysmon_cli.py``); se lee el XML, se comprueba el hash, se copia
     a ``data_dir\\sysmon\\tangie-sysmon.xml`` (directorio seguro) y se aplica desde esa copia.
     LÍMITE: ``-I`` solo ignora las variables de entorno PYTHON* y el directorio actual; NO protege
     lo que el proceso elevado ya carga y escribe el usuario: el repositorio (``tangie\\*.py``, el XML),
     los ``*.pth`` y paquetes de ``.venv\\Lib\\site-packages``, el ``.venv\\Scripts\\python.exe`` y la
     instalación de Python por usuario. Un programa que corra con la cuenta del usuario puede
     alterarlos y ejecutar código como administrador en cuanto se lance ``apply``. El
     ``--expect-sha256`` cubre el XML, no el código. En una instalación (H4) el código está en
     Program Files y este límite desaparece;
4. valida el XML (``configxml.parse_sysmon_xml``);
5. abre el binario de Sysmon con acceso de lectura y ``FILE_SHARE_READ`` (nadie puede
   escribirlo ni borrarlo mientras dura la ejecución), lo VUELVE a verificar y ejecuta
   ``<ruta verificada> -accepteula -c <xml>`` (``shell=False``, ``cwd`` = System32, entorno
   mínimo ``{SystemRoot}``, tiempo máximo de 60 s);
6. comprueba el código de salida y que Sysmon imprima "Configuration updated", lee la huella de ``Parameters\\Rules`` y escribe la línea
   base (``sysmon_baseline.json``). La línea base solo se escribe tras un éxito completo.
"""

from __future__ import annotations

import contextlib
import hashlib
import logging
import os
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, ContextManager, Final, Iterator

import pywintypes
import win32file

from tangie.common import acl, privileges, winpaths
from tangie.common.config import TangieConfig
from tangie.common.logging_setup import _escape_char
from tangie.common.paths import TangiePaths
from tangie.sysmon import CONFIG_RESOURCE_NAME
from tangie.sysmon.configstate import Baseline, read_rules_fingerprint, write_baseline
from tangie.sysmon.configxml import MAX_CONFIG_XML_BYTES, SysmonXmlError, parse_sysmon_xml
from tangie.sysmon.locate import LocateError, SysmonInstall, locate_sysmon
from tangie.sysmon.verify import SysmonVerdict, verify_sysmon

log = logging.getLogger("tangie.sysmon.apply")

RUN_TIMEOUT_SECONDS: Final = 60
CONFIG_UPDATED_MARKER_TEXT: Final = "Configuration updated"
CONFIG_UPDATED_MARKER: Final = CONFIG_UPDATED_MARKER_TEXT.casefold()
EULA_NOTICE: Final = (
    "Aviso: '-accepteula' acepta en su nombre el contrato de licencia de Sysinternals para Sysmon."
)
DEV_WARNING: Final = (
    "Aviso: el repositorio es escribible por su usuario (no por administradores). Ejecute con "
    "'python -I tools\\sysmon_cli.py' y verifique el SHA-256 del XML antes de aplicarlo. "
    "'-I' solo ignora variables de entorno y el directorio actual: NO protege el repositorio, los "
    "*.pth de site-packages del .venv, el python.exe del .venv ni la instalación de Python del "
    "usuario, todos escribibles por su cuenta. Un programa con su cuenta puede alterarlos; "
    "ejecute 'apply' solo desde un equipo y una sesión de confianza."
)
_OUTPUT_LIMIT: Final = 1500
_ATTR_REPARSE: Final = 0x400
_SHARE_READ: Final = 0x1


class ApplyError(Exception):
    """El paso de aplicación falló; el mensaje está en español y es seguro mostrarlo."""


@dataclass(frozen=True)
class ApplyResult:
    sysmon_path: str
    xml_path: str
    config_sha256: str
    fingerprint: str
    baseline_path: str
    output: str
    sysmon_sha256: str | None = None  # SHA-256 verificado del binario de Sysmon

    def pin_snippet(self) -> str | None:
        """Fragmento de configuración para fijar el hash de Sysmon (no se edita nada solo)."""
        return pin_snippet(self.sysmon_sha256)


def pin_snippet(sha256: str | None) -> str | None:
    if not sha256:
        return None
    return '"sysmon": {"allowed_sha256": ["' + sha256.upper() + '"]}'


def safe_text(text: str, limit: int = _OUTPUT_LIMIT) -> str:
    """Escapa caracteres de control/formato y acota la longitud (texto no fiable)."""
    return "".join(_escape_char(c) if c not in "\r\n\t" else " " for c in text[:limit])


def decode_output(raw: bytes | None) -> str:
    """Sysmon escribe en UTF-16LE cuando la salida es una tubería; si no, UTF-8/ANSI."""
    if not raw:
        return ""
    if b"\x00" in raw[:64]:
        return raw.decode("utf-16-le", "replace").lstrip("﻿")
    return raw.decode("utf-8", "replace")


@contextlib.contextmanager
def hold_share_read(path: str) -> Iterator[None]:
    """Mantiene abierto ``path`` con lectura y ``FILE_SHARE_READ`` (sin escritores ni borrado)."""
    try:
        handle = win32file.CreateFile(
            path,
            win32file.GENERIC_READ,
            _SHARE_READ,
            None,
            win32file.OPEN_EXISTING,
            win32file.FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    except pywintypes.error as exc:
        raise ApplyError(f"No se pudo bloquear el binario de Sysmon: {exc.strerror}") from exc
    try:
        yield
    finally:
        handle.Close()


def _is_under(path: str, root: str) -> bool:
    p, r = os.path.normcase(os.path.abspath(path)), os.path.normcase(os.path.abspath(root))
    try:
        return os.path.commonpath([p, r]) == r and p != r
    except ValueError:
        return False


def _read_dev_source(path: str) -> bytes:
    """Lee el XML del árbol de desarrollo (archivo regular, sin enlaces, con tope)."""
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise ApplyError(f"No se pudo leer {path}: {exc}") from exc
    if not stat.S_ISREG(st.st_mode) or getattr(st, "st_file_attributes", 0) & _ATTR_REPARSE:
        raise ApplyError("El XML de origen no es un archivo regular (o es un enlace).")
    if st.st_size > MAX_CONFIG_XML_BYTES:
        raise ApplyError("El XML de origen es demasiado grande.")
    try:
        with open(path, "rb") as fh:
            data = fh.read(MAX_CONFIG_XML_BYTES + 1)
    except OSError as exc:
        raise ApplyError(f"No se pudo leer {path}: {exc}") from exc
    if len(data) > MAX_CONFIG_XML_BYTES:
        raise ApplyError("El XML de origen es demasiado grande.")
    return data


def _read_verified(path: str, root: str, opener: Callable[[str, str], Any]) -> bytes:
    try:
        with opener(path, root) as fh:
            data = fh.read(MAX_CONFIG_XML_BYTES + 1)
    except (acl.InsecurePathError, OSError) as exc:
        raise ApplyError(f"El XML de configuración es inseguro o ilegible: {exc}") from exc
    if len(data) > MAX_CONFIG_XML_BYTES:
        raise ApplyError("El XML de configuración es demasiado grande.")
    return data


def _write_atomic(path: str, data: bytes) -> None:
    directory = os.path.dirname(path)
    try:
        fd, tmp = tempfile.mkstemp(dir=directory, prefix=".sysmon-xml-", suffix=".tmp")
    except OSError as exc:
        raise ApplyError(f"No se pudo crear el archivo temporal: {exc}") from exc
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except OSError as exc:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise ApplyError(f"No se pudo escribir {path}: {exc}") from exc


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().upper()


def _ensure_secure_dir(
    path: str,
    root: str,
    *,
    secure_directory: Callable[..., None],
    chain: Callable[[str, str], None],
) -> None:
    try:
        if not os.path.lexists(path):
            secure_directory(path, False, root=root)
        chain(path, root)
    except (acl.InsecurePathError, OSError) as exc:
        raise ApplyError(f"Directorio de datos inseguro o no disponible ({path}): {exc}") from exc


def apply_config(
    *,
    paths: TangiePaths,
    config: TangieConfig,
    dev_source: bool = False,
    expect_sha256: str | None = None,
    frozen: bool | None = None,
    is_elevated: Callable[[], bool] = privileges.is_elevated,
    locate: Callable[[], SysmonInstall | None] = locate_sysmon,
    verify: Callable[[SysmonInstall, Any], SysmonVerdict] = verify_sysmon,
    run: Callable[..., Any] = subprocess.run,
    fingerprint: Callable[[], str | None] = read_rules_fingerprint,
    save_baseline: Callable[..., str] = write_baseline,
    now: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    hold: Callable[[str], ContextManager[None]] = hold_share_read,
    opener: Callable[[str, str], Any] = acl.open_verified_read,
    secure_directory: Callable[..., None] = acl.secure_directory,
    chain: Callable[[str, str], None] = acl.verify_secure_chain,
    program_data: Callable[[], str] = winpaths.program_data_dir,
    program_files: Callable[[], str] = winpaths.program_files_dir,
    windir: Callable[[], str] = winpaths.windows_dir,
    system_dir: Callable[[], str] = winpaths.system_dir,
) -> ApplyResult:
    """Aplica la configuración empaquetada a Sysmon y registra la línea base (ver módulo)."""
    is_frozen = bool(getattr(sys, "frozen", False)) if frozen is None else frozen
    if not is_elevated():
        raise ApplyError("Se requieren privilegios de administrador (ejecute en un terminal elevado).")
    if expect_sha256 is not None and (
        len(expect_sha256) != 64 or any(c not in "0123456789abcdefABCDEF" for c in expect_sha256)
    ):
        raise ApplyError("--expect-sha256 debe ser un SHA-256 de 64 caracteres hexadecimales.")
    if is_frozen and dev_source:
        raise ApplyError("--dev-source solo es válido en modo desarrollo (no en una instalación).")
    if not is_frozen and not dev_source:
        raise ApplyError(
            "Modo desarrollo: el árbol del repositorio no es solo-administrador. "
            "Revise el XML y use --dev-source con --expect-sha256 para aplicarlo."
        )
    if not is_frozen and expect_sha256 is None:
        raise ApplyError(
            "Modo desarrollo: --expect-sha256 es obligatorio (SHA-256 del XML que revisó), porque "
            "el repositorio es escribible por el usuario."
        )

    # 1) Sysmon instalado y de confianza.
    try:
        install = locate()
    except LocateError as exc:
        raise ApplyError(f"No se pudo localizar Sysmon: {safe_text(str(exc))}") from exc
    if install is None:
        raise ApplyError("Sysmon no está instalado; instálelo antes de aplicar la configuración.")
    verdict = verify(install, config.sysmon)
    if not verdict.trusted:
        raise ApplyError(
            "El binario de Sysmon no es de confianza: " + "; ".join(safe_text(r, 300) for r in verdict.reasons)
        )

    # 2) XML de configuración.
    pd_root = program_data()
    resource = os.path.join(paths.resources_dir, "sysmon", CONFIG_RESOURCE_NAME)
    # Primero la raíz (ProgramData\Tangie-EDR) y luego data\: CreateDirectory no crea
    # directorios intermedios, y una raíz preexistente insegura debe rechazarse aquí.
    _ensure_secure_dir(paths.data_root, pd_root, secure_directory=secure_directory, chain=chain)
    _ensure_secure_dir(paths.data_dir, pd_root, secure_directory=secure_directory, chain=chain)
    xml_root = pd_root
    xml_path = resource
    if is_frozen:
        xml_root = program_files()
        if not _is_under(resource, xml_root):
            raise ApplyError("Los recursos de la instalación no están bajo Program Files; se rechaza.")
        data = _read_verified(resource, xml_root, opener)
    else:
        data = _read_dev_source(resource)
    config_sha = _sha(data)
    if expect_sha256 is not None and config_sha != expect_sha256.upper():
        raise ApplyError(f"El SHA-256 del XML ({config_sha}) no coincide con el esperado.")
    try:
        parse_sysmon_xml(data)
    except SysmonXmlError as exc:
        raise ApplyError(f"XML de configuración no válido: {exc}") from exc
    if not is_frozen:
        sysmon_dir = os.path.join(paths.data_dir, "sysmon")
        _ensure_secure_dir(sysmon_dir, pd_root, secure_directory=secure_directory, chain=chain)
        xml_path = os.path.join(sysmon_dir, CONFIG_RESOURCE_NAME)
        _write_atomic(xml_path, data)
        copied = _read_verified(xml_path, xml_root, opener)
        if _sha(copied) != config_sha:
            raise ApplyError("La copia del XML no coincide con el original.")

    # 3) Ejecutar con el binario bloqueado y re-verificado.
    sysmon_path = install.binary_path
    with hold(sysmon_path):
        again = verify(install, config.sysmon)
        if not again.trusted or again.sha256 != verdict.sha256:
            raise ApplyError("El binario de Sysmon cambió durante la verificación; se aborta.")
        args = [sysmon_path, "-accepteula", "-c", xml_path]
        try:
            proc = run(
                args,
                shell=False,
                cwd=system_dir(),
                env={"SystemRoot": windir()},
                timeout=RUN_TIMEOUT_SECONDS,
                capture_output=True,
                stdin=subprocess.DEVNULL,
                check=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except subprocess.TimeoutExpired as exc:
            raise ApplyError(f"Sysmon no terminó en {RUN_TIMEOUT_SECONDS} s.") from exc
        except OSError as exc:
            raise ApplyError(f"No se pudo ejecutar Sysmon: {safe_text(str(exc))}") from exc
    full_output = decode_output(getattr(proc, "stdout", b"")) + " " + decode_output(getattr(proc, "stderr", b""))
    output = safe_text(full_output)
    if proc.returncode != 0:
        raise ApplyError(f"Sysmon terminó con el código {proc.returncode}: {output}")
    if CONFIG_UPDATED_MARKER not in full_output.casefold():
        raise ApplyError(
            f"Sysmon no confirmó la actualización (falta '{CONFIG_UPDATED_MARKER_TEXT}' en su salida): {output}"
        )

    # 4) Huella y línea base (solo tras un éxito completo).
    if config_sha != _sha(_read_verified(xml_path, xml_root, opener)):
        raise ApplyError("El XML cambió mientras se aplicaba; no se registra la línea base.")
    try:
        fp = fingerprint()
    except OSError as exc:
        raise ApplyError(f"No se pudo leer la huella de la configuración activa: {exc}") from exc
    if fp is None:
        raise ApplyError("Tras aplicar, el valor Rules de Sysmon no existe; no se registra la línea base.")
    when = now().astimezone(timezone.utc).isoformat()
    try:
        baseline_file = save_baseline(paths.data_dir, pd_root, Baseline(fp, config_sha, when))
    except OSError as exc:
        raise ApplyError(f"No se pudo escribir la línea base: {exc}") from exc
    log.info("Configuración de Sysmon aplicada (xml %s, huella %s).", config_sha[:12], fp[:12])
    return ApplyResult(sysmon_path, xml_path, config_sha, fp, baseline_file, output, verdict.sha256)
