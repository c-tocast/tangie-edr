"""Verificación del binario de Sysmon: hash, firma Authenticode, versión y directorio.

``verify_sysmon`` usa ``win32util.verify_file`` (un solo handle para SHA-256 y firma, sin
seguir enlaces, solo discos fijos locales). Reglas de decisión:

* ``allowed_sha256`` no vacío -> el SHA-256 debe estar en la lista;
* ``require_microsoft_signature`` -> la firma debe ser válida, de la raíz de Microsoft y de un
  firmante de ``SYSMON_SIGNER_SUBJECTS`` ("Microsoft Corporation" o "Microsoft Windows Publisher",
  el que usa Sysmon 15.x); ``is_trusted_microsoft_binary(result, allowed_subjects)``;
* identidad: los recursos VS_VERSIONINFO deben decir "Sysinternals Sysmon" (``ProductName``) y
  "Sysinternals" (``CompanyName``); ``OriginalFilename``, si existe, sysmon/sysmon64/sysmon64a.exe
  (Sysmon 15.22 no lo trae). Es una vinculación de identidad, no una garantía criptográfica;
* el controlador (``SysmonDrv``) también debe estar firmado por Microsoft (WHQL);
* ``allowed_sha256`` vacío -> solo cuenta la firma y el veredicto lleva la advertencia
  "hash de Sysmon no fijado en la configuración" (no es manipulación: es degradación);
* el directorio que contiene el binario debe poder escribirse solo por administradores
  (``acl.verify_secure_chain`` desde el directorio de Windows);
* la versión del archivo (VS_FIXEDFILEINFO) debe ser al menos ``MIN_SYSMON_VERSION``.

Cualquier fallo al verificar (archivo ausente, enlace, error de E/S) se trata como NO
confiable: fallar cerrado.

Nota: la versión se lee por ruta tras verificar el handle; un intercambio del archivo en
ese intervalo solo podría falsear el número de versión, no el hash ni la firma.
"""

from __future__ import annotations

import logging
import ntpath
from dataclasses import dataclass
from typing import Any, Callable, Final

import pywintypes
import win32api

from tangie.common import acl, win32util, winpaths
from tangie.common.config import SysmonConfig
from tangie.sysmon import MIN_SYSMON_VERSION
from tangie.sysmon.locate import SysmonInstall

log = logging.getLogger("tangie.sysmon.verify")

Version = tuple[int, int, int, int]

REASON_HASH: Final = "hash de Sysmon no permitido por la configuración"
REASON_SIGNATURE: Final = "firma de Sysmon no válida o no emitida por Microsoft"
REASON_TOO_OLD: Final = "versión de Sysmon demasiado antigua"
REASON_VERSION_UNREADABLE: Final = "no se pudo leer la versión de Sysmon"
REASON_DIRECTORY: Final = "directorio de Sysmon con permisos inseguros"
REASON_UNVERIFIABLE: Final = "no se pudo verificar el binario de Sysmon"
REASON_FINAL_PATH: Final = "la ruta final del binario de Sysmon no coincide con el ImagePath"
REASON_IDENTITY: Final = "el binario no es Sysinternals Sysmon"
REASON_DRIVER: Final = "controlador de Sysmon no verificado"
WARNING_UNPINNED: Final = "hash de Sysmon no fijado en la configuración"
_MAX_DETAIL: Final = 160
MAX_DRIVER_BYTES: Final = 64 * 1024 * 1024

# Firmantes (hoja) aceptados bajo la raíz de Microsoft. Sysmon 15.22: "Microsoft Windows Publisher";
# su controlador (WHQL): "Microsoft Windows Hardware Compatibility Publisher".
SYSMON_SIGNER_SUBJECTS: Final = frozenset({"Microsoft Corporation", "Microsoft Windows Publisher"})
DRIVER_SIGNER_SUBJECTS: Final = frozenset(
    {
        "Microsoft Corporation",
        "Microsoft Windows Publisher",
        "Microsoft Windows Hardware Compatibility Publisher",
    }
)
# VS_VERSIONINFO de Sysmon64.exe 15.22 (leído de esta máquina): ProductName "Sysinternals Sysmon",
# CompanyName "Sysinternals - www.sysinternals.com"; no trae OriginalFilename (si lo trae, debe ser uno de estos).
_ORIGINAL_NAMES: Final = frozenset({"sysmon.exe", "sysmon64.exe", "sysmon64a.exe"})
# VS_VERSIONINFO de C:\Windows\SysmonDrv.sys 15.22: ProductName "Sysinternals Sysmon", CompanyName
# "Sysinternals - www.sysinternals.com", OriginalFilename "Sysmondrv.sys", FileVersion 15.22.
_DRIVER_ORIGINAL_NAMES: Final = frozenset({"sysmondrv.sys"})
REASON_DRIVER_IDENTITY: Final = "el controlador no es el de Sysinternals Sysmon"


@dataclass(frozen=True)
class SysmonVerdict:
    """Resultado de verificar el binario de Sysmon (inmutable)."""

    trusted: bool
    reasons: tuple[str, ...]  # motivos de desconfianza (vacío si ``trusted``)
    warnings: tuple[str, ...]  # degradaciones que no son manipulación
    path: str
    sha256: str | None = None
    version: Version | None = None
    signer: str | None = None
    signature_valid: bool = False
    driver_sha256: str | None = None
    driver_signer: str | None = None


def read_version_strings(path: str) -> dict[str, str]:
    """``OriginalFilename``, ``ProductName`` y ``CompanyName`` del VS_VERSIONINFO (vacío si faltan)."""
    translations = win32api.GetFileVersionInfo(path, "\\VarFileInfo\\Translation")
    lang, codepage = translations[0]
    out: dict[str, str] = {}
    for key in ("OriginalFilename", "ProductName", "CompanyName"):
        try:
            value = win32api.GetFileVersionInfo(path, f"\\StringFileInfo\\{lang:04x}{codepage:04x}\\{key}")
        except pywintypes.error:
            value = None
        out[key] = value if isinstance(value, str) else ""
    return out


def identity_ok(strings: dict[str, str], original_names: frozenset[str] | None = None) -> bool:
    """¿Los recursos de versión identifican a Sysinternals Sysmon (o a su controlador)?"""
    names = _ORIGINAL_NAMES if original_names is None else original_names
    if strings.get("ProductName", "").strip().casefold() != "sysinternals sysmon":
        return False
    if "sysinternals" not in strings.get("CompanyName", "").casefold():
        return False
    original = strings.get("OriginalFilename", "").strip().casefold()
    return original == "" or original in names


def read_file_version(path: str) -> Version:
    """Versión (VS_FIXEDFILEINFO) de un archivo. Lanza ``pywintypes.error`` / ``ValueError``."""
    info = win32api.GetFileVersionInfo(path, "\\")
    ms, ls = int(info["FileVersionMS"]), int(info["FileVersionLS"])
    return (ms >> 16, ms & 0xFFFF, ls >> 16, ls & 0xFFFF)


def format_version(version: Version | None) -> str:
    return "desconocida" if version is None else ".".join(str(p) for p in version)


def _short(exc: BaseException) -> str:
    text = str(exc).replace("\r", " ").replace("\n", " ")
    return text[:_MAX_DETAIL]


def _strip_extended(path: str) -> str:
    return path[4:] if path.startswith("\\\\?\\") else path


def _verify_driver(
    install: SysmonInstall,
    config: SysmonConfig,
    verify_file: Callable[..., Any],
    reasons: list[str],
    strings_reader: Callable[[str], dict[str, str]],
    version_reader: Callable[[str], Version],
    min_version: Version,
) -> tuple[str | None, str | None]:
    """Verifica el controlador: firma Microsoft (WHQL) e identidad por VS_VERSIONINFO.

    La firma "Hardware Compatibility Publisher" la tiene el controlador de cualquier fabricante,
    así que por sí sola no basta: además debe ser el controlador de Sysinternals Sysmon (producto,
    empresa, nombre original) y su versión no puede ser menor que la mínima.
    Devuelve (sha256, firmante).
    """
    if not install.driver_present:
        return None, None
    if install.driver_path is None:
        detail = install.driver_path_error or "ruta no resuelta"
        reasons.append(f"{REASON_DRIVER}: {detail}")
        return None, None
    try:
        verified = verify_file(
            install.driver_path, check_revocation=config.check_revocation, max_bytes=MAX_DRIVER_BYTES
        )
    except (OSError, ValueError) as exc:
        reasons.append(f"{REASON_DRIVER}: {_short(exc)}")
        return None, None
    auth = verified.authenticode
    if config.require_microsoft_signature and not win32util.is_trusted_microsoft_binary(
        auth, DRIVER_SIGNER_SUBJECTS
    ):
        reasons.append(f"{REASON_DRIVER}: firma no válida o no emitida por Microsoft (estado 0x{int(auth.status):08X})")
    try:
        strings = strings_reader(install.driver_path)
    except (pywintypes.error, ValueError, KeyError, TypeError, IndexError, OSError):
        strings = {}
    if not identity_ok(strings, _DRIVER_ORIGINAL_NAMES):
        reasons.append(f"{REASON_DRIVER}: {REASON_DRIVER_IDENTITY}")
    try:
        version = version_reader(install.driver_path)
    except (pywintypes.error, ValueError, KeyError, TypeError, OSError):
        reasons.append(f"{REASON_DRIVER}: no se pudo leer la versión")
    else:
        if version < min_version:
            reasons.append(f"{REASON_DRIVER}: versión demasiado antigua ({format_version(version)})")
    return verified.sha256, auth.signer_subject


def verify_sysmon(
    install: SysmonInstall,
    config: SysmonConfig,
    *,
    windir: Callable[[], str] = winpaths.windows_dir,
    verify_file: Callable[..., Any] = win32util.verify_file,
    chain: Callable[[str, str], None] = acl.verify_secure_chain,
    version_reader: Callable[[str], Version] = read_file_version,
    strings_reader: Callable[[str], dict[str, str]] = read_version_strings,
    min_version: Version = MIN_SYSMON_VERSION,
) -> SysmonVerdict:
    """Decide si el binario de Sysmon de ``install`` (y su controlador) es de confianza."""
    path = install.binary_path
    reasons: list[str] = []
    warnings: list[str] = []
    sha256: str | None = None
    signer: str | None = None
    sig_valid = False

    try:
        verified = verify_file(path, check_revocation=config.check_revocation)
    except (OSError, ValueError) as exc:
        reasons.append(f"{REASON_UNVERIFIABLE}: {_short(exc)}")
        verified = None
    if verified is not None:
        sha256 = verified.sha256
        auth = verified.authenticode
        sig_valid = bool(auth.valid)
        signer = auth.signer_subject
        if config.allowed_sha256:
            if sha256.upper() not in config.allowed_sha256:
                reasons.append(REASON_HASH)
        else:
            warnings.append(WARNING_UNPINNED)
        if config.require_microsoft_signature and not win32util.is_trusted_microsoft_binary(
            auth, SYSMON_SIGNER_SUBJECTS
        ):
            reasons.append(f"{REASON_SIGNATURE} (estado 0x{int(auth.status):08X})")
        final = _strip_extended(str(verified.final_path))
        if ntpath.normcase(ntpath.normpath(final)) != ntpath.normcase(ntpath.normpath(path)):
            reasons.append(REASON_FINAL_PATH)

    root = windir()
    directories = [ntpath.dirname(path)]
    if install.driver_path is not None:
        directories.append(ntpath.dirname(install.driver_path))
    for directory in dict.fromkeys(directories):
        try:
            chain(directory, root)
        except (acl.InsecurePathError, OSError) as exc:
            reasons.append(f"{REASON_DIRECTORY}: {_short(exc)}")

    version: Version | None = None
    try:
        version = version_reader(path)
    except (pywintypes.error, ValueError, KeyError, TypeError, OSError):
        reasons.append(REASON_VERSION_UNREADABLE)
    else:
        if version < min_version:
            reasons.append(f"{REASON_TOO_OLD} ({format_version(version)} < {format_version(min_version)})")

    try:
        strings = strings_reader(path)
    except (pywintypes.error, ValueError, KeyError, TypeError, IndexError, OSError):
        strings = {}
    if not identity_ok(strings):
        reasons.append(REASON_IDENTITY)

    driver_sha, driver_signer = _verify_driver(
        install, config, verify_file, reasons, strings_reader, version_reader, min_version
    )

    return SysmonVerdict(
        trusted=not reasons,
        reasons=tuple(reasons),
        warnings=tuple(warnings),
        path=path,
        sha256=sha256,
        version=version,
        signer=signer,
        signature_valid=sig_valid,
        driver_sha256=driver_sha,
        driver_signer=driver_signer,
    )
