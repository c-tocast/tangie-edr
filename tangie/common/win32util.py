"""Utilidades Win32: hash SHA-256 por handle y verificación Authenticode.

* Las DLL se cargan con ``LOAD_LIBRARY_SEARCH_SYSTEM32`` (nunca por nombre
  desnudo) y todas las funciones declaran ``argtypes``/``restype``.
* La verificación Authenticode usa el MISMO handle (abierto sin seguir
  enlaces y sin permitir escritores concurrentes) que se entrega a
  ``WinVerifyTrust``.
* Solo se verifican firmas EMBEBIDAS: los archivos firmados únicamente por
  catálogo (la mayoría de binarios de Windows) devuelven
  ``TRUST_E_NOSIGNATURE`` y no se consideran válidos aquí.
"""

from __future__ import annotations

import ctypes
import functools
import hashlib
import logging
import os
import struct
from ctypes import wintypes
from dataclasses import dataclass
from typing import BinaryIO

import pywintypes
import win32file

from tangie.common.acl import open_verified_read
from tangie.common.paths import _RESERVED_NAMES
from tangie.common.winpaths import _GUID, load_system_dll

_log = logging.getLogger(__name__)

_CHUNK = 1024 * 1024
DEFAULT_MAX_HASH_BYTES = 256 * 1024 * 1024

# --- Constantes de WinVerifyTrust --------------------------------------------
TRUST_E_NOSIGNATURE = 0x800B0100
_WINTRUST_ACTION_GENERIC_VERIFY_V2 = "{00AAC56B-CD44-11d0-8CC2-00C04FC295EE}"
_WTD_UI_NONE = 2
_WTD_CHOICE_FILE = 1
_WTD_STATEACTION_VERIFY = 1
_WTD_STATEACTION_CLOSE = 2
_WTD_REVOKE_NONE = 0
_WTD_REVOKE_WHOLECHAIN = 1
_WTD_REVOCATION_CHECK_NONE = 0x00000010
_WTD_CACHE_ONLY_URL_RETRIEVAL = 0x00001000
_INVALID_HANDLE_VALUE = -1
_CERT_NAME_SIMPLE_DISPLAY_TYPE = 4
_MAX_CHAIN_LEN = 32
_MAX_CERT_STRIDE = 1024
_WTD_DISABLE_MD2_MD4 = 0x00002000
# SIP de imágenes PE; verificado en el registro (CryptSIPDllVerifyIndirectData):
_PE_IMAGE_SIP_GUID = "{C689AAB8-8E78-11D0-8C47-00C04FC295EE}"
_DRIVE_FIXED = 3
_FILE_TYPE_DISK = 1
_ATTR_DIRECTORY = 0x10
_ATTR_REPARSE_POINT = 0x400
_SECURITY_SQOS_PRESENT = 0x00100000
_SECURITY_IDENTIFICATION = 0x00010000

# Raíces de Microsoft para firma de código (huellas SHA-1 en mayúsculas),
# verificadas contra el almacén Root de la máquina:
#   Microsoft Root Certificate Authority 2010 y 2011.
MICROSOFT_ROOT_THUMBPRINTS_SHA1 = frozenset(
    {
        "3B1EFD3A66EA28B16697394703A72CA340A05BD5",
        "8F43288AD272F3103B6FB1428485EA3014C0BCFE",
    }
)
# Conjunto por defecto: solo la hoja "Microsoft Corporation". Quien verifica un binario que Microsoft
# firma con otra hoja (p. ej. Sysmon 15.x con "Microsoft Windows Publisher", o su controlador con
# "Microsoft Windows Hardware Compatibility Publisher") lo indica con ``allowed_subjects``.
_MICROSOFT_SIGNER_SUBJECTS = frozenset({"Microsoft Corporation"})


# --- Hash por handle ---------------------------------------------------------
def sha256_open_file(fileobj: BinaryIO, max_bytes: int = DEFAULT_MAX_HASH_BYTES) -> str:
    """SHA-256 (hex en mayúsculas) de un objeto de archivo ya abierto.

    Lee en bloques de 1 MiB; si se superan ``max_bytes`` lanza ``ValueError``.
    """
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0:
        raise ValueError("max_bytes debe ser un entero no negativo.")
    digest = hashlib.sha256()
    total = 0
    while True:
        chunk = fileobj.read(_CHUNK)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"El archivo excede el máximo permitido de {max_bytes} bytes.")
        digest.update(chunk)
    return digest.hexdigest().upper()


def sha256_handle_file(
    path: str, root: str, max_bytes: int = DEFAULT_MAX_HASH_BYTES
) -> str:
    """SHA-256 de ``path`` leyendo desde un handle verificado por ``open_verified_read``.

    Lanza ``InsecurePathError`` si la ruta/ACL no es confiable y ``ValueError``
    si el archivo supera ``max_bytes``.
    """
    with open_verified_read(path, root) as fh:
        return sha256_open_file(fh, max_bytes)


# --- Estructuras de WinVerifyTrust / crypt32 (64 bits: alineación natural) ----
class _WINTRUST_FILE_INFO(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("pcwszFilePath", wintypes.LPCWSTR),
        ("hFile", wintypes.HANDLE),
        ("pgKnownSubject", ctypes.POINTER(_GUID)),
    ]


class _WINTRUST_DATA(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("pPolicyCallbackData", ctypes.c_void_p),
        ("pSIPClientData", ctypes.c_void_p),
        ("dwUIChoice", wintypes.DWORD),
        ("fdwRevocationChecks", wintypes.DWORD),
        ("dwUnionChoice", wintypes.DWORD),
        ("pFile", ctypes.POINTER(_WINTRUST_FILE_INFO)),
        ("dwStateAction", wintypes.DWORD),
        ("hWVTStateData", wintypes.HANDLE),
        ("pwszURLReference", ctypes.c_void_p),
        ("dwProvFlags", wintypes.DWORD),
        ("dwUIContext", wintypes.DWORD),
        ("pSignatureSettings", ctypes.c_void_p),
    ]


class _CERT_CONTEXT(ctypes.Structure):
    _fields_ = [
        ("dwCertEncodingType", wintypes.DWORD),
        ("pbCertEncoded", ctypes.POINTER(ctypes.c_ubyte)),
        ("cbCertEncoded", wintypes.DWORD),
        ("pCertInfo", ctypes.c_void_p),
        ("hCertStore", ctypes.c_void_p),
    ]


class _CRYPT_PROVIDER_CERT(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("pCert", ctypes.POINTER(_CERT_CONTEXT)),
        ("fCommercial", wintypes.BOOL),
        ("fTrustedRoot", wintypes.BOOL),
        ("fSelfSigned", wintypes.BOOL),
        ("fTestCert", wintypes.BOOL),
        ("dwRevokedReason", wintypes.DWORD),
        ("dwConfidence", wintypes.DWORD),
        ("dwError", wintypes.DWORD),
        ("pTrustListContext", ctypes.c_void_p),
        ("fTrustListSignerCert", wintypes.BOOL),
        ("pCtlContext", ctypes.c_void_p),
        ("dwCtlError", wintypes.DWORD),
        ("fIsCyclic", wintypes.BOOL),
        ("pChainElement", ctypes.c_void_p),
    ]


class _CRYPT_PROVIDER_SGNR(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("sftVerifyAsOf", wintypes.FILETIME),
        ("csCertChain", wintypes.DWORD),
        ("pasCertChain", ctypes.POINTER(_CRYPT_PROVIDER_CERT)),
        ("dwSignerType", wintypes.DWORD),
        ("psSigner", ctypes.c_void_p),
        ("dwError", wintypes.DWORD),
        ("csCounterSigners", wintypes.DWORD),
        ("pasCounterSigners", ctypes.c_void_p),
        ("pChainContext", ctypes.c_void_p),
    ]


@dataclass(frozen=True)
class AuthenticodeResult:
    """Resultado de la verificación Authenticode de un archivo.

    ``status`` es el HRESULT de WinVerifyTrust como entero sin signo (0 = firma
    válida y de confianza). ``valid`` solo es verdadero con ``status == 0``.
    """

    valid: bool
    status: int
    signer_subject: str | None
    root_thumbprint_sha1: str | None
    is_microsoft_root: bool


def is_trusted_microsoft_binary(
    result: AuthenticodeResult, allowed_subjects: frozenset[str] | set[str] | None = None
) -> bool:
    """Firma válida, raíz Microsoft conocida y firmante dentro de ``allowed_subjects``.

    Por defecto solo 'Microsoft Corporation'.
    """
    subjects = _MICROSOFT_SIGNER_SUBJECTS if allowed_subjects is None else allowed_subjects
    return (
        result.valid
        and result.is_microsoft_root
        and result.signer_subject is not None
        and result.signer_subject in subjects
    )


_BS = chr(92)
_UNSAFE_PREFIXES = (_BS * 2, "//", _BS + "??" + _BS)
_NT_DISK_PREFIX = _BS + "Device" + _BS + "HarddiskVolume"
_FILE_READ_ATTRIBUTES = 0x80
_SHARE_ALL = 0x7  # lectura | escritura | borrado
_FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
_VOLUME_NAME_NT = 0x2


def _check_max_bytes(max_bytes: object) -> None:
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0:
        raise ValueError("max_bytes debe ser un entero no negativo.")


def _check_not_reserved(path: str) -> None:
    """Rechaza nombres de dispositivo DOS reservados en el componente final."""
    nombre = path.replace("/", _BS).rsplit(_BS, 1)[-1].rstrip(". ")
    stem = nombre.split(".", 1)[0].rstrip(" ").upper()
    if stem in _RESERVED_NAMES:
        raise OSError(f"Nombre de dispositivo reservado no permitido: {path!r}")


def _validate_local_path(path: str) -> str:
    """Exige una ruta absoluta con letra de unidad en un disco FIJO local.

    Rechaza UNC, canalizaciones, dispositivos, ``GLOBALROOT``, rutas relativas,
    relativas a unidad (``C:foo``), flujos alternos, nombres DOS reservados y NUL,
    ANTES de abrir nada (evita fugas NTLM de SYSTEM y suplantación por
    canalizaciones). Devuelve la ruta normalizada.
    """
    if not isinstance(path, str) or not path or "\x00" in path:
        raise OSError("Ruta no válida para verificar su firma.")
    if path.startswith(_UNSAFE_PREFIXES):
        raise OSError(f"Ruta no local o de dispositivo no permitida: {path!r}")
    if not (
        len(path) >= 3
        and path[0].isascii()
        and path[0].isalpha()
        and path[1] == ":"
        and path[2] in (_BS, "/")
    ):
        raise OSError(f"Se requiere una ruta absoluta con letra de unidad: {path!r}")
    if ":" in path[2:]:
        raise OSError(f"Flujos de datos alternos no permitidos: {path!r}")
    norm = os.path.normpath(path)
    # Se comprueba también la forma normalizada: "C:\x\nul\." se abriría como "C:\x\nul".
    _check_not_reserved(path)
    _check_not_reserved(norm)
    kernel32 = load_system_dll("kernel32")
    kernel32.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
    kernel32.GetDriveTypeW.restype = wintypes.UINT
    if kernel32.GetDriveTypeW(path[:2] + _BS) != _DRIVE_FIXED:
        raise OSError(f"Solo se admiten discos fijos locales: {path!r}")
    return norm


def _check_ancestors(norm: str) -> None:
    """Rechaza cualquier ancestro que sea un punto de reanálisis o no sea directorio.

    Un ancestro simbólico o una unión (p. ej. hacia ``\\RPC Control``, que puede
    apuntar a ``\\Device\\Mup``) podría redirigir la apertura de SYSTEM a una
    ruta UNC. Política: se rechazan TODOS los ancestros con reanálisis, incluso
    uniones del sistema como ``C:\\Documents and Settings`` (Sysmon informa rutas
    canónicas). La unidad raíz y el componente final quedan excluidos.
    """
    partes = norm.split(_BS)
    for i in range(2, len(partes)):  # partes[0] es la unidad; partes[-1] es el archivo
        ancestro = _BS.join(partes[:i])
        if len(ancestro) <= 2 or not partes[i - 1]:
            continue
        try:
            h = win32file.CreateFile(
                ancestro,
                _FILE_READ_ATTRIBUTES,
                _SHARE_ALL,
                None,
                win32file.OPEN_EXISTING,
                _FILE_FLAG_BACKUP_SEMANTICS
                | win32file.FILE_FLAG_OPEN_REPARSE_POINT
                | _SECURITY_SQOS_PRESENT
                | _SECURITY_IDENTIFICATION,
                None,
            )
        except pywintypes.error as exc:
            raise OSError(
                f"No se pudo comprobar el directorio '{ancestro}': {exc.strerror}"
            ) from exc
        try:
            try:
                attrs = int(win32file.GetFileInformationByHandle(h)[0])
            except pywintypes.error as exc:
                raise OSError(f"No se pudo inspeccionar el directorio '{ancestro}'.") from exc
            if attrs & _ATTR_REPARSE_POINT:
                raise OSError(
                    f"El directorio '{ancestro}' es un punto de reanálisis o enlace; "
                    "no se permite en la ruta."
                )
            if not attrs & _ATTR_DIRECTORY:
                raise OSError(f"'{ancestro}' no es un directorio.")
        finally:
            h.Close()


@dataclass(frozen=True)
class _Opened:
    handle: object
    size: int
    links: int
    final_path: str


def _open_for_trust(path: str) -> _Opened:
    """Abre ``path`` UNA vez (sin seguir enlaces, sin escritores) y valida el objeto.

    Antes se comprueban todos los directorios ancestros (sin reanálisis) y tras
    abrir se exige que la ruta NT final esté en ``\\Device\\HarddiskVolume*``.
    Rechaza puntos de reanálisis, directorios y todo lo que no sea un archivo
    de disco. Los hardlinks solo se informan (``links``); decide el llamador.
    """
    norm = _validate_local_path(path)
    _check_ancestors(norm)
    try:
        handle = win32file.CreateFile(
            norm,
            win32file.GENERIC_READ,
            win32file.FILE_SHARE_READ,
            None,
            win32file.OPEN_EXISTING,
            win32file.FILE_FLAG_OPEN_REPARSE_POINT
            | _SECURITY_SQOS_PRESENT
            | _SECURITY_IDENTIFICATION,
            None,
        )
    except pywintypes.error as exc:
        raise OSError(f"No se pudo abrir '{path}' para verificar su firma: {exc.strerror}") from exc
    try:
        if win32file.GetFileType(handle) != _FILE_TYPE_DISK:
            raise OSError(f"'{path}' no es un archivo de disco.")
        info = win32file.GetFileInformationByHandle(handle)
        attrs, links = int(info[0]), int(info[7])
        size = (int(info[5]) << 32) | int(info[6])
        if attrs & _ATTR_REPARSE_POINT:
            raise OSError(f"'{path}' es un punto de reanálisis o enlace simbólico.")
        if attrs & _ATTR_DIRECTORY:
            raise OSError(f"'{path}' es un directorio.")
        nt_path = win32file.GetFinalPathNameByHandle(handle, _VOLUME_NAME_NT)
        if not nt_path.casefold().startswith(_NT_DISK_PREFIX.casefold()):
            raise OSError(f"'{path}' no reside en un volumen de disco local ({nt_path!r}).")
        final = win32file.GetFinalPathNameByHandle(handle, 0)
    except pywintypes.error as exc:
        handle.Close()
        raise OSError(f"No se pudo inspeccionar '{path}': {exc.strerror}") from exc
    except BaseException:
        handle.Close()
        raise
    return _Opened(handle, size, links, final)


def _rewind(handle: object) -> None:
    win32file.SetFilePointer(handle, 0, win32file.FILE_BEGIN)


def _sha256_handle(handle: object, max_bytes: int) -> str:
    """SHA-256 (mayúsculas) leyendo bloques de 1 MiB desde el handle abierto."""
    _check_max_bytes(max_bytes)
    digest = hashlib.sha256()
    total = 0
    while True:
        _, chunk = win32file.ReadFile(handle, _CHUNK)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"El archivo excede el máximo permitido de {max_bytes} bytes.")
        digest.update(chunk)
    return digest.hexdigest().upper()


def _require_pe(handle: object) -> None:
    """Exige la cabecera 'MZ' (fuerza el SIP de imágenes PE) y rebobina."""
    _, head = win32file.ReadFile(handle, 2)
    _rewind(handle)
    if bytes(head) != b"MZ":
        raise ValueError("no es un ejecutable PE")


@functools.cache
def _declare_apis() -> tuple[ctypes.WinDLL, ctypes.WinDLL]:
    wintrust = load_system_dll("wintrust.dll")
    crypt32 = load_system_dll("crypt32.dll")

    wintrust.WinVerifyTrust.argtypes = [wintypes.HWND, ctypes.POINTER(_GUID), ctypes.c_void_p]
    wintrust.WinVerifyTrust.restype = ctypes.c_long
    wintrust.WTHelperProvDataFromStateData.argtypes = [wintypes.HANDLE]
    wintrust.WTHelperProvDataFromStateData.restype = ctypes.c_void_p
    wintrust.WTHelperGetProvSignerFromChain.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.BOOL,
        wintypes.DWORD,
    ]
    wintrust.WTHelperGetProvSignerFromChain.restype = ctypes.POINTER(_CRYPT_PROVIDER_SGNR)

    crypt32.CertGetNameStringW.argtypes = [
        ctypes.POINTER(_CERT_CONTEXT),
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.LPWSTR,
        wintypes.DWORD,
    ]
    crypt32.CertGetNameStringW.restype = wintypes.DWORD
    return wintrust, crypt32


def _cert_subject(crypt32: ctypes.WinDLL, cert: ctypes.POINTER(_CERT_CONTEXT)) -> str | None:
    n = crypt32.CertGetNameStringW(cert, _CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, None, 0)
    if n <= 1 or n > 4096:
        return None
    buf = ctypes.create_unicode_buffer(n)
    got = crypt32.CertGetNameStringW(cert, _CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, buf, n)
    return buf.value if got > 1 else None


def _cert_sha1(cert: ctypes.POINTER(_CERT_CONTEXT)) -> str | None:
    ctx = cert.contents
    if not ctx.pbCertEncoded or not 0 < ctx.cbCertEncoded <= 1024 * 1024:
        return None
    der = ctypes.string_at(ctx.pbCertEncoded, ctx.cbCertEncoded)
    return hashlib.sha1(der).hexdigest().upper()  # huella estándar de certificado, no seguridad


def _extract_signer(
    wintrust: ctypes.WinDLL, crypt32: ctypes.WinDLL, state: object
) -> tuple[str | None, str | None]:
    """Devuelve (sujeto de la hoja, huella SHA-1 de la raíz) o (None, None) si no es fiable."""
    prov = wintrust.WTHelperProvDataFromStateData(state)
    if not prov:
        return None, None
    sgnr = wintrust.WTHelperGetProvSignerFromChain(prov, 0, False, 0)
    if not sgnr:
        return None, None
    signer = sgnr.contents
    # Una estructura menor que la declarada aquí no es legible de forma fiable;
    # una mayor (versiones futuras) es compatible por prefijo.
    if signer.cbStruct < ctypes.sizeof(_CRYPT_PROVIDER_SGNR):
        _log.warning("Tamaño inesperado de CRYPT_PROVIDER_SGNR (%d).", signer.cbStruct)
        return None, None
    count = signer.csCertChain
    if not 1 <= count <= _MAX_CHAIN_LEN or not signer.pasCertChain:
        return None, None
    base = ctypes.cast(signer.pasCertChain, ctypes.c_void_p).value
    first = _CRYPT_PROVIDER_CERT.from_address(base)
    stride = first.cbStruct
    if not ctypes.sizeof(_CRYPT_PROVIDER_CERT) <= stride <= _MAX_CERT_STRIDE:
        _log.warning("Tamaño inesperado de CRYPT_PROVIDER_CERT (%d).", stride)
        return None, None
    leaf = first
    root = _CRYPT_PROVIDER_CERT.from_address(base + (count - 1) * stride)
    subject = _cert_subject(crypt32, leaf.pCert) if leaf.pCert else None
    thumb = _cert_sha1(root.pCert) if root.pCert and root.fSelfSigned else None
    return subject, thumb


def _verify_with_handle(
    opened: _Opened, path: str, check_revocation: bool
) -> AuthenticodeResult:
    """WinVerifyTrust sobre el handle ya abierto (SIP de imágenes PE forzado)."""
    _require_pe(opened.handle)
    wintrust, crypt32 = _declare_apis()
    sip = _GUID.from_string(_PE_IMAGE_SIP_GUID)  # debe vivir durante toda la llamada
    file_info = _WINTRUST_FILE_INFO()
    file_info.cbStruct = ctypes.sizeof(_WINTRUST_FILE_INFO)
    file_info.pcwszFilePath = path
    file_info.hFile = int(opened.handle)
    file_info.pgKnownSubject = ctypes.pointer(sip)

    data = _WINTRUST_DATA()
    data.cbStruct = ctypes.sizeof(_WINTRUST_DATA)
    data.dwUIChoice = _WTD_UI_NONE
    data.dwUnionChoice = _WTD_CHOICE_FILE
    data.pFile = ctypes.pointer(file_info)
    data.dwStateAction = _WTD_STATEACTION_VERIFY
    data.dwProvFlags = _WTD_CACHE_ONLY_URL_RETRIEVAL | _WTD_DISABLE_MD2_MD4
    if check_revocation:
        data.fdwRevocationChecks = _WTD_REVOKE_WHOLECHAIN
    else:
        data.fdwRevocationChecks = _WTD_REVOKE_NONE
        data.dwProvFlags |= _WTD_REVOCATION_CHECK_NONE

    action = _GUID.from_string(_WINTRUST_ACTION_GENERIC_VERIFY_V2)
    hwnd = wintypes.HWND(_INVALID_HANDLE_VALUE)
    status = 0
    subject: str | None = None
    thumb: str | None = None
    try:
        status = (
            wintrust.WinVerifyTrust(hwnd, ctypes.byref(action), ctypes.byref(data)) & 0xFFFFFFFF
        )
        if status == 0:
            subject, thumb = _extract_signer(wintrust, crypt32, data.hWVTStateData)
    finally:
        data.dwStateAction = _WTD_STATEACTION_CLOSE
        wintrust.WinVerifyTrust(hwnd, ctypes.byref(action), ctypes.byref(data))

    valid = status == 0
    return AuthenticodeResult(
        valid=valid,
        status=status,
        signer_subject=subject if valid else None,
        root_thumbprint_sha1=thumb if valid else None,
        is_microsoft_root=bool(valid and thumb in MICROSOFT_ROOT_THUMBPRINTS_SHA1),
    )


def verify_authenticode(
    path: str, *, check_revocation: bool = False, max_bytes: int = DEFAULT_MAX_HASH_BYTES
) -> AuthenticodeResult:
    """Verifica la firma Authenticode EMBEBIDA de ``path`` con WinVerifyTrust.

    ``path`` debe ser una ruta local absoluta de un disco fijo (no UNC, ni
    canalizaciones o dispositivos) a un archivo PE regular (no enlace ni
    directorio). Los archivos firmados solo por catálogo devuelven
    ``TRUST_E_NOSIGNATURE``. Sin ``check_revocation`` no se consulta revocación;
    con él se comprueba toda la cadena. La recuperación de URL es siempre solo
    desde la caché local. Lanza ``OSError`` si la ruta no es admisible o no se
    puede abrir, y ``ValueError`` si el archivo no es un PE o supera ``max_bytes``.
    """
    _check_max_bytes(max_bytes)
    opened = _open_for_trust(path)
    try:
        if opened.size > max_bytes:
            raise ValueError(f"El archivo excede el máximo permitido de {max_bytes} bytes.")
        return _verify_with_handle(opened, path, check_revocation)
    finally:
        opened.handle.Close()


def check_local_nofollow(path: str) -> str:
    """Valida ``path`` (local, disco fijo, sin ancestros con reanálisis) y devuelve la forma normalizada.

    El componente final NO se comprueba aquí (el llamador lo inspecciona por handle). Lanza ``OSError``.
    """
    norm = _validate_local_path(path)
    _check_ancestors(norm)
    return norm


class OplockError(OSError):
    """El archivo tiene un oplock/bloqueo de un tercero que no se quiere romper (ERROR_CANNOT_BREAK_OPLOCK)."""

    def __init__(self, message: str, meta: "FileMeta | None" = None) -> None:
        super().__init__(message)
        self.meta = meta


@dataclass(frozen=True)
class FileMeta:
    """Metadatos tomados de un handle abierto solo con ``FILE_READ_ATTRIBUTES`` (no rompe oplocks)."""

    size: int
    mtime_ns: int
    index: int  # índice de archivo de 64 bits (identidad dentro del volumen)
    volume: int
    change_ns: int = 0  # ChangeTime (FileBasicInfo): lo actualiza el sistema de archivos en cada cambio


@dataclass(frozen=True)
class FileRead:
    sha256: str  # mayúsculas
    meta: FileMeta
    data: bytes | None = None  # contenido completo si cabía en ``keep_bytes``


_OBJ_CASE_INSENSITIVE = 0x40
_OBJ_DONT_REPARSE = 0x1000
_FILE_READ_DATA_ACCESS = 0x120089  # FILE_GENERIC_READ
_FILE_ATTR_ACCESS = 0x100080  # SYNCHRONIZE | FILE_READ_ATTRIBUTES
_FILE_OPEN = 1
_FILE_NON_DIRECTORY_FILE = 0x40
_FILE_SYNCHRONOUS_IO_NONALERT = 0x20
_FILE_OPEN_REPARSE_POINT = 0x00200000
_FILE_OPEN_REQUIRING_OPLOCK = 0x00010000  # equivalente en NtCreateFile de FILE_FLAG_OPEN_REQUIRING_OPLOCK
_FILE_OPEN_FOR_BACKUP_INTENT = 0x00004000
_FILE_DIRECTORY_FILE = 0x01
_FILE_LIST_DIRECTORY = 0x01
# Códigos Win32 (tras RtlNtStatusToDosError) que significan "bloqueado por otro": oplock o compartición.
_ERR_NOT_FOUND_CODES = frozenset({2, 3, 123, 161})
_ERR_LOCKED = frozenset({32, 33, 801, 802})  # compartición, bloqueo, oplock no concedido / no rompible
_ERR_REPARSE_ENCOUNTERED = 4395
_FSCTL_REQUEST_OPLOCK = 0x00090240
_OPLOCK_LEVEL_CACHE_READ = 1
_REQUEST_OPLOCK_INPUT_FLAG_REQUEST = 1
_ERROR_HANDLE_EOF = 38
_ERROR_IO_PENDING = 997


class _UnicodeString(ctypes.Structure):
    _fields_ = [("Length", ctypes.c_ushort), ("MaximumLength", ctypes.c_ushort), ("Buffer", ctypes.c_void_p)]


class _ObjectAttributes(ctypes.Structure):
    _fields_ = [
        ("Length", ctypes.c_ulong),
        ("RootDirectory", ctypes.c_void_p),
        ("ObjectName", ctypes.c_void_p),
        ("Attributes", ctypes.c_ulong),
        ("SecurityDescriptor", ctypes.c_void_p),
        ("SecurityQualityOfService", ctypes.c_void_p),
    ]


class _IoStatusBlock(ctypes.Structure):
    _fields_ = [("Status", ctypes.c_void_p), ("Information", ctypes.c_void_p)]


@functools.cache
def _ntdll() -> ctypes.WinDLL:
    lib = load_system_dll("ntdll.dll")
    lib.NtCreateFile.argtypes = [
        ctypes.POINTER(ctypes.c_void_p), ctypes.c_ulong, ctypes.POINTER(_ObjectAttributes),
        ctypes.POINTER(_IoStatusBlock), ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong,
        ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong,
    ]  # fmt: skip
    lib.NtCreateFile.restype = ctypes.c_long
    lib.RtlNtStatusToDosError.argtypes = [ctypes.c_ulong]
    lib.RtlNtStatusToDosError.restype = ctypes.c_ulong
    return lib


def _nt_open(nt_path: str, access: int, options: int) -> int:
    name = ctypes.create_unicode_buffer(nt_path)
    nbytes = len(nt_path) * 2
    if nbytes > 65000:
        raise OSError("Ruta demasiado larga.")
    ustr = _UnicodeString(nbytes, nbytes + 2, ctypes.cast(name, ctypes.c_void_p).value)
    attrs = _ObjectAttributes(
        ctypes.sizeof(_ObjectAttributes), None, ctypes.cast(ctypes.pointer(ustr), ctypes.c_void_p).value,
        _OBJ_CASE_INSENSITIVE | _OBJ_DONT_REPARSE, None, None,
    )  # fmt: skip
    handle = ctypes.c_void_p()
    iosb = _IoStatusBlock()
    status = _ntdll().NtCreateFile(
        ctypes.byref(handle), access, ctypes.byref(attrs), ctypes.byref(iosb), None, 0, _SHARE_ALL,
        _FILE_OPEN, options, None, 0,
    )  # fmt: skip
    if status == 0:
        return int(handle.value or 0)
    code = status & 0xFFFFFFFF
    error = int(_ntdll().RtlNtStatusToDosError(code))
    if error in _ERR_NOT_FOUND_CODES:
        raise FileNotFoundError(2, f"No existe: {nt_path!r}")
    if error == 5:
        raise PermissionError(5, f"Acceso denegado: {nt_path!r}")
    if error in _ERR_LOCKED:
        raise OplockError(f"Archivo bloqueado por otro proceso (oplock o bloqueo; error {error}).")
    if error == _ERR_REPARSE_ENCOUNTERED:
        raise OSError("La ruta contiene un punto de reanálisis o enlace; no se sigue.")
    raise OSError(f"NtCreateFile falló (NTSTATUS 0x{code:08X}, error {error}).")


def open_nofollow_nt(
    path: str, *, data: bool = True, require_oplock: bool = False, backup: bool = False, directory: bool = False
) -> "pywintypes.HANDLE":
    """Abre un archivo regular sin seguir NINGÚN punto de reanálisis ni enlace de la ruta, de forma atómica.

    Usa ``NtCreateFile`` con ``OBJ_DONT_REPARSE`` sobre la forma ``\\??\\C:\\...``, ``FILE_OPEN``,
    ``FILE_NON_DIRECTORY_FILE``, ``FILE_OPEN_REPARSE_POINT`` y E/S síncrona: una unión o enlace simbólico
    en cualquier componente (p. ej. unión -> ``\\RPC Control`` -> UNC, que filtraría NTLM de SYSTEM)
    hace fallar la apertura sin carrera entre comprobar y abrir. ``data=False`` abre solo con
    ``FILE_READ_ATTRIBUTES`` (no rompe oplocks). ``require_oplock`` añade ``FILE_OPEN_REQUIRING_OPLOCK``
    (falla con ``OplockError`` en vez de esperar si un tercero tiene un oplock). ``backup`` reintenta con
    intención de copia de seguridad si hay ``PermissionError`` (requiere SeBackupPrivilege activo).
    Con ``require_oplock`` el identificador es ASÍNCRONO (lo primero que debe hacerse con él es pedir el
    oplock; ver ``read_hash_nofollow``). ``directory`` abre un directorio para listarlo.
    La ruta debe ser local, absoluta y de un disco fijo (``_validate_local_path``).
    """
    norm = _validate_local_path(path)
    options = _FILE_OPEN_REPARSE_POINT | _FILE_SYNCHRONOUS_IO_NONALERT
    options |= _FILE_DIRECTORY_FILE if directory else _FILE_NON_DIRECTORY_FILE
    access = _FILE_ATTR_ACCESS
    if directory:
        access = _FILE_ATTR_ACCESS | _FILE_LIST_DIRECTORY
    elif data:
        access = _FILE_READ_DATA_ACCESS
        if require_oplock:
            options = (options & ~_FILE_SYNCHRONOUS_IO_NONALERT) | _FILE_OPEN_REQUIRING_OPLOCK
    nt_path = "\\??\\" + norm
    try:
        raw = _nt_open(nt_path, access, options)
    except PermissionError:
        if not backup:
            raise
        raw = _nt_open(nt_path, access, options | _FILE_OPEN_FOR_BACKUP_INTENT)
    return pywintypes.HANDLE(raw)


def _meta_of(info: tuple) -> FileMeta:
    stamp = info[3]
    try:
        mtime_ns = int(stamp.timestamp() * 1_000_000) * 1000
    except (AttributeError, OverflowError, OSError, ValueError):
        mtime_ns = 0
    return FileMeta(
        (int(info[5]) << 32) | int(info[6]), mtime_ns, (int(info[8]) << 32) | int(info[9]), int(info[4])
    )


def stat_file_nofollow(path: str, *, backup: bool = False) -> FileMeta:
    """Metadatos de un archivo regular (``OSError`` si es un enlace, un directorio o no es local)."""
    handle = open_nofollow_nt(path, data=False, backup=backup)
    try:
        try:
            info = win32file.GetFileInformationByHandle(handle)
            basic = win32file.GetFileInformationByHandleEx(handle, win32file.FileBasicInfo)
        except pywintypes.error as exc:
            raise OSError(f"No se pudo inspeccionar '{path}': {exc.strerror}") from exc
    finally:
        handle.Close()
    if int(info[0]) & _ATTR_REPARSE_POINT:
        raise OSError(f"'{path}' es un punto de reanálisis o enlace simbólico.")
    if int(info[0]) & _ATTR_DIRECTORY:
        raise OSError(f"'{path}' es un directorio.")
    meta = _meta_of(info)
    try:
        change_ns = int(basic["ChangeTime"].timestamp() * 1_000_000) * 1000
    except (AttributeError, KeyError, OverflowError, OSError, TypeError, ValueError):
        change_ns = 0
    return FileMeta(meta.size, meta.mtime_ns, meta.index, meta.volume, change_ns)


@dataclass(frozen=True)
class DirEntry:
    name: str
    attributes: int
    size: int
    mtime_ns: int


class DirectoryIsReparse(OSError):
    """El directorio (o un componente de su ruta) es un punto de reanálisis: no se lista."""


class DirectoryTruncated(Exception):
    """El directorio tiene más entradas que el máximo; ``entries`` contiene las primeras."""

    def __init__(self, entries: list[DirEntry], total: int) -> None:
        super().__init__(f"más de {len(entries)} entradas")
        self.entries = entries
        self.total = total


def list_dir_nofollow(path: str, max_entries: int, *, backup: bool = False) -> list[DirEntry]:
    """Lista un directorio abierto con ``NtCreateFile`` + ``OBJ_DONT_REPARSE`` (sin carreras con uniones).

    ``FileNotFoundError`` si no existe; ``DirectoryIsReparse`` si la ruta contiene un enlace o el propio
    directorio lo es; ``DirectoryTruncated`` si hay más de ``max_entries`` entradas (además de ``.``/``..``).
    """
    try:
        handle = open_nofollow_nt(path, directory=True, backup=backup)
    except OSError as exc:
        if isinstance(exc, (FileNotFoundError, PermissionError)):
            raise
        if "reanálisis" in str(exc):
            raise DirectoryIsReparse(str(exc)) from exc
        raise
    try:
        try:
            attrs = int(win32file.GetFileInformationByHandle(handle)[0])
            if attrs & _ATTR_REPARSE_POINT:
                raise DirectoryIsReparse(f"'{path}' es un punto de reanálisis.")
            nt_path = win32file.GetFinalPathNameByHandle(handle, _VOLUME_NAME_NT)
            if not nt_path.casefold().startswith(_NT_DISK_PREFIX.casefold()):
                raise OSError(f"'{path}' no reside en un volumen de disco local.")
            raw = win32file.GetFileInformationByHandleEx(handle, win32file.FileIdBothDirectoryInfo)
        except pywintypes.error as exc:
            if exc.winerror == 5:
                raise PermissionError(5, f"No se pudo listar '{path}'.") from exc
            raise OSError(f"No se pudo listar '{path}': {exc.strerror}") from exc
    finally:
        handle.Close()
    out: list[DirEntry] = []
    total = 0
    for item in raw:
        name = str(item.get("FileName", ""))
        if name in (".", ".."):
            continue
        total += 1
        if len(out) >= max_entries:
            continue
        try:
            mtime_ns = int(item["LastWriteTime"].timestamp() * 1_000_000) * 1000
        except (AttributeError, KeyError, OverflowError, OSError, ValueError):
            mtime_ns = 0
        out.append(DirEntry(name, int(item.get("FileAttributes", 0)), int(item.get("EndOfFile", 0)), mtime_ns))
    if total > max_entries:
        raise DirectoryTruncated(out, total)
    return out


def _request_read_oplock(handle: object) -> tuple[object, object, object] | None:
    """Pide un oplock de lectura (lo exige ``FILE_OPEN_REQUIRING_OPLOCK`` antes de cualquier otra E/S)."""
    import win32event

    inbuf = struct.pack("<HHII", 1, 12, _OPLOCK_LEVEL_CACHE_READ, _REQUEST_OPLOCK_INPUT_FLAG_REQUEST)
    outbuf = win32file.AllocateReadBuffer(24)
    overlapped = pywintypes.OVERLAPPED()
    overlapped.hEvent = win32event.CreateEvent(None, True, False, None)
    try:
        win32file.DeviceIoControl(handle, _FSCTL_REQUEST_OPLOCK, inbuf, outbuf, overlapped)
    except pywintypes.error:
        overlapped.hEvent.Close()
        return None  # no concedido: no queda ninguna petición pendiente
    return overlapped, outbuf, inbuf


@functools.cache
def _cancel_io_ex() -> object:
    kernel32 = load_system_dll("kernel32")
    func = kernel32.CancelIoEx
    func.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
    func.restype = wintypes.BOOL
    return func


def _release_oplock_request(handle: object, pending: tuple[object, object, object] | None) -> None:
    """Cancela la petición de oplock pendiente y espera, SIN plazo, a que el núcleo la complete.

    Se llama ANTES de cerrar el identificador: ``CancelIoEx`` (toda la E/S pendiente de ESTE identificador;
    solo queda la petición de oplock, las lecturas ya terminaron) y ``GetOverlappedResult(..., True)``. La
    cancelación de un FSCTL de oplock pendiente termina enseguida; hasta entonces el búfer y la estructura
    OVERLAPPED siguen vivos (referenciados por ``pending``), así que el núcleo nunca escribe en memoria
    liberada.
    """
    if pending is None:
        return
    overlapped = pending[0]
    try:
        _cancel_io_ex()(int(handle), None)  # type: ignore[operator, call-overload]
        try:
            win32file.GetOverlappedResult(handle, overlapped, True)
        except pywintypes.error:
            pass  # ERROR_OPERATION_ABORTED (cancelada) u oplock roto: en ambos casos ya completó
    finally:
        overlapped.hEvent.Close()  # type: ignore[attr-defined]


def _read_chunks_async(handle: object, max_bytes: int):  # type: ignore[no-untyped-def]
    """Lee un identificador asíncrono por bloques (OVERLAPPED con desplazamiento explícito)."""
    import win32event

    event = win32event.CreateEvent(None, True, False, None)
    buf = win32file.AllocateReadBuffer(_CHUNK)
    offset = 0
    try:
        while True:
            overlapped = pywintypes.OVERLAPPED()
            overlapped.hEvent = event
            overlapped.Offset = offset & 0xFFFFFFFF
            overlapped.OffsetHigh = offset >> 32
            win32event.ResetEvent(event)
            try:
                win32file.ReadFile(handle, buf, overlapped)
                count = win32file.GetOverlappedResult(handle, overlapped, True)
            except pywintypes.error as exc:
                if exc.winerror == _ERROR_HANDLE_EOF:
                    return
                raise
            if count <= 0:
                return
            offset += count
            yield bytes(buf[:count])
            if offset > max_bytes:
                return
    finally:
        event.Close()


def read_hash_nofollow(
    path: str,
    max_bytes: int = DEFAULT_MAX_HASH_BYTES,
    *,
    keep_bytes: int = 0,
    require_oplock: bool = True,
    backup: bool = False,
) -> FileRead:
    """SHA-256 (mayúsculas) y, si cabe en ``keep_bytes``, el contenido, leídos de UN handle verificado.

    1. ``stat_file_nofollow`` (sin romper oplocks): rechaza enlaces y directorios y fija la identidad.
    2. Segunda apertura para leer (``require_oplock``: ``OplockError`` con los metadatos si hay un
       oplock/bloqueo ajeno; nunca se espera). Se exige el MISMO objeto (volumen e índice), un volumen
       de disco local (``\\Device\\HarddiskVolume*``) y que no supere ``max_bytes`` (``ValueError``).
    Un llamador que no pueda permitirse un bloqueo debe ejecutarlo en un trabajador acotado.
    """
    _check_max_bytes(max_bytes)
    meta = stat_file_nofollow(path, backup=backup)
    if meta.size > max_bytes:
        raise ValueError(f"El archivo excede el máximo permitido de {max_bytes} bytes.")
    try:
        handle = open_nofollow_nt(path, data=True, require_oplock=require_oplock, backup=backup)
    except OplockError as exc:
        raise OplockError(str(exc), meta) from exc
    pending = _request_read_oplock(handle) if require_oplock else None
    try:
        try:
            if win32file.GetFileType(handle) != _FILE_TYPE_DISK:
                raise OSError(f"'{path}' no es un archivo de disco.")
            again = win32file.GetFileInformationByHandle(handle)
            if int(again[0]) & (_ATTR_REPARSE_POINT | _ATTR_DIRECTORY) or (_meta_of(again).index, _meta_of(again).volume) != (meta.index, meta.volume):
                raise OSError(f"'{path}' cambió mientras se abría.")
            nt_path = win32file.GetFinalPathNameByHandle(handle, _VOLUME_NAME_NT)
            if not nt_path.casefold().startswith(_NT_DISK_PREFIX.casefold()):
                raise OSError(f"'{path}' no reside en un volumen de disco local.")
            digest = hashlib.sha256()
            kept: list[bytes] = []
            total = 0
            chunks = _read_chunks_async(handle, max_bytes) if require_oplock else _read_chunks_sync(handle)
            for chunk in chunks:
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError(f"El archivo excede el máximo permitido de {max_bytes} bytes.")
                digest.update(chunk)
                if total <= keep_bytes:
                    kept.append(bytes(chunk))
            content = b"".join(kept) if keep_bytes and total <= keep_bytes else None
            return FileRead(digest.hexdigest().upper(), meta, content)
        except pywintypes.error as exc:
            raise OSError(f"No se pudo leer '{path}': {exc.strerror}") from exc
    finally:
        try:
            _release_oplock_request(handle, pending)
        finally:
            handle.Close()


def _read_chunks_sync(handle: object):  # type: ignore[no-untyped-def]
    while True:
        _, chunk = win32file.ReadFile(handle, _CHUNK)
        if not chunk:
            return
        yield bytes(chunk)


def sha256_file_nofollow(path: str, max_bytes: int = DEFAULT_MAX_HASH_BYTES) -> str:
    """SHA-256 (mayúsculas) de un archivo regular sin seguir enlaces (ver ``read_hash_nofollow``)."""
    return read_hash_nofollow(path, max_bytes, require_oplock=False).sha256


@dataclass(frozen=True)
class VerifiedFile:
    """Hash y firma obtenidos del MISMO handle.

    ``links`` > 1 indica hardlinks (solo se informa; decide el llamador).
    ``final_path`` es la ruta final normalizada del handle.
    """

    sha256: str
    authenticode: AuthenticodeResult
    size: int
    links: int
    final_path: str


def verify_file(
    path: str,
    *,
    max_bytes: int = DEFAULT_MAX_HASH_BYTES,
    check_revocation: bool = False,
) -> VerifiedFile:
    """Abre ``path`` una sola vez, calcula su SHA-256 y verifica su firma con ese handle.

    Evita carreras (TOCTOU) entre el hash y la firma. Mismas restricciones de
    ruta que ``verify_authenticode``; ``ValueError`` si supera ``max_bytes``
    (validado antes de abrir nada).
    """
    _check_max_bytes(max_bytes)
    opened = _open_for_trust(path)
    try:
        if opened.size > max_bytes:
            raise ValueError(f"El archivo excede el máximo permitido de {max_bytes} bytes.")
        digest = _sha256_handle(opened.handle, max_bytes)
        _rewind(opened.handle)
        result = _verify_with_handle(opened, path, check_revocation)
        return VerifiedFile(digest, result, opened.size, opened.links, opened.final_path)
    finally:
        opened.handle.Close()
