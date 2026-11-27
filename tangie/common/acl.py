"""Gestión y verificación de ACL para rutas sensibles (pywin32).

Principios:
* Los SID se obtienen como SID conocidos (independientes del idioma de Windows).
* Toda verificación se hace sobre un HANDLE abierto con
  FILE_FLAG_OPEN_REPARSE_POINT (sin seguir enlaces), no sobre la ruta, para
  evitar condiciones de carrera (TOCTOU).
* Un directorio preexistente no confiable nunca se "repara": se falla cerrado.
"""

from __future__ import annotations

import logging
import msvcrt
import os
from typing import Any, BinaryIO

import ntsecuritycon as con
import pywintypes
import win32file
import win32security

from tangie.common.privileges import is_elevated
from tangie.common.winpaths import program_data_dir

_log = logging.getLogger(__name__)

_ATTR_DIRECTORY = 0x10
_ATTR_REPARSE_POINT = 0x400
_SHARE_ALL = (
    win32file.FILE_SHARE_READ | win32file.FILE_SHARE_WRITE | win32file.FILE_SHARE_DELETE
)
_MAX_TREE_DEPTH = 32
_TRUSTED_INSTALLER_SID_STR = (
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
)

_ACCESS_ALLOWED_ACE_TYPE = 0
_ACCESS_DENIED_ACE_TYPE = 1

# Derechos de tipo escritura que ningún SID no confiable debe poseer.
_WRITE_MASK = (
    con.FILE_WRITE_DATA
    | con.FILE_APPEND_DATA
    | con.FILE_WRITE_EA
    | con.FILE_WRITE_ATTRIBUTES
    | con.DELETE
    | con.WRITE_DAC
    | con.WRITE_OWNER
    | con.GENERIC_WRITE
    | con.GENERIC_ALL
    | con.FILE_ADD_FILE
    | con.FILE_ADD_SUBDIRECTORY
    | con.FILE_DELETE_CHILD
)


# Derechos que ningun SID no confiable puede tener sobre el ancla ProgramData
# (se tolera FILE_ADD_FILE / FILE_ADD_SUBDIRECTORY de Usuarios solo en el ancla).
_ANCHOR_MASK = (
    con.DELETE
    | con.WRITE_DAC
    | con.WRITE_OWNER
    | con.FILE_DELETE_CHILD
    | con.GENERIC_ALL
    | con.GENERIC_WRITE
)
_MAX_TREE_ENTRIES = 10_000


class InsecurePathError(Exception):
    """La ruta no cumple los requisitos de seguridad (propietario/ACL/enlaces)."""


# --- SID conocidos (calculados una sola vez) ---------------------------------
_SID_SYSTEM = win32security.CreateWellKnownSid(win32security.WinLocalSystemSid, None)
_SID_ADMINS = win32security.CreateWellKnownSid(
    win32security.WinBuiltinAdministratorsSid, None
)
_SID_USERS = win32security.CreateWellKnownSid(win32security.WinBuiltinUsersSid, None)
_SID_CREATOR_OWNER = win32security.CreateWellKnownSid(
    win32security.WinCreatorOwnerSid, None
)
_SID_TRUSTED_INSTALLER = win32security.ConvertStringSidToSid(_TRUSTED_INSTALLER_SID_STR)
_TRUSTED = (_SID_SYSTEM, _SID_ADMINS, _SID_TRUSTED_INSTALLER)


def _is_trusted(sid: Any) -> bool:
    return any(sid == t for t in _TRUSTED)


# --- Apertura por handle -----------------------------------------------------
def _open_handle(path: str, access: int, share: int) -> Any:
    """Abre ``path`` por handle sin seguir puntos de reanálisis."""
    try:
        return win32file.CreateFile(
            path,
            access,
            share,
            None,
            win32file.OPEN_EXISTING,
            win32file.FILE_FLAG_BACKUP_SEMANTICS
            | win32file.FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    except pywintypes.error as exc:
        raise InsecurePathError(
            f"No se pudo abrir '{path}' para verificarla: {exc.strerror}"
        ) from exc


_READ_ACCESS = con.READ_CONTROL | con.FILE_READ_ATTRIBUTES


def _handle_info(handle: Any, label: str) -> tuple[int, int]:
    """Devuelve (atributos, número de enlaces físicos) del handle."""
    try:
        info = win32file.GetFileInformationByHandle(handle)
        return int(info[0]), int(info[7])
    except (pywintypes.error, IndexError, TypeError) as exc:
        raise InsecurePathError(f"No se pudieron leer los atributos de '{label}'.") from exc


def _get_sd(handle: Any, label: str, info: int) -> Any:
    try:
        return win32security.GetSecurityInfo(handle, win32security.SE_FILE_OBJECT, info)
    except pywintypes.error as exc:
        raise InsecurePathError(
            f"No se pudo leer la seguridad de '{label}': {exc.strerror}"
        ) from exc


def _check_owner(sd: Any, label: str) -> None:
    owner = sd.GetSecurityDescriptorOwner()
    if owner is None or not _is_trusted(owner):
        raise InsecurePathError(
            f"El propietario de '{label}' no es SYSTEM, Administradores ni TrustedInstaller."
        )


def _check_dacl(sd: Any, label: str, forbidden: int) -> None:
    """Falla si un SID no confiable posee algun derecho de ``forbidden``."""
    dacl = sd.GetSecurityDescriptorDacl()
    if dacl is None:
        raise InsecurePathError(f"'{label}' tiene un DACL nulo (acceso total para todos).")
    for i in range(dacl.GetAceCount()):
        try:
            ace = dacl.GetAce(i)
            header = ace[0]
            ace_type, ace_flags = header[0], header[1]
        except (pywintypes.error, IndexError, TypeError, ValueError) as exc:
            raise InsecurePathError(f"ACE ilegible en '{label}'.") from exc
        if ace_type == _ACCESS_DENIED_ACE_TYPE:
            continue
        if ace_type != _ACCESS_ALLOWED_ACE_TYPE:
            raise InsecurePathError(
                f"'{label}' contiene un tipo de ACE no soportado ({ace_type})."
            )
        try:
            mask, sid = int(ace[1]), ace[-1]
        except (IndexError, TypeError, ValueError) as exc:
            raise InsecurePathError(f"ACE malformado en '{label}'.") from exc
        if _is_trusted(sid):
            continue
        # CREATOR OWNER es inocuo solo si es inherit-only (como en System32):
        # no aplica a este objeto y el resto del DACL limita quien crea hijos.
        if sid == _SID_CREATOR_OWNER and ace_flags & win32security.INHERIT_ONLY_ACE:
            continue
        if mask & forbidden:
            raise InsecurePathError(
                f"'{label}' concede permisos peligrosos (0x{mask & forbidden:08X}) al SID "
                f"{win32security.ConvertSidToStringSid(sid)}."
            )


def _check_sd(sd: Any, label: str) -> None:
    """Valida propietario y DACL completo de un descriptor de seguridad."""
    _check_owner(sd, label)
    _check_dacl(sd, label, _WRITE_MASK)


# Cualquier derecho de acceso (lectura incluida) para un SID no confiable.
_ANY_ACCESS = 0xFFFFFFFF


def _check_private_sd(sd: Any, label: str) -> None:
    """Como ``_check_sd`` pero ningun SID no confiable puede tener NINGUN derecho."""
    _check_owner(sd, label)
    _check_dacl(sd, label, _ANY_ACCESS)


def _check_anchor_sd(sd: Any, label: str) -> None:
    """Validacion (mas laxa) del ancla ProgramData."""
    _check_owner(sd, label)
    _check_dacl(sd, label, _ANCHOR_MASK)


_OWNER_DACL = win32security.OWNER_SECURITY_INFORMATION | win32security.DACL_SECURITY_INFORMATION


def _verify_handle(
    handle: Any,
    label: str,
    *,
    want_dir: bool | None,
    single_link: bool = False,
    private: bool = False,
) -> None:
    attrs, links = _handle_info(handle, label)
    if attrs & _ATTR_REPARSE_POINT:
        raise InsecurePathError(f"'{label}' es un punto de reanálisis o enlace simbólico.")
    is_dir = bool(attrs & _ATTR_DIRECTORY)
    if want_dir is True and not is_dir:
        raise InsecurePathError(f"'{label}' debería ser un directorio.")
    if want_dir is False and is_dir:
        raise InsecurePathError(f"'{label}' debería ser un archivo.")
    if single_link and links != 1:
        raise InsecurePathError(f"'{label}' tiene enlaces físicos adicionales.")
    sd = _get_sd(
        handle,
        label,
        _OWNER_DACL,
    )
    if private:
        _check_private_sd(sd, label)
    else:
        _check_sd(sd, label)


def _is_program_data(path: str) -> bool:
    try:
        pd = program_data_dir()
    except OSError as exc:
        raise InsecurePathError(f"No se pudo determinar ProgramData: {exc}") from exc
    return os.path.normcase(os.path.abspath(path)) == os.path.normcase(os.path.abspath(pd))


def _verify_anchor(root: str) -> None:
    """Valida la raiz de confianza.

    ProgramData (cuyo DACL permite crear subdirectorios a Usuarios) se valida
    con reglas especificas; cualquier otra raiz se verifica completamente.
    """
    handle = _open_handle(root, _READ_ACCESS, _SHARE_ALL)
    try:
        if _is_program_data(root):
            attrs, _ = _handle_info(handle, root)
            if attrs & _ATTR_REPARSE_POINT:
                raise InsecurePathError(f"'{root}' es un punto de reanálisis.")
            if not attrs & _ATTR_DIRECTORY:
                raise InsecurePathError(f"'{root}' no es un directorio.")
            _check_anchor_sd(_get_sd(handle, root, _OWNER_DACL), root)
        else:
            _verify_handle(handle, root, want_dir=True)
    finally:
        handle.Close()


def _chain(path: str, root: str) -> list[str]:
    """Lista de rutas desde ``root`` (excluida) hasta ``path`` (incluida)."""
    root_abs = os.path.abspath(root)
    path_abs = os.path.abspath(path)
    rn, pn = os.path.normcase(root_abs), os.path.normcase(path_abs)
    try:
        inside = os.path.commonpath([rn, pn]) == rn
    except ValueError:
        inside = False
    if not inside:
        raise InsecurePathError(f"'{path}' no está dentro de la raíz de confianza '{root}'.")
    rel = os.path.relpath(path_abs, root_abs)
    if rel == ".":
        return []
    out: list[str] = []
    cur = root_abs
    for comp in rel.split(os.sep):
        cur = os.path.join(cur, comp)
        out.append(cur)
    return out


def verify_secure_chain(path: str, root: str) -> None:
    """Verifica ``root`` (ancla) y cada componente hasta ``path`` inclusive."""
    root_abs = os.path.abspath(root)
    if _is_program_data(path):
        raise InsecurePathError("ProgramData es solo un ancla y no un destino válido.")
    comps = _chain(path, root)
    _verify_anchor(root_abs)
    for i, comp in enumerate(comps):
        handle = _open_handle(comp, _READ_ACCESS, _SHARE_ALL)
        try:
            _verify_handle(handle, comp, want_dir=True if i < len(comps) - 1 else None)
        finally:
            handle.Close()


def verify_secure_tree(path: str, root: str) -> None:
    """Verifica la cadena ``root`` -> ``path`` y todos los descendientes de ``path``.

    Tras ``verify_secure_chain`` valida cada archivo y subdirectorio (propietario,
    DACL, sin puntos de reanálisis ni enlaces físicos). Con más de 10 000 entradas
    o más de 32 niveles de profundidad falla cerrado con ``InsecurePathError``.

    No está pensada para ``install_dir`` completo (demasiados archivos): los
    llamadores deben pasar subárboles concretos.
    """
    verify_secure_chain(path, root)
    _check_tree(os.path.abspath(path), [0])


def verify_secure_path(path: str) -> None:
    """Verifica un archivo o directorio individual, por handle."""
    if _is_program_data(path):
        raise InsecurePathError("ProgramData es solo un ancla y no un destino válido.")
    handle = _open_handle(os.path.abspath(path), _READ_ACCESS, _SHARE_ALL)
    try:
        _verify_handle(handle, path, want_dir=None, single_link=True)
    finally:
        handle.Close()


def verify_private_path(path: str) -> None:
    """Como ``verify_secure_path`` y ademas ningun SID no confiable tiene acceso alguno.

    Para datos confidenciales (la base de datos y sus ficheros auxiliares): ni siquiera
    lectura para Usuarios. Se tolera el ACE heredable-solo de CREATOR OWNER.
    """
    if _is_program_data(path):
        raise InsecurePathError("ProgramData es solo un ancla y no un destino válido.")
    handle = _open_handle(os.path.abspath(path), _READ_ACCESS, _SHARE_ALL)
    try:
        _verify_handle(handle, path, want_dir=None, single_link=True, private=True)
    finally:
        handle.Close()


def open_verified_read(path: str, root: str) -> BinaryIO:
    """Abre ``path`` para lectura tras verificar la cadena y el propio handle.

    Se abre con FILE_SHARE_READ únicamente (nadie puede escribir ni borrar
    mientras se lee) y se valida el descriptor, el tipo y los enlaces físicos
    sobre el mismo handle que se usará para leer.
    """
    comps = _chain(path, root)
    if not comps:
        raise InsecurePathError("La ruta del archivo no puede coincidir con la raíz.")
    root_abs = os.path.abspath(root)
    _verify_anchor(root_abs)
    for comp in comps[:-1]:
        handle = _open_handle(comp, _READ_ACCESS, _SHARE_ALL)
        try:
            _verify_handle(handle, comp, want_dir=True)
        finally:
            handle.Close()
    final = comps[-1]
    handle = _open_handle(final, win32file.GENERIC_READ, win32file.FILE_SHARE_READ)
    try:
        _verify_handle(handle, final, want_dir=False, single_link=True)
        raw = handle.Detach()
    except BaseException:
        handle.Close()
        raise
    try:
        fd = msvcrt.open_osfhandle(raw, os.O_RDONLY | os.O_BINARY)
    except OSError:
        win32file.CloseHandle(raw)
        raise
    try:
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


# --- Creación / aplicación de ACL --------------------------------------------
def _build_security_descriptor(allow_users_read: bool) -> Any:
    """SD con propietario Administradores y DACL protegido heredable."""
    flags = win32security.OBJECT_INHERIT_ACE | win32security.CONTAINER_INHERIT_ACE
    dacl = win32security.ACL()
    dacl.AddAccessAllowedAceEx(
        win32security.ACL_REVISION, flags, con.FILE_ALL_ACCESS, _SID_SYSTEM
    )
    dacl.AddAccessAllowedAceEx(
        win32security.ACL_REVISION, flags, con.FILE_ALL_ACCESS, _SID_ADMINS
    )
    if allow_users_read:
        dacl.AddAccessAllowedAceEx(
            win32security.ACL_REVISION,
            flags,
            con.FILE_GENERIC_READ | con.FILE_GENERIC_EXECUTE,
            _SID_USERS,
        )
    sd = win32security.SECURITY_DESCRIPTOR()
    sd.SetSecurityDescriptorOwner(_SID_ADMINS, False)
    sd.SetSecurityDescriptorDacl(True, dacl, False)
    sd.SetSecurityDescriptorControl(
        win32security.SE_DACL_PROTECTED, win32security.SE_DACL_PROTECTED
    )
    return sd, dacl


def _check_tree(path: str, counter: list[int], depth: int = 0) -> None:
    """Valida TODO descendiente (SD completo, sin enlaces ni hardlinks).

    Debe ejecutarse antes de modificar nada: SetSecurityInfo propaga ACE
    heredables a los hijos existentes.
    """
    if depth > _MAX_TREE_DEPTH:
        raise InsecurePathError(f"Árbol demasiado profundo en '{path}'.")
    subdirs: list[str] = []
    try:
        # Enumeración perezosa: el tope se aplica mientras se itera, sin materializar
        # el directorio completo en memoria.
        with os.scandir(path) as it:
            for entry in it:
                counter[0] += 1
                if counter[0] > _MAX_TREE_ENTRIES:
                    raise InsecurePathError(
                        f"Demasiadas entradas bajo el directorio (máximo {_MAX_TREE_ENTRIES})."
                    )
                child = entry.path
                handle = _open_handle(child, _READ_ACCESS, _SHARE_ALL)
                try:
                    _verify_handle(handle, child, want_dir=None, single_link=True)
                    attrs, _ = _handle_info(handle, child)
                finally:
                    handle.Close()
                if attrs & _ATTR_DIRECTORY:
                    subdirs.append(child)  # acotado por el tope de entradas
    except OSError as exc:
        raise InsecurePathError(f"No se pudo enumerar '{path}': {exc}") from exc
    for child in subdirs:
        _check_tree(child, counter, depth + 1)


def _apply_existing(path: str, allow_users_read: bool) -> None:
    """Reaplica propietario y DACL a un directorio preexistente SOLO si es confiable.

    TODO(H4): un directorio preexistente no confiable (p. ej. con ACE de
    escritura de Usuarios heredadas de ProgramData) se rechaza; la
    cuarentena/recreación se delega al instalador (H4).
    """
    handle = _open_handle(
        path,
        con.READ_CONTROL | con.WRITE_DAC | con.WRITE_OWNER | con.FILE_READ_ATTRIBUTES,
        win32file.FILE_SHARE_READ | win32file.FILE_SHARE_WRITE,
    )
    try:
        # Validacion completa ANTES de tocar nada (el propio directorio y su arbol),
        # porque SetSecurityInfo propaga las ACE heredables a los hijos existentes.
        _verify_handle(handle, path, want_dir=True)
        _check_tree(path, [0])
        _, dacl = _build_security_descriptor(allow_users_read)
        try:
            win32security.SetSecurityInfo(
                handle,
                win32security.SE_FILE_OBJECT,
                win32security.OWNER_SECURITY_INFORMATION
                | win32security.DACL_SECURITY_INFORMATION
                | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
                _SID_ADMINS,
                None,
                dacl,
                None,
            )
        except pywintypes.error as exc:
            raise OSError(f"No se pudo aplicar la ACL a '{path}': {exc.strerror}") from exc
    finally:
        handle.Close()


def _create_secured(path: str, allow_users_read: bool) -> None:
    """Crea un directorio de forma atómica con su descriptor de seguridad."""
    sd, _ = _build_security_descriptor(allow_users_read)
    sa = pywintypes.SECURITY_ATTRIBUTES()
    sa.SECURITY_DESCRIPTOR = sd
    sa.bInheritHandle = 0
    try:
        win32file.CreateDirectory(path, sa)
    except pywintypes.error as exc:
        raise OSError(f"No se pudo crear '{path}' de forma segura: {exc.strerror}") from exc


def secure_directory(path: str, allow_users_read: bool = False, *, root: str) -> None:
    """Crea o asegura ``path`` bajo la raíz de confianza ``root``.

    ``root`` debe existir y ser verificable (o ser ProgramData). Los
    directorios faltantes se crean de uno en uno, atómicamente, con propietario
    Administradores y DACL protegido (SYSTEM y Administradores: control total;
    Usuarios: lectura opcional). Un directorio preexistente se reaplica solo si
    es confiable; si no, se lanza ``InsecurePathError`` sin modificarlo.
    Requiere elevación.
    """
    comps = _chain(path, root)
    if not comps:
        raise InsecurePathError("La ruta a asegurar no puede coincidir con la raíz.")
    if not is_elevated():
        raise PermissionError(
            "Se requieren privilegios de administrador para asegurar el directorio."
        )
    _verify_anchor(os.path.abspath(root))
    last = len(comps) - 1
    for i, comp in enumerate(comps):
        if not os.path.lexists(comp):
            _create_secured(comp, allow_users_read)
            _log.info("Directorio creado con ACL restrictiva: %s", comp)
        elif i < last:
            handle = _open_handle(comp, _READ_ACCESS, _SHARE_ALL)
            try:
                _verify_handle(handle, comp, want_dir=True)
            finally:
                handle.Close()
        else:
            _apply_existing(comp, allow_users_read)
            _log.info("ACL restrictiva reaplicada a %s", comp)
