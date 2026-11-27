"""Consulta de privilegios del proceso actual."""

from __future__ import annotations

import win32api
import win32con
import win32security

_SYSTEM_SID = "S-1-5-18"


def _open_token():  # type: ignore[no-untyped-def]
    """Abre el token del proceso actual con TOKEN_QUERY."""
    return win32security.OpenProcessToken(
        win32api.GetCurrentProcess(), win32con.TOKEN_QUERY
    )


_ERROR_NOT_ALL_ASSIGNED = 1300


def enable_privilege(name: str) -> bool:
    """Activa un privilegio que el token del proceso YA tiene (no concede ninguno nuevo) en TODO el proceso.

    El servicio no lo usa para SeBackupPrivilege (ver ``enter_thread_privilege``). Devuelve ``False`` si el token no lo posee (p. ej. sin elevar) o no se pudo ajustar.
    """
    try:
        token = win32security.OpenProcessToken(
            win32api.GetCurrentProcess(), win32con.TOKEN_ADJUST_PRIVILEGES | win32con.TOKEN_QUERY
        )
    except win32security.error:
        return False
    try:
        luid = win32security.LookupPrivilegeValue(None, name)
        win32security.AdjustTokenPrivileges(token, False, [(luid, win32con.SE_PRIVILEGE_ENABLED)])
        return win32api.GetLastError() != _ERROR_NOT_ALL_ASSIGNED
    except win32security.error:
        return False
    finally:
        token.Close()


def enter_thread_privilege(name: str) -> bool:
    """Activa un privilegio SOLO en el hilo actual (H1g: SeBackupPrivilege acotado).

    ``ImpersonateSelf(SecurityImpersonation)`` da al hilo una copia del token del proceso; el
    privilegio se activa en esa copia y el resto de hilos no lo tienen. Devuelve ``True`` si
    queda activo (el hilo sigue suplantando: hay que llamar a ``leave_thread_privilege`` al
    terminar). Si el token no lo posee (proceso sin elevar) o algo falla, deshace la suplantación y
    devuelve ``False``. Nunca concede un privilegio que el token del proceso no tenga.
    """
    try:
        win32security.ImpersonateSelf(win32security.SecurityImpersonation)
    except win32security.error:
        return False
    token = None
    try:
        token = win32security.OpenThreadToken(
            win32api.GetCurrentThread(),
            win32con.TOKEN_ADJUST_PRIVILEGES | win32con.TOKEN_QUERY,
            True,
        )
        luid = win32security.LookupPrivilegeValue(None, name)
        win32security.AdjustTokenPrivileges(token, False, [(luid, win32con.SE_PRIVILEGE_ENABLED)])
        if win32api.GetLastError() != _ERROR_NOT_ALL_ASSIGNED:
            return True
    except win32security.error:
        pass
    finally:
        if token is not None:
            token.Close()
    leave_thread_privilege()
    return False


def leave_thread_privilege() -> None:
    """Deja de suplantar el token propio (``RevertToSelf``): el hilo vuelve a los privilegios del proceso."""
    win32security.RevertToSelf()


def is_elevated() -> bool:
    """Indica si el token del proceso está elevado (TokenElevation)."""
    token = _open_token()
    try:
        return bool(
            win32security.GetTokenInformation(token, win32security.TokenElevation)
        )
    finally:
        token.Close()


def is_local_system() -> bool:
    """Indica si el proceso se ejecuta como LocalSystem (S-1-5-18)."""
    token = _open_token()
    try:
        sid, _attrs = win32security.GetTokenInformation(token, win32security.TokenUser)
        return str(win32security.ConvertSidToStringSid(sid)) == _SYSTEM_SID
    finally:
        token.Close()
