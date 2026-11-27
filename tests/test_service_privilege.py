"""Integración H1g: SeBackupPrivilege nunca queda activo en el token del proceso ni suplantando en un hilo."""

from __future__ import annotations

import threading

import win32api
import win32con
import win32security

from tangie.common import privileges


def _state(token, name):
    luid = win32security.LookupPrivilegeValue(None, name)
    for value, attrs in win32security.GetTokenInformation(token, win32security.TokenPrivileges):
        if value == luid:
            return bool(attrs & win32con.SE_PRIVILEGE_ENABLED)
    return None


def _proc():
    return win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)


def test_sebackup_acotado_al_hilo_y_sin_suplantacion_residual() -> None:
    before = _state(_proc(), "SeBackupPrivilege")
    out: dict = {}

    def work() -> None:
        out["ok"] = privileges.enter_thread_privilege("SeBackupPrivilege")
        if out["ok"]:
            out["inside"] = _state(win32security.OpenThreadToken(win32api.GetCurrentThread(), win32con.TOKEN_QUERY, True), "SeBackupPrivilege")
            privileges.leave_thread_privilege()
        try:
            win32security.OpenThreadToken(win32api.GetCurrentThread(), win32con.TOKEN_QUERY, True).Close()
            out["impersonating"] = True
        except win32security.error:
            out["impersonating"] = False

    t = threading.Thread(target=work)
    t.start()
    t.join(20)
    assert not t.is_alive()
    assert out["impersonating"] is False
    if before is None:  # no elevado: el token no lo posee -> ruta "no disponible"
        assert out["ok"] is False
    else:
        assert out["inside"] is True
    assert _state(_proc(), "SeBackupPrivilege") == before  # el proceso no cambió
    # el hilo principal tampoco suplanta
    try:
        win32security.OpenThreadToken(win32api.GetCurrentThread(), win32con.TOKEN_QUERY, True).Close()
        main_imp = True
    except win32security.error:
        main_imp = False
    assert main_imp is False
