"""Pruebas de tangie.common.acl."""

import os
import shutil
import subprocess
import uuid

import pytest
import win32security

from tangie.common import acl
from tangie.common.privileges import is_elevated
from tangie.common.winpaths import system_dir, windows_dir


@pytest.fixture
def sin_comprobar_sd(monkeypatch):
    """Anula SOLO la comprobacion de propietario/DACL (los temporales son del usuario).

    Las comprobaciones de enlaces, tipo y hardlinks siguen activas.
    """
    monkeypatch.setattr(acl, "_check_sd", lambda sd, label: None)


def _junction(enlace, destino) -> None:
    res = subprocess.run(
        ["cmd.exe", "/c", "mklink", "/J", str(enlace), str(destino)],
        capture_output=True,
        check=False,
    )
    if res.returncode != 0:
        pytest.skip("No se pudo crear la unión (junction).")


def test_tmp_path_de_usuario_es_inseguro(tmp_path) -> None:
    with pytest.raises(acl.InsecurePathError):
        acl.verify_secure_path(str(tmp_path))


def test_ruta_inexistente(tmp_path) -> None:
    with pytest.raises(acl.InsecurePathError):
        acl.verify_secure_path(str(tmp_path / "no_existe"))


def test_system32_es_seguro() -> None:
    assert os.path.normcase(system_dir()) == os.path.normcase(
        os.path.join(windows_dir(), "System32")
    )
    acl.verify_secure_path(system_dir())
    acl.verify_secure_chain(os.path.join(system_dir(), "sc.exe"), windows_dir())


def test_cadena_fuera_de_la_raiz(tmp_path) -> None:
    otra = tmp_path / "otra"
    otra.mkdir()
    with pytest.raises(acl.InsecurePathError):
        acl.verify_secure_chain(str(otra), str(tmp_path / "base"))


def test_cadena_valida_con_comprobacion_anulada(tmp_path, sin_comprobar_sd) -> None:
    (tmp_path / "a" / "b").mkdir(parents=True)
    f = tmp_path / "a" / "b" / "f.txt"
    f.write_text("x")
    acl.verify_secure_chain(str(f), str(tmp_path))


def test_cadena_detecta_junction_intermedia(tmp_path, sin_comprobar_sd) -> None:
    real = tmp_path / "real"
    real.mkdir()
    (real / "f.txt").write_text("x")
    raiz = tmp_path / "raiz"
    raiz.mkdir()
    _junction(raiz / "j", real)
    with pytest.raises(acl.InsecurePathError):
        acl.verify_secure_chain(str(raiz / "j" / "f.txt"), str(raiz))


def test_open_verified_read_rechaza_sin_comprobacion_real(tmp_path) -> None:
    f = tmp_path / "f.txt"
    f.write_text("x")
    with pytest.raises(acl.InsecurePathError):
        acl.open_verified_read(str(f), str(tmp_path))


def test_open_verified_read_lee(tmp_path, sin_comprobar_sd) -> None:
    f = tmp_path / "f.txt"
    f.write_bytes(b"hola")
    with acl.open_verified_read(str(f), str(tmp_path)) as fh:
        assert fh.read() == b"hola"


def test_open_verified_read_rechaza_hardlink(tmp_path, sin_comprobar_sd) -> None:
    f = tmp_path / "f.txt"
    f.write_text("x")
    try:
        os.link(str(f), str(tmp_path / "g.txt"))
    except OSError:
        pytest.skip("No se pudo crear un enlace físico.")
    with pytest.raises(acl.InsecurePathError):
        acl.open_verified_read(str(f), str(tmp_path))


def test_open_verified_read_rechaza_directorio_y_enlace(tmp_path, sin_comprobar_sd) -> None:
    (tmp_path / "d").mkdir()
    with pytest.raises(acl.InsecurePathError):
        acl.open_verified_read(str(tmp_path / "d"), str(tmp_path))
    real = tmp_path / "real"
    real.mkdir()
    (real / "f.txt").write_text("x")
    _junction(tmp_path / "j", real)
    with pytest.raises(acl.InsecurePathError):
        acl.open_verified_read(str(tmp_path / "j" / "f.txt"), str(tmp_path))


def test_open_verified_read_no_permite_escritura_concurrente(tmp_path, sin_comprobar_sd) -> None:
    f = tmp_path / "f.txt"
    f.write_bytes(b"hola")
    with acl.open_verified_read(str(f), str(tmp_path)):
        with pytest.raises(OSError):
            open(f, "ab")


def test_descriptor_de_seguridad_protegido_y_heredable() -> None:
    sd, dacl = acl._build_security_descriptor(allow_users_read=False)
    assert sd.GetSecurityDescriptorControl()[0] & win32security.SE_DACL_PROTECTED
    assert sd.GetSecurityDescriptorOwner() == acl._SID_ADMINS
    assert dacl.GetAceCount() == 2
    inherit = win32security.OBJECT_INHERIT_ACE | win32security.CONTAINER_INHERIT_ACE
    sids = []
    for i in range(dacl.GetAceCount()):
        (_t, flags), _mask, sid = dacl.GetAce(i)
        assert flags & inherit == inherit
        sids.append(sid)
    assert acl._SID_SYSTEM in sids and acl._SID_ADMINS in sids
    _, dacl3 = acl._build_security_descriptor(allow_users_read=True)
    assert dacl3.GetAceCount() == 3


def test_secure_directory_fuera_de_la_raiz(tmp_path) -> None:
    with pytest.raises(acl.InsecurePathError):
        acl.secure_directory(str(tmp_path / "x"), root=str(tmp_path / "otra"))


@pytest.mark.skipif(is_elevated(), reason="Solo aplica sin elevación.")
def test_secure_directory_requiere_elevacion(tmp_path) -> None:
    with pytest.raises(PermissionError):
        acl.secure_directory(str(tmp_path / "x"), root=str(tmp_path))


@pytest.mark.skipif(is_elevated(), reason="Solo aplica sin elevación.")
def test_secure_directory_preexistente_sin_elevacion(tmp_path) -> None:
    (tmp_path / "x").mkdir()
    with pytest.raises(PermissionError):
        acl.secure_directory(str(tmp_path / "x"), root=str(tmp_path))
    assert not (tmp_path / "x").is_junction()


@pytest.mark.elevated
@pytest.mark.skipif(not is_elevated(), reason="Requiere elevación.")
def test_secure_directory_elevado(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(acl, "_verify_anchor", lambda root: None)
    # El propietario predeterminado de un admin elevado es Administradores y los
    # temporales heredan ACE de usuario, por lo que se usa una raíz anulada.
    destino = os.path.join(str(tmp_path), "seguro-" + uuid.uuid4().hex)
    try:
        acl.secure_directory(destino, root=str(tmp_path))
        acl.verify_secure_chain(destino, destino)
    finally:
        shutil.rmtree(destino, ignore_errors=True)


@pytest.mark.elevated
@pytest.mark.skipif(not is_elevated(), reason="Requiere elevación.")
def test_secure_directory_preexistente_con_enlace_falla(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(acl, "_verify_anchor", lambda root: None)
    real = tmp_path / "real"
    real.mkdir()
    previo = tmp_path / "previo"
    previo.mkdir()
    _junction(previo / "j", real)
    with pytest.raises(acl.InsecurePathError):
        acl.secure_directory(str(previo), root=str(tmp_path))


def test_ancla_programdata_valida() -> None:
    from tangie.common.winpaths import program_data_dir

    acl._verify_anchor(os.path.abspath(program_data_dir()))


def test_programdata_no_es_destino_valido() -> None:
    from tangie.common.winpaths import program_data_dir

    pd = program_data_dir()
    with pytest.raises(acl.InsecurePathError):
        acl.verify_secure_chain(pd, pd)
    with pytest.raises(acl.InsecurePathError):
        acl.verify_secure_path(pd)


def test_anchor_sd_rechaza_escritura_de_usuarios() -> None:
    def sd_con(mask: int):
        dacl = win32security.ACL()
        dacl.AddAccessAllowedAce(win32security.ACL_REVISION, mask, acl._SID_SYSTEM)
        dacl.AddAccessAllowedAce(win32security.ACL_REVISION, mask, acl._SID_USERS)
        sd = win32security.SECURITY_DESCRIPTOR()
        sd.SetSecurityDescriptorOwner(acl._SID_ADMINS, False)
        sd.SetSecurityDescriptorDacl(True, dacl, False)
        return sd

    acl._check_anchor_sd(sd_con(acl.con.FILE_ADD_SUBDIRECTORY | acl.con.FILE_ADD_FILE), "x")
    for peligroso in (acl.con.DELETE, acl.con.WRITE_DAC, acl.con.FILE_DELETE_CHILD, acl.con.GENERIC_ALL):
        with pytest.raises(acl.InsecurePathError):
            acl._check_anchor_sd(sd_con(peligroso), "x")


def test_verify_secure_path_archivo(tmp_path, sin_comprobar_sd) -> None:
    f = tmp_path / "f.txt"
    f.write_text("x")
    acl.verify_secure_path(str(f))
    os.link(str(f), str(tmp_path / "g.txt"))
    with pytest.raises(acl.InsecurePathError):
        acl.verify_secure_path(str(f))


def test_verify_secure_path_archivo_de_usuario_inseguro(tmp_path) -> None:
    f = tmp_path / "f.txt"
    f.write_text("x")
    with pytest.raises(acl.InsecurePathError):
        acl.verify_secure_path(str(f))


def test_tope_de_entradas_del_arbol(tmp_path, sin_comprobar_sd, monkeypatch) -> None:
    monkeypatch.setattr(acl, "_MAX_TREE_ENTRIES", 3)
    for i in range(5):
        (tmp_path / f"f{i}").write_text("x")
    with pytest.raises(acl.InsecurePathError):
        acl._check_tree(str(tmp_path), [0])


def test_arbol_valida_sd_completo_de_hijos(tmp_path, monkeypatch) -> None:
    (tmp_path / "f").write_text("x")
    with pytest.raises(acl.InsecurePathError):  # propietario/ACE de usuario
        acl._check_tree(str(tmp_path), [0])


def test_open_verified_read_cierra_fd_si_fdopen_falla(tmp_path, sin_comprobar_sd, monkeypatch) -> None:
    f = tmp_path / "f.txt"
    f.write_text("x")
    cerrados = []
    real_close = os.close
    monkeypatch.setattr(os, "close", lambda fd: (cerrados.append(fd), real_close(fd)))

    def falla(*a, **k):
        raise OSError("fdopen")

    monkeypatch.setattr(os, "fdopen", falla)
    with pytest.raises(OSError):
        acl.open_verified_read(str(f), str(tmp_path))
    assert len(cerrados) == 1


@pytest.mark.elevated
@pytest.mark.skipif(not is_elevated(), reason="Requiere elevación.")
def test_secure_directory_preexistente_con_hijo_escribible_por_usuarios(
    tmp_path, monkeypatch
) -> None:
    monkeypatch.setattr(acl, "_verify_anchor", lambda root: None)
    previo = tmp_path / "previo"
    previo.mkdir()
    limpia = acl._build_security_descriptor(False)[1]
    prot = (
        win32security.DACL_SECURITY_INFORMATION
        | win32security.PROTECTED_DACL_SECURITY_INFORMATION
    )
    win32security.SetNamedSecurityInfo(
        str(previo), win32security.SE_FILE_OBJECT, prot, None, None, limpia, None
    )
    hijo = previo / "hijo.txt"
    hijo.write_text("x")
    mala = win32security.ACL()
    for sid in (acl._SID_SYSTEM, acl._SID_ADMINS):
        mala.AddAccessAllowedAce(win32security.ACL_REVISION, acl.con.FILE_ALL_ACCESS, sid)
    mala.AddAccessAllowedAce(
        win32security.ACL_REVISION, acl.con.FILE_GENERIC_WRITE, acl._SID_USERS
    )
    win32security.SetNamedSecurityInfo(
        str(hijo), win32security.SE_FILE_OBJECT, prot, None, None, mala, None
    )
    with pytest.raises(acl.InsecurePathError):
        acl.secure_directory(str(previo), root=str(tmp_path))


def test_verify_secure_tree_valido_con_comprobacion_anulada(tmp_path, sin_comprobar_sd) -> None:
    (tmp_path / "a" / "b").mkdir(parents=True)
    (tmp_path / "a" / "f.txt").write_text("x")
    (tmp_path / "a" / "b" / "g.txt").write_text("x")
    acl.verify_secure_tree(str(tmp_path / "a"), str(tmp_path))


def test_verify_secure_tree_ejecuta_cadena_y_arbol(tmp_path, monkeypatch) -> None:
    llamadas = []
    monkeypatch.setattr(acl, "verify_secure_chain", lambda p, r: llamadas.append(("cadena", p, r)))
    monkeypatch.setattr(acl, "_check_tree", lambda p, c, depth=0: llamadas.append(("arbol", p, c)))
    acl.verify_secure_tree(str(tmp_path), str(tmp_path))
    assert [x[0] for x in llamadas] == ["cadena", "arbol"]
    assert llamadas[1][2] == [0]


def test_verify_secure_tree_fuera_de_la_raiz(tmp_path) -> None:
    with pytest.raises(acl.InsecurePathError):
        acl.verify_secure_tree(str(tmp_path / "a"), str(tmp_path / "otra"))


def test_verify_secure_tree_rechaza_hijo_inseguro(tmp_path, monkeypatch) -> None:
    # Sin anular la comprobación real, el propietario/ACE de usuario del hijo falla.
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "f.txt").write_text("x")
    monkeypatch.setattr(acl, "verify_secure_chain", lambda p, r: None)
    with pytest.raises(acl.InsecurePathError):
        acl.verify_secure_tree(str(tmp_path / "a"), str(tmp_path))


def test_verify_secure_tree_falla_cerrado_por_tope_de_entradas(
    tmp_path, sin_comprobar_sd, monkeypatch
) -> None:
    monkeypatch.setattr(acl, "_MAX_TREE_ENTRIES", 3)
    (tmp_path / "a").mkdir()
    for i in range(5):
        (tmp_path / "a" / f"f{i}").write_text("x")
    with pytest.raises(acl.InsecurePathError):
        acl.verify_secure_tree(str(tmp_path / "a"), str(tmp_path))


def test_verify_secure_tree_falla_cerrado_por_profundidad(
    tmp_path, sin_comprobar_sd, monkeypatch
) -> None:
    monkeypatch.setattr(acl, "_MAX_TREE_DEPTH", 2)
    (tmp_path / "a" / "b" / "c" / "d" / "e").mkdir(parents=True)
    with pytest.raises(acl.InsecurePathError):
        acl.verify_secure_tree(str(tmp_path / "a"), str(tmp_path))


def test_verify_secure_tree_detecta_junction_en_el_arbol(tmp_path, sin_comprobar_sd) -> None:
    real = tmp_path / "real"
    real.mkdir()
    (tmp_path / "a").mkdir()
    _junction(tmp_path / "a" / "j", real)
    with pytest.raises(acl.InsecurePathError):
        acl.verify_secure_tree(str(tmp_path / "a"), str(tmp_path))


@pytest.mark.elevated
@pytest.mark.skipif(not is_elevated(), reason="Requiere elevación.")
def test_verify_secure_tree_elevado(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(acl, "_verify_anchor", lambda root: None)
    destino = os.path.join(str(tmp_path), "seguro-" + uuid.uuid4().hex)
    try:
        acl.secure_directory(destino, root=str(tmp_path))
        with open(os.path.join(destino, "f.txt"), "w", encoding="utf-8") as fh:
            fh.write("x")
        acl.verify_secure_tree(destino, str(tmp_path))
    finally:
        shutil.rmtree(destino, ignore_errors=True)


def test_check_tree_enumera_perezosamente_y_corta_en_el_tope(
    tmp_path, sin_comprobar_sd, monkeypatch
) -> None:
    monkeypatch.setattr(acl, "_MAX_TREE_ENTRIES", 3)
    for i in range(20):
        (tmp_path / f"f{i}").write_text("x")
    real = os.scandir
    consumidas = []

    class _Espia:
        def __init__(self, ruta):
            self._cm = real(ruta)

        def __enter__(self):
            self._it = iter(self._cm.__enter__())
            return self

        def __exit__(self, *a):
            return self._cm.__exit__(*a)

        def __iter__(self):
            return self

        def __next__(self):
            e = next(self._it)
            consumidas.append(e)
            return e

    monkeypatch.setattr(acl.os, "scandir", _Espia)
    with pytest.raises(acl.InsecurePathError):
        acl._check_tree(str(tmp_path), [0])
    assert len(consumidas) == 4  # se corta al superar el tope, sin leer las 20


# --- verify_private_path (SEC-07) -------------------------------------------
def _poner_dacl(ruta, aces) -> None:
    """Sustituye el DACL (protegido) de ``ruta``; ``aces``: (sid, máscara, banderas)."""
    import ntsecuritycon as con

    dacl = win32security.ACL()
    for sid, mask, flags in aces:
        dacl.AddAccessAllowedAceEx(win32security.ACL_REVISION, flags, mask, sid)
    win32security.SetNamedSecurityInfo(
        str(ruta),
        win32security.SE_FILE_OBJECT,
        win32security.DACL_SECURITY_INFORMATION | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
        None,
        None,
        dacl,
        None,
    )
    assert con  # importado para las máscaras de los llamadores


@pytest.fixture
def sin_propietario(monkeypatch):
    """Anula solo la comprobación de propietario (los temporales son del usuario)."""
    monkeypatch.setattr(acl, "_check_owner", lambda sd, label: None)


def test_private_rechaza_tmp_de_usuario(tmp_path) -> None:
    f = tmp_path / "f.db"
    f.write_bytes(b"x")
    with pytest.raises(acl.InsecurePathError):
        acl.verify_private_path(str(f))


def test_private_es_mas_estricta_que_secure_con_lectura_para_usuarios(tmp_path, sin_propietario) -> None:
    import ntsecuritycon as con

    f = tmp_path / "f.db"
    f.write_bytes(b"x")
    _poner_dacl(
        f,
        [(acl._SID_SYSTEM, con.FILE_ALL_ACCESS, 0), (acl._SID_USERS, con.FILE_GENERIC_READ, 0)],
    )
    try:
        acl.verify_secure_path(str(f))  # lectura para Usuarios es aceptable en general
        with pytest.raises(acl.InsecurePathError, match="peligrosos"):
            acl.verify_private_path(str(f))
    finally:  # devuelve la herencia para que pytest pueda limpiar el temporal
        win32security.SetNamedSecurityInfo(
            str(f),
            win32security.SE_FILE_OBJECT,
            win32security.DACL_SECURITY_INFORMATION
            | win32security.UNPROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            win32security.ACL(),
            None,
        )


def _sd_con(aces):
    """Descriptor en memoria con un DACL dado; (sid, máscara, banderas)."""
    dacl = win32security.ACL()
    for sid, mask, flags in aces:
        dacl.AddAccessAllowedAceEx(win32security.ACL_REVISION, flags, mask, sid)
    sd = win32security.SECURITY_DESCRIPTOR()
    sd.SetSecurityDescriptorDacl(True, dacl, False)
    return sd


def test_private_acepta_solo_system_y_administradores() -> None:
    import ntsecuritycon as con

    sd = _sd_con(
        [(acl._SID_SYSTEM, con.FILE_ALL_ACCESS, 0), (acl._SID_ADMINS, con.FILE_ALL_ACCESS, 0)]
    )
    acl._check_dacl(sd, "x", acl._ANY_ACCESS)


def test_private_rechaza_cualquier_derecho_de_usuarios() -> None:
    import ntsecuritycon as con

    for mask in (con.FILE_READ_DATA, con.FILE_GENERIC_READ, con.FILE_READ_ATTRIBUTES, con.SYNCHRONIZE):
        sd = _sd_con([(acl._SID_SYSTEM, con.FILE_ALL_ACCESS, 0), (acl._SID_USERS, mask, 0)])
        with pytest.raises(acl.InsecurePathError):
            acl._check_dacl(sd, "x", acl._ANY_ACCESS)


def test_private_tolera_creator_owner_solo_heredable() -> None:
    import ntsecuritycon as con

    herencia = win32security.INHERIT_ONLY_ACE | win32security.OBJECT_INHERIT_ACE
    sd = _sd_con(
        [
            (acl._SID_SYSTEM, con.FILE_ALL_ACCESS, 0),
            (acl._SID_CREATOR_OWNER, con.FILE_ALL_ACCESS, herencia),
        ]
    )
    acl._check_dacl(sd, "x", acl._ANY_ACCESS)
    sd = _sd_con(
        [(acl._SID_SYSTEM, con.FILE_ALL_ACCESS, 0), (acl._SID_CREATOR_OWNER, con.FILE_GENERIC_READ, 0)]
    )
    with pytest.raises(acl.InsecurePathError):  # CREATOR OWNER efectivo no se tolera
        acl._check_dacl(sd, "x", acl._ANY_ACCESS)


def test_check_private_sd_exige_propietario_de_confianza() -> None:
    import ntsecuritycon as con

    sd = _sd_con([(acl._SID_SYSTEM, con.FILE_ALL_ACCESS, 0)])
    sd.SetSecurityDescriptorOwner(acl._SID_USERS, False)
    with pytest.raises(acl.InsecurePathError, match="propietario"):
        acl._check_private_sd(sd, "x")
    sd.SetSecurityDescriptorOwner(acl._SID_ADMINS, False)
    acl._check_private_sd(sd, "x")


def test_private_rechaza_enlaces_fisicos_y_ausentes(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(acl, "_check_private_sd", lambda sd, label: None)
    f = tmp_path / "f.db"
    f.write_bytes(b"x")
    acl.verify_private_path(str(f))
    os.link(f, tmp_path / "otro.db")
    with pytest.raises(acl.InsecurePathError, match="enlaces"):
        acl.verify_private_path(str(f))
    with pytest.raises(acl.InsecurePathError):
        acl.verify_private_path(str(tmp_path / "no_existe"))


def test_private_usa_su_propio_comprobador(tmp_path, monkeypatch) -> None:
    f = tmp_path / "f.db"
    f.write_bytes(b"x")
    llamadas = []
    monkeypatch.setattr(acl, "_check_sd", lambda sd, label: llamadas.append("sd"))
    monkeypatch.setattr(acl, "_check_private_sd", lambda sd, label: llamadas.append("private"))
    acl.verify_private_path(str(f))
    assert llamadas == ["private"]
    llamadas.clear()
    acl.verify_secure_path(str(f))
    assert llamadas == ["sd"]
