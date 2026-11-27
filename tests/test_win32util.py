"""Pruebas de tangie.common.win32util."""

import hashlib
import os

import pytest

from tangie.common import acl, win32util
from tangie.common.win32util import (
    AuthenticodeResult,
    is_trusted_microsoft_binary,
    sha256_handle_file,
    sha256_open_file,
    verify_authenticode,
)
from tangie.common.winpaths import program_data_dir, program_files_dir

TRUST_E_NOSIGNATURE = 0x800B0100


@pytest.fixture
def sin_comprobar_sd(monkeypatch):
    """Anula SOLO la comprobación de propietario/DACL (los temporales son del usuario)."""
    monkeypatch.setattr(acl, "_check_sd", lambda sd, label: None)


# --- Hash ---------------------------------------------------------------------
def test_sha256_handle_file_coincide_con_hashlib(tmp_path, sin_comprobar_sd) -> None:
    datos = os.urandom(3 * 1024 * 1024 + 17)
    f = tmp_path / "f.bin"
    f.write_bytes(datos)
    esperado = hashlib.sha256(datos).hexdigest().upper()
    assert sha256_handle_file(str(f), str(tmp_path)) == esperado


def test_sha256_handle_file_vacio(tmp_path, sin_comprobar_sd) -> None:
    f = tmp_path / "v.bin"
    f.write_bytes(b"")
    assert sha256_handle_file(str(f), str(tmp_path)) == hashlib.sha256(b"").hexdigest().upper()


def test_sha256_handle_file_excede_maximo(tmp_path, sin_comprobar_sd) -> None:
    f = tmp_path / "f.bin"
    f.write_bytes(b"x" * 100)
    assert sha256_handle_file(str(f), str(tmp_path), max_bytes=100)
    with pytest.raises(ValueError):
        sha256_handle_file(str(f), str(tmp_path), max_bytes=99)


def test_sha256_handle_file_rechaza_ruta_insegura(tmp_path) -> None:
    f = tmp_path / "f.bin"
    f.write_bytes(b"x")
    with pytest.raises(acl.InsecurePathError):
        sha256_handle_file(str(f), str(tmp_path))  # sin anular: ACL de usuario


def test_sha256_handle_file_rechaza_fuera_de_la_raiz(tmp_path, sin_comprobar_sd) -> None:
    (tmp_path / "a").mkdir()
    f = tmp_path / "f.bin"
    f.write_bytes(b"x")
    with pytest.raises(acl.InsecurePathError):
        sha256_handle_file(str(f), str(tmp_path / "a"))


def test_sha256_open_file_lee_por_bloques(tmp_path) -> None:
    f = tmp_path / "f.bin"
    f.write_bytes(b"abc" * 1000)
    with open(f, "rb") as fh:
        assert sha256_open_file(fh, 4000) == hashlib.sha256(b"abc" * 1000).hexdigest().upper()
    with open(f, "rb") as fh, pytest.raises(ValueError):
        sha256_open_file(fh, 2999)


@pytest.mark.parametrize("malo", [-1, True, "10", 1.5])
def test_sha256_open_file_max_bytes_invalido(tmp_path, malo) -> None:
    f = tmp_path / "f.bin"
    f.write_bytes(b"x")
    with open(f, "rb") as fh, pytest.raises(ValueError):
        sha256_open_file(fh, malo)


# --- Authenticode -------------------------------------------------------------
def test_pe_real_sin_firma_da_nosignature(tmp_path) -> None:
    import shutil

    import psutil._psutil_windows as modulo  # extensión PE real y sin firma

    copia = tmp_path / "sin_firma.dll"
    shutil.copyfile(modulo.__file__, copia)
    res = verify_authenticode(str(copia))
    if res.status == 0:
        pytest.skip("La extensión de psutil de esta instalación está firmada.")
    assert res.valid is False
    assert res.status == TRUST_E_NOSIGNATURE
    assert res.signer_subject is None and res.root_thumbprint_sha1 is None
    assert res.is_microsoft_root is False
    assert is_trusted_microsoft_binary(res) is False


@pytest.mark.parametrize("contenido", [bytes(202), b"texto plano", b"M"])
def test_archivo_no_pe_se_rechaza(tmp_path, contenido) -> None:
    f = tmp_path / "no_pe.exe"
    f.write_bytes(contenido)
    with pytest.raises(ValueError):
        verify_authenticode(str(f))
    with pytest.raises(ValueError):
        win32util.verify_file(str(f))


def test_script_ps1_se_rechaza_como_no_pe(tmp_path) -> None:
    f = tmp_path / "s.ps1"
    f.write_text("Write-Host hola")
    with pytest.raises(ValueError):
        verify_authenticode(str(f))


def test_archivo_inexistente_lanza_oserror(tmp_path) -> None:
    with pytest.raises(OSError):
        verify_authenticode(str(tmp_path / "no_existe.exe"))


def test_ruta_con_nul_lanza_oserror(tmp_path) -> None:
    with pytest.raises(OSError):
        verify_authenticode(str(tmp_path / "a") + chr(0) + "b.exe")


def test_resultado_inmutable() -> None:
    res = AuthenticodeResult(False, 1, None, None, False)
    with pytest.raises(Exception):
        res.valid = True  # type: ignore[misc]


def test_huellas_de_raices_microsoft() -> None:
    assert win32util.MICROSOFT_ROOT_THUMBPRINTS_SHA1 == frozenset(
        {
            "3B1EFD3A66EA28B16697394703A72CA340A05BD5",
            "8F43288AD272F3103B6FB1428485EA3014C0BCFE",
        }
    )


@pytest.mark.parametrize(
    "valid,root,subject,esperado",
    [
        (True, True, "Microsoft Corporation", True),
        (False, True, "Microsoft Corporation", False),
        (True, False, "Microsoft Corporation", False),
        (True, True, "Microsoft Corporation Falsa", False),
        (True, True, "Microsoft Windows Publisher", False),  # no está en el conjunto por defecto
        (True, True, None, False),
    ],
)
def test_is_trusted_microsoft_binary(valid, root, subject, esperado) -> None:
    res = AuthenticodeResult(valid, 0 if valid else 1, subject, "AB" * 20, root)
    assert is_trusted_microsoft_binary(res) is esperado


@pytest.mark.parametrize(
    "valid,root,subject,esperado",
    [
        (True, True, "Microsoft Windows Publisher", True),
        (False, True, "Microsoft Windows Publisher", False),
        (True, False, "Microsoft Windows Publisher", False),
        (True, True, "Microsoft Windows Publisher Falso", False),
        (True, True, "Microsoft Corporation", False),  # el parámetro sustituye al conjunto
        (True, True, None, False),
    ],
)
def test_is_trusted_microsoft_binary_con_firmantes_permitidos(valid, root, subject, esperado) -> None:
    res = AuthenticodeResult(valid, 0 if valid else 1, subject, "AB" * 20, root)
    assert is_trusted_microsoft_binary(res, allowed_subjects={"Microsoft Windows Publisher"}) is esperado


def _candidatos() -> list[str]:
    """Binarios de Microsoft con firma embebida habituales (el primero válido se usa)."""
    out: list[str] = []
    try:
        pf = program_files_dir()
        pd = program_data_dir()
    except OSError:
        return out
    out.append(os.path.join(pf, "Microsoft GameInput", "x64", "GameInputRedistService.exe"))
    plataforma = os.path.join(pd, "Microsoft", "Windows Defender", "Platform", "CurrentVersion")
    out.append(os.path.join(plataforma, "MpCmdRun.exe"))
    out.append(os.path.join(plataforma, "MsMpEng.exe"))
    return [c for c in out if os.path.isfile(c)]


def test_binario_microsoft_con_firma_embebida() -> None:
    for ruta in _candidatos():
        res = verify_authenticode(ruta)
        if res.valid:
            assert res.status == 0
            assert res.is_microsoft_root is True
            assert res.root_thumbprint_sha1 in win32util.MICROSOFT_ROOT_THUMBPRINTS_SHA1
            assert res.signer_subject and "Microsoft" in res.signer_subject
            return
    pytest.skip("No hay ningún binario Microsoft con firma embebida verificable en esta máquina.")


def test_revocacion_solo_cache_no_rompe_firma_valida() -> None:
    for ruta in _candidatos():
        base = verify_authenticode(ruta)
        if base.valid:
            res = verify_authenticode(ruta, check_revocation=True)
            # Sin red, la revocación solo desde caché puede no ser concluyente: nunca debe
            # lanzar y, si es válida, debe coincidir con el resultado sin revocación.
            if res.valid:
                assert res.signer_subject == base.signer_subject
                assert res.root_thumbprint_sha1 == base.root_thumbprint_sha1
            return
    pytest.skip("No hay ningún binario Microsoft con firma embebida verificable en esta máquina.")


def test_binario_modificado_invalida_la_firma(tmp_path) -> None:
    for ruta in _candidatos():
        if verify_authenticode(ruta).valid and os.path.getsize(ruta) < 64 * 1024 * 1024:
            copia = tmp_path / "copia.exe"
            with open(ruta, "rb") as fh:
                datos = bytearray(fh.read())
            datos[1024] ^= 0xFF  # altera el contenido firmado
            copia.write_bytes(bytes(datos))
            res = verify_authenticode(str(copia))
            assert res.valid is False and res.status != 0
            assert res.is_microsoft_root is False
            return
    pytest.skip("No hay ningún binario Microsoft con firma embebida verificable en esta máquina.")


def test_close_y_handle_liberados_ante_excepcion(tmp_path) -> None:
    """CLOSE se invoca aunque la verificación falle y el archivo queda libre."""
    import os
    import shutil
    from unittest import mock

    from tangie.common import win32util as w

    destino = tmp_path / "copia.exe"
    shutil.copy(os.path.join(os.environ["SystemRoot"], "System32", "notepad.exe"), destino)
    wintrust, crypt32 = w._declare_apis()
    acciones: list[int] = []

    class _Falso:
        def __getattr__(self, nombre):
            return getattr(wintrust, nombre)

        def WinVerifyTrust(self, hwnd, guid, data):
            acciones.append(data._obj.dwStateAction)
            if len(acciones) == 1:
                raise RuntimeError("fallo simulado")
            return wintrust.WinVerifyTrust(hwnd, guid, data)

    with mock.patch.object(w, "_declare_apis", lambda: (_Falso(), crypt32)):
        with pytest.raises(RuntimeError):
            w.verify_authenticode(str(destino))
    assert acciones == [1, 2]
    destino.unlink()  # no debe quedar ningún handle abierto


# --- Endurecimiento SEC-01..SEC-05, SEC-09 ------------------------------------------
_BS = chr(92)


def _rutas_peligrosas() -> list[str]:
    return [
        _BS * 2 + "127.0.0.1" + _BS + "share" + _BS + "x.exe",  # UNC
        "//127.0.0.1/share/x.exe",
        _BS * 2 + "." + _BS + "pipe" + _BS + "tangie_x",
        _BS * 2 + "?" + _BS + "GLOBALROOT" + _BS + "Device" + _BS + "x",
        _BS + "??" + _BS + "C:" + _BS + "Windows" + _BS + "notepad.exe",
        "notepad.exe",
        "foo" + _BS + "bar.exe",
        "C:foo.exe",
        "C:" + _BS + "Windows" + _BS + "notepad.exe" + chr(0) + "x",
        "C:" + _BS + "Windows" + _BS + "notepad.exe:stream",
        "",
    ]


@pytest.mark.parametrize("ruta", _rutas_peligrosas())
def test_rutas_no_locales_se_rechazan_antes_de_abrir(ruta, monkeypatch) -> None:
    def no_debe_llamarse(*a, **k):
        raise AssertionError("CreateFile no debe invocarse")

    monkeypatch.setattr(win32util.win32file, "CreateFile", no_debe_llamarse)
    with pytest.raises(OSError):
        verify_authenticode(ruta)
    with pytest.raises(OSError):
        win32util.verify_file(ruta)


def test_unidad_no_fija_se_rechaza(monkeypatch) -> None:
    class _K:
        class GetDriveTypeW:
            argtypes = None
            restype = None

            def __new__(cls, ruta):
                return 4  # DRIVE_REMOTE

    monkeypatch.setattr(win32util, "load_system_dll", lambda n: _K)
    with pytest.raises(OSError):
        win32util._validate_local_path("Z:" + _BS + "x.exe")


def test_directorio_se_rechaza(tmp_path) -> None:
    with pytest.raises(OSError):
        verify_authenticode(str(tmp_path))


def test_junction_se_rechaza(tmp_path) -> None:
    import subprocess

    real = tmp_path / "real"
    real.mkdir()
    enlace = tmp_path / "j"
    res = subprocess.run(
        ["cmd.exe", "/c", "mklink", "/J", str(enlace), str(real)], capture_output=True, check=False
    )
    if res.returncode != 0:
        pytest.skip("No se pudo crear la unión (junction).")
    with pytest.raises(OSError):
        verify_authenticode(str(enlace))


def test_symlink_a_archivo_se_rechaza(tmp_path) -> None:
    destino = tmp_path / "t.exe"
    destino.write_bytes(b"MZ" + bytes(100))
    enlace = tmp_path / "l.exe"
    try:
        os.symlink(destino, enlace)
    except OSError:
        pytest.skip("Crear enlaces simbólicos requiere privilegio.")
    with pytest.raises(OSError, match="reanálisis"):
        verify_authenticode(str(enlace))


def _pe_sin_firma(tmp_path):
    import shutil

    import psutil._psutil_windows as modulo

    copia = tmp_path / "pe.dll"
    shutil.copyfile(modulo.__file__, copia)
    return copia


def test_hardlink_se_informa_con_links(tmp_path) -> None:
    pe = _pe_sin_firma(tmp_path)
    assert win32util.verify_file(str(pe)).links == 1
    os.link(pe, tmp_path / "otro.dll")
    vf = win32util.verify_file(str(pe))
    assert vf.links == 2
    assert vf.final_path.lower().endswith("pe.dll")


def test_verify_file_hash_y_firma_del_mismo_handle() -> None:
    for ruta in _candidatos():
        vf = win32util.verify_file(ruta)
        if vf.authenticode.valid:
            with open(ruta, "rb") as fh:
                datos = fh.read()
            assert vf.sha256 == hashlib.sha256(datos).hexdigest().upper()
            assert vf.size == len(datos)
            assert vf.authenticode.is_microsoft_root is True
            assert vf.final_path.lower().endswith(os.path.basename(ruta).lower())
            return
    pytest.skip("No hay ningún binario Microsoft con firma embebida verificable en esta máquina.")


def test_verify_file_respeta_max_bytes(tmp_path) -> None:
    pe = _pe_sin_firma(tmp_path)
    with pytest.raises(ValueError):
        win32util.verify_file(str(pe), max_bytes=10)
    opened = win32util._open_for_trust(str(pe))
    try:
        with pytest.raises(ValueError):
            win32util._sha256_handle(opened.handle, 10)
    finally:
        opened.handle.Close()


def test_verify_file_resultado_inmutable(tmp_path) -> None:
    vf = win32util.verify_file(str(_pe_sin_firma(tmp_path)))
    with pytest.raises(Exception):
        vf.sha256 = "x"  # type: ignore[misc]


def test_declare_apis_se_cachea() -> None:
    assert win32util._declare_apis() is win32util._declare_apis()


def test_archivo_se_libera_tras_rechazo_pe(tmp_path) -> None:
    f = tmp_path / "x.exe"
    f.write_bytes(b"no pe")
    with pytest.raises(ValueError):
        verify_authenticode(str(f))
    f.unlink()  # no debe quedar ningún handle abierto


# --- Endurecimiento SEC-11 y SEC-13 --------------------------
def _espiar_createfile(monkeypatch) -> list[str]:
    real = win32util.win32file.CreateFile
    rutas: list[str] = []

    def espia(ruta, *a, **k):
        rutas.append(ruta)
        return real(ruta, *a, **k)

    monkeypatch.setattr(win32util.win32file, "CreateFile", espia)
    return rutas


def _crear_junction(enlace, destino) -> None:
    import subprocess

    res = subprocess.run(
        ["cmd.exe", "/c", "mklink", "/J", str(enlace), str(destino)],
        capture_output=True,
        check=False,
    )
    if res.returncode != 0:
        pytest.skip("No se pudo crear la unión (junction).")


def test_ancestro_junction_se_rechaza_antes_de_abrir_el_archivo(tmp_path, monkeypatch) -> None:
    real = tmp_path / "real"
    real.mkdir()
    pe = _pe_sin_firma(real)
    _crear_junction(tmp_path / "j", real)
    objetivo = str(tmp_path / "j" / pe.name)
    rutas = _espiar_createfile(monkeypatch)
    with pytest.raises(OSError, match="reanálisis"):
        verify_authenticode(objetivo)
    assert objetivo not in rutas  # nunca se llegó a abrir el archivo final
    assert str(tmp_path / "j") in rutas  # sí se inspeccionó el ancestro


def test_ancestro_symlink_a_unc_no_toca_la_red(tmp_path, monkeypatch) -> None:
    enlace = tmp_path / "unc"
    try:
        os.symlink(_BS * 2 + "127.0.0.1" + _BS + "c$", enlace, target_is_directory=True)
    except OSError:
        pytest.skip("Crear enlaces simbólicos requiere privilegio.")
    objetivo = str(enlace / "x.exe")
    rutas = _espiar_createfile(monkeypatch)
    with pytest.raises(OSError):
        verify_authenticode(objetivo)
    assert objetivo not in rutas


def test_ruta_nt_fuera_de_harddiskvolume_se_rechaza_y_cierra(tmp_path, monkeypatch) -> None:
    pe = _pe_sin_firma(tmp_path)
    real = win32util.win32file.GetFinalPathNameByHandle

    def falsa(h, flags=0):
        if flags == 2:
            return _BS + "Device" + _BS + "Mup" + _BS + "srv" + _BS + "x.exe"
        return real(h, flags)

    monkeypatch.setattr(win32util.win32file, "GetFinalPathNameByHandle", falsa)
    with pytest.raises(OSError, match="volumen"):
        verify_authenticode(str(pe))
    pe.unlink()  # abierto sin FILE_SHARE_DELETE: falla si el handle quedó abierto


def test_nt_path_de_c_esta_en_harddiskvolume() -> None:
    ruta = os.path.join(os.environ["SystemRoot"], "System32", "notepad.exe")
    opened = win32util._open_for_trust(ruta)
    try:
        nt = win32util.win32file.GetFinalPathNameByHandle(opened.handle, 2)
    finally:
        opened.handle.Close()
    assert nt.lower().startswith(_BS.lower() + "device" + _BS + "harddiskvolume")


def test_binario_de_system32_sigue_verificando_sus_ancestros() -> None:
    ruta = os.path.join(os.environ["SystemRoot"], "System32", "notepad.exe")
    res = verify_authenticode(ruta)  # catálogo: no es válido, pero la apertura es admisible
    assert res.status == TRUST_E_NOSIGNATURE


@pytest.mark.parametrize("malo", [-1, True, "10", 1.5, None])
def test_max_bytes_se_valida_antes_de_abrir(malo, tmp_path, monkeypatch) -> None:
    def no_debe_llamarse(*a, **k):
        raise AssertionError("CreateFile no debe invocarse")

    monkeypatch.setattr(win32util.win32file, "CreateFile", no_debe_llamarse)
    ruta = str(tmp_path / "x.exe")
    with pytest.raises(ValueError):
        win32util.verify_file(ruta, max_bytes=malo)
    with pytest.raises(ValueError):
        verify_authenticode(ruta, max_bytes=malo)


def test_verify_authenticode_rechaza_archivo_mayor_que_max_bytes(tmp_path) -> None:
    pe = _pe_sin_firma(tmp_path)
    with pytest.raises(ValueError):
        verify_authenticode(str(pe), max_bytes=10)
    assert verify_authenticode(str(pe), max_bytes=os.path.getsize(pe)).status == TRUST_E_NOSIGNATURE


@pytest.mark.parametrize(
    "nombre",
    ["CON", "con.exe", "NUL.txt", "PRN", "AUX.dll", "COM1", "lpt9.exe", "COM" + chr(0xB9),
     "LPT" + chr(0xB2) + ".exe", "CONIN$", "CONOUT$.exe", "CON.", "CON ", "con .exe", "COM0"],
)
def test_nombres_dos_reservados_se_rechazan(nombre, monkeypatch) -> None:
    def no_debe_llamarse(*a, **k):
        raise AssertionError("CreateFile no debe invocarse")

    monkeypatch.setattr(win32util.win32file, "CreateFile", no_debe_llamarse)
    with pytest.raises(OSError, match="reservado"):
        verify_authenticode("C:" + _BS + "Windows" + _BS + nombre)


@pytest.mark.parametrize(
    "sufijo",
    [["nul", "."], ["con", "..", "con"], ["x", "..", "AUX.txt"]],
)
def test_reservado_tras_normalizar_se_rechaza(sufijo, monkeypatch) -> None:
    def no_debe_llamarse(*a, **k):
        raise AssertionError("CreateFile no debe invocarse")

    monkeypatch.setattr(win32util.win32file, "CreateFile", no_debe_llamarse)
    ruta = _BS.join(["C:", "Windows", *sufijo])
    with pytest.raises(OSError, match="reservado"):
        verify_authenticode(ruta)


def test_nombre_parecido_a_reservado_no_se_rechaza_por_error() -> None:
    win32util._validate_local_path("C:" + _BS + "Windows" + _BS + "console.exe")
    win32util._validate_local_path("C:" + _BS + "Windows" + _BS + "COM10.exe")
