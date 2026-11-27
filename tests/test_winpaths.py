"""Pruebas de tangie.common.winpaths."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

from tangie.common import winpaths

_ROOT = str(Path(__file__).resolve().parent.parent)

_CHILD = (
    "import sys; sys.path.insert(0, sys.argv[1]);"
    "from tangie.common import winpaths as w;"
    "print(w.program_data_dir()); print(w.program_files_dir());"
    "print(w.system_dir()); print(w.windows_dir())"
)


@pytest.mark.parametrize(
    "func",
    [
        winpaths.program_data_dir,
        winpaths.program_files_dir,
        winpaths.system_dir,
        winpaths.windows_dir,
    ],
)
def test_devuelve_directorios_existentes(func) -> None:
    ruta = func()
    assert os.path.isabs(ruta)
    assert os.path.isdir(ruta)


def test_ignora_variables_de_entorno() -> None:
    esperado = [
        winpaths.program_data_dir(),
        winpaths.program_files_dir(),
        winpaths.system_dir(),
        winpaths.windows_dir(),
    ]
    env = {
        **os.environ,
        "ALLUSERSPROFILE": r"Z:\x",
        "ProgramData": r"Z:\x",
        "SystemRoot": r"Z:\w",
    }
    res = subprocess.run(
        [sys.executable, "-I", "-c", _CHILD, _ROOT],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    assert res.stdout.splitlines() == esperado


def test_system_executable_valido() -> None:
    ruta = winpaths.system_executable("sc.exe")
    assert ruta.lower().endswith("system32\\sc.exe")
    assert os.path.isabs(ruta)


@pytest.mark.parametrize(
    "nombre",
    ["..\\x.exe", "a/b.exe", "C:\\x.exe", "", "..", ".", "a\\b.exe", "sc.exe.", "sc.exe "],
)
def test_system_executable_rechaza_nombres_invalidos(nombre: str) -> None:
    with pytest.raises(ValueError):
        winpaths.system_executable(nombre)


def test_system_executable_inexistente() -> None:
    with pytest.raises(FileNotFoundError):
        winpaths.system_executable("no_existe_tangie.exe")


def test_systemdrive_falso_falla_cerrado_o_no_cambia() -> None:
    """SHGetKnownFolderPath expande SystemDrive; nunca debe devolverse una ruta falsa."""
    esperado = winpaths.program_data_dir()
    res = subprocess.run(
        [sys.executable, "-I", "-c", _CHILD, _ROOT],
        env={**os.environ, "SystemDrive": "Z:"},
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode == 0:
        assert res.stdout.splitlines()[0] == esperado
    else:
        assert "OSError" in res.stderr


def test_systemdrive_apunta_a_directorio_temporal(tmp_path) -> None:
    esperado = winpaths.program_data_dir()
    res = subprocess.run(
        [sys.executable, "-I", "-c", _CHILD, _ROOT],
        env={**os.environ, "SystemDrive": str(tmp_path)},
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode == 0:
        assert res.stdout.splitlines()[0] == esperado
    else:
        assert "OSError" in res.stderr


def _simular(monkeypatch, ruta: str, windows: str = "C:" + chr(92) + "Windows") -> None:
    monkeypatch.setattr(winpaths, "_known_folder", lambda fid, nombre: ruta)
    monkeypatch.setattr(winpaths, "windows_dir", lambda: windows)


_BS = chr(92)


@pytest.mark.parametrize(
    "ruta",
    [
        _BS * 2 + "srv" + _BS + "share" + _BS + "PF",  # UNC
        "Z:" + _BS + "Program Files",  # otra unidad
        "C:" + _BS + "x" + _BS + "Program Files",  # no es hija de la raíz
        "Program Files",  # relativa
        "",
    ],
)
def test_program_files_rechaza_rutas_no_fiables(monkeypatch, ruta) -> None:
    _simular(monkeypatch, ruta)
    with pytest.raises(OSError):
        winpaths.program_files_dir()


def test_program_files_acepta_ruta_valida_simulada(monkeypatch) -> None:
    ruta = "c:" + _BS + "Program Files"
    _simular(monkeypatch, ruta)
    assert winpaths.program_files_dir() == ruta


def test_program_files_rechaza_proceso_de_32_bits(monkeypatch) -> None:
    _simular(monkeypatch, "C:" + _BS + "Program Files")
    monkeypatch.setattr(winpaths.struct, "calcsize", lambda fmt: 4)
    with pytest.raises(OSError):
        winpaths.program_files_dir()


def test_program_data_rechaza_ruta_unc_simulada(monkeypatch) -> None:
    _simular(monkeypatch, _BS * 2 + "srv" + _BS + "PD")
    with pytest.raises(OSError):
        winpaths.program_data_dir()


def test_load_system_dll_usa_busqueda_en_system32() -> None:
    dll = winpaths.load_system_dll("kernel32")
    assert dll.GetCurrentProcessId() > 0


@pytest.mark.parametrize(
    "ruta",
    [
        "C:" + _BS + ".",
        "C:" + _BS + "..",
        "C:" + _BS + "Program Files.",
        "C:" + _BS + "Program Files ",
        "C:" + _BS + "x" + _BS + ".." + _BS + "Program Files",
        "C:" + _BS + _BS + "Program Files",
        "C:" + _BS + "./Program Files",
    ],
)
def test_rutas_no_canonicas_se_rechazan(monkeypatch, ruta) -> None:
    _simular(monkeypatch, ruta)
    with pytest.raises(OSError):
        winpaths.program_files_dir()
    with pytest.raises(OSError):
        winpaths.program_data_dir()


def test_ruta_con_barra_final_valida_se_acepta(monkeypatch) -> None:
    _simular(monkeypatch, "C:" + _BS + "Program Files" + _BS)
    assert winpaths.program_files_dir() == "C:" + _BS + "Program Files" + _BS


def test_variables_de_entorno_manipuladas_no_afectan_a_las_carpetas() -> None:
    """SHGetKnownFolderPath no debe obedecer ProgramFiles/ProgramW6432/ProgramData del entorno."""
    esperado = [winpaths.program_files_dir(), winpaths.program_data_dir()]
    evil = "C:" + _BS + "Evil"
    env = {
        **os.environ,
        "ProgramFiles": evil,
        "ProgramW6432": evil,
        "ALLUSERSPROFILE": evil,
        "ProgramData": evil,
    }
    res = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            "import sys; sys.path.insert(0, sys.argv[1]);"
            "from tangie.common import winpaths as w;"
            "print(w.program_files_dir()); print(w.program_data_dir())",
            _ROOT,
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    assert res.stdout.splitlines() == esperado
