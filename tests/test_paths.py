"""Pruebas de tangie.common.paths."""

import os
import subprocess

import pytest

from tangie.common import paths
from tangie.common.winpaths import program_data_dir


def test_safe_join_anidado(tmp_path) -> None:
    res = paths.safe_join(str(tmp_path), "a", "b\\c.txt")
    assert os.path.normcase(res).startswith(os.path.normcase(os.path.realpath(tmp_path)))
    assert os.path.normcase(res).endswith("a\\b\\c.txt")


@pytest.mark.parametrize(
    "parte",
    [
        "..",
        ".",
        "",
        "..\\x",
        "a\\..\\..\\x",
        "a/",
        "C:\\Windows",
        "C:x",
        "\\\\srv\\share\\x",
        "\\\\?\\C:\\x",
        "\\rel",
        "/rel",
        "file.txt:stream",
        "a<b",
        "a|b",
        "a?b",
        "a*b",
        'a"b',
        "a\x01b",
        "name.",
        "name ",
        "PROGRA~1",
        "CON",
        "con.txt",
        "NUL",
        "aux.log",
        "COM1",
        "lpt9.txt",
        "COM\u00b9",
        "LPT\u00b2.txt",
        "CONIN$",
        "CONOUT$",
        "COM0",
    ],
)
def test_safe_join_rechaza(tmp_path, parte: str) -> None:
    with pytest.raises(ValueError):
        paths.safe_join(str(tmp_path), parte)


def test_safe_join_nombre_parecido_a_reservado_ok(tmp_path) -> None:
    paths.safe_join(str(tmp_path), "console.txt", "COM10")


def test_safe_join_rechaza_escape_por_enlace(tmp_path) -> None:
    base = tmp_path / "base"
    fuera = tmp_path / "fuera"
    base.mkdir()
    fuera.mkdir()
    enlace = base / "enlace"
    try:
        os.symlink(str(fuera), str(enlace), target_is_directory=True)
    except OSError:
        res = subprocess.run(
            ["cmd.exe", "/c", "mklink", "/J", str(enlace), str(fuera)],
            capture_output=True,
            check=False,
        )
        if res.returncode != 0:
            pytest.skip("No se pudo crear un enlace simbólico ni una unión.")
    with pytest.raises(ValueError):
        paths.safe_join(str(base), "enlace", "x.txt")


def test_get_paths_usa_program_data() -> None:
    p = paths.get_paths()
    raiz = os.path.join(program_data_dir(), paths.APP_NAME)
    assert p.data_root == raiz
    assert p.data_dir == os.path.join(raiz, "data")
    assert p.logs_dir == os.path.join(raiz, "logs")
    assert p.config_path == os.path.join(raiz, "config.json")
    assert p.db_path == os.path.join(raiz, "data", "tangie.db")
    assert os.path.isdir(p.resources_dir)
