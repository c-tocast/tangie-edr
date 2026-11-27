"""El lanzador tools/sysmon_cli.py funciona con ``python -I`` (solo lectura: status y --help)."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LAUNCHER = ROOT / "tools" / "sysmon_cli.py"


def _run(*args: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [sys.executable, "-I", str(LAUNCHER), *args],
        cwd=str(ROOT.parent),  # fuera del repositorio: no debe depender del directorio actual
        capture_output=True, stdin=subprocess.DEVNULL, timeout=90, check=False,
    )  # fmt: skip


def test_status_arranca_con_python_i_e_imprime_la_cabecera() -> None:
    proc = _run("status")
    out = proc.stdout.decode("utf-8", "replace") + proc.stderr.decode("utf-8", "replace")
    assert "ModuleNotFoundError" not in out and "Traceback" not in out, out
    assert "tangie-sysmon.xml" in out and "esquema 4.91" in out, out
    assert proc.returncode in (0, 1)  # 1 = sin elevar / sin línea base; nunca 2 (uso) ni un fallo del intérprete


def test_help_arranca_con_python_i() -> None:
    proc = _run("--help")
    out = proc.stdout.decode("utf-8", "replace")
    assert proc.returncode == 0 and "status" in out and "apply" in out
    assert "tools" in out and "sysmon_cli.py" in out


def test_apply_sin_argumentos_obligatorios_no_ejecuta_nada() -> None:
    proc = _run("apply")  # sin --dev-source: se rechaza antes de tocar nada (y sin elevar también)
    out = proc.stdout.decode("utf-8", "replace")
    assert proc.returncode == 1 and out.count("ERROR") == 1, out
