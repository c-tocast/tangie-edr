"""Endurecimiento y comprobaciones de confianza del entorno de ejecución (H1g)."""

from __future__ import annotations

import os
import subprocess
import sys
import types
from pathlib import Path

import pytest

from service_support import paths_for
from tangie.common.acl import InsecurePathError
from tangie.service import runtime
from tangie.service.runtime import (
    DEFAULT_DLL_FLAGS,
    DEV_WARNING,
    HardeningError,
    UntrustedRuntimeError,
    assert_trusted_runtime,
    harden_process,
)

ROOT = Path(__file__).resolve().parent.parent


# ------------------------------------------------------------------ harden_process
def fake_kernel32(*, fail: str | None = None):
    calls: list[tuple] = []

    def make(name: str, result):
        def fn(*args):
            calls.append((name, *args))
            return 0 if fail == name else result

        return fn

    return types.SimpleNamespace(
        SetDefaultDllDirectories=make("SetDefaultDllDirectories", 1),
        SetDllDirectoryW=make("SetDllDirectoryW", 1),
        AddDllDirectory=make("AddDllDirectory", 0x1234),
    ), calls


def test_las_banderas_son_system32_aplicacion_y_usuario() -> None:
    assert DEFAULT_DLL_FLAGS == 0x800 | 0x200 | 0x400


def test_harden_sin_congelar_restringe_y_quita_el_directorio_actual() -> None:
    k, calls = fake_kernel32()
    assert harden_process(frozen=False, kernel32=k) == DEFAULT_DLL_FLAGS
    assert calls == [("SetDefaultDllDirectories", DEFAULT_DLL_FLAGS), ("SetDllDirectoryW", "")]


def test_harden_congelado_anade_el_directorio_internal() -> None:
    k, calls = fake_kernel32()
    harden_process(frozen=True, install_dir="C:\\Program Files\\Tangie-EDR", kernel32=k)
    assert calls[-1] == ("AddDllDirectory", "C:\\Program Files\\Tangie-EDR\\_internal")


@pytest.mark.parametrize("fail", ["SetDefaultDllDirectories", "SetDllDirectoryW", "AddDllDirectory"])
def test_harden_falla_cerrado(fail: str) -> None:
    k, _ = fake_kernel32(fail=fail)
    with pytest.raises(HardeningError):
        harden_process(frozen=True, install_dir="C:\\x", kernel32=k)


def test_harden_real_en_un_proceso_aparte_no_rompe_la_carga_de_pywin32(tmp_path: Path) -> None:
    script = tmp_path / "harden_check.py"
    script.write_text(
        "import sys\n"
        f"sys.path.insert(0, {str(ROOT)!r})\n"
        "from tangie.service.runtime import harden_process\n"
        "assert 'win32api' not in sys.modules and 'win32security' not in sys.modules\n"
        "harden_process(frozen=False)\n"
        "import win32api, win32security, win32service, servicemanager\n"
        "import tangie.service.core, tangie.service.service\n"
        "print('ok')\n",
        encoding="utf-8",
    )
    proc = subprocess.run(
        [sys.executable, "-I", str(script)], capture_output=True, stdin=subprocess.DEVNULL, timeout=90, check=False
    )
    assert proc.returncode == 0 and b"ok" in proc.stdout, proc.stderr.decode("utf-8", "replace")


# ------------------------------------------------------- assert_trusted_runtime
INSTALL = "C:\\Program Files\\Tangie-EDR"


def paths():
    p = paths_for("C:\\x")
    return type(p)(
        install_dir=INSTALL,
        resources_dir=INSTALL + "\\_internal\\tangie\\resources",
        data_root=p.data_root,
        data_dir=p.data_dir,
        logs_dir=p.logs_dir,
        config_path=p.config_path,
        db_path=p.db_path,
    )


def good_inputs():
    return dict(
        verify_chain=lambda path, root: None,
        verify_path=lambda path: None,
        executable=INSTALL + "\\TangieService.exe",
        program_files=lambda: "C:\\Program Files",
        sys_path=[INSTALL + "\\_internal\\base_library.zip", INSTALL + "\\_internal"],
        module_files=[INSTALL + "\\_internal\\os.pyc", INSTALL + "\\_internal\\win32\\win32api.pyd"],
    )


def test_servicio_congelado_en_instalacion_segura_es_aceptado() -> None:
    report = assert_trusted_runtime(paths(), hosted_by_scm=True, frozen=True, **good_inputs())
    assert report.mode == "servicio" and report.frozen and not report.warnings


def test_servicio_sin_congelar_se_rechaza_siempre() -> None:
    with pytest.raises(UntrustedRuntimeError, match="congelada"):
        assert_trusted_runtime(paths(), hosted_by_scm=True, frozen=False, elevated=lambda: True)


def test_install_dir_fuera_de_program_files_se_rechaza() -> None:
    seen = []

    def verify(path: str, root: str) -> None:
        seen.append((path, root))
        raise InsecurePathError("no está dentro de la raíz de confianza")

    inputs = good_inputs() | {"verify_chain": verify}
    with pytest.raises(UntrustedRuntimeError, match="no es seguro"):
        assert_trusted_runtime(paths(), hosted_by_scm=True, frozen=True, **inputs)
    assert seen == [(INSTALL, "C:\\Program Files")]


def test_install_dir_con_acl_insegura_se_rechaza() -> None:
    def verify(path: str, root: str) -> None:
        raise InsecurePathError("concede permisos peligrosos")

    with pytest.raises(UntrustedRuntimeError, match="Program Files"):
        assert_trusted_runtime(paths(), hosted_by_scm=True, frozen=True, **(good_inputs() | {"verify_chain": verify}))


def test_recursos_fuera_de_la_instalacion_se_rechazan() -> None:
    p = paths()
    bad = type(p)(**{**p.__dict__, "resources_dir": "C:\\Users\\x\\resources"})
    with pytest.raises(UntrustedRuntimeError, match="recursos"):
        assert_trusted_runtime(bad, hosted_by_scm=True, frozen=True, **good_inputs())


@pytest.mark.parametrize(
    "entry", ["C:\\Users\\x\\evil", "", "C:\\Program Files\\Tangie-EDR-malo\\_internal", "C:\\Program Files\\Tangie-EDR\\..\\Otro"]
)
def test_una_entrada_de_sys_path_fuera_de_la_instalacion_se_rechaza(entry: str) -> None:
    inputs = good_inputs()
    inputs["sys_path"] = [*inputs["sys_path"], entry]
    with pytest.raises(UntrustedRuntimeError, match="sys.path"):
        assert_trusted_runtime(paths(), hosted_by_scm=True, frozen=True, **inputs)


def test_un_modulo_cargado_fuera_de_la_instalacion_se_rechaza() -> None:
    inputs = good_inputs()
    inputs["module_files"] = [*inputs["module_files"], "C:\\Users\\x\\AppData\\evil.pyd"]
    with pytest.raises(UntrustedRuntimeError, match="módulo"):
        assert_trusted_runtime(paths(), hosted_by_scm=True, frozen=True, **inputs)


def test_el_mensaje_limita_los_infractores_y_no_incluye_saltos_de_linea() -> None:
    inputs = good_inputs()
    inputs["module_files"] = [f"C:\\Users\\x\\m{i}\r\n.pyd" for i in range(20)]
    with pytest.raises(UntrustedRuntimeError) as err:
        assert_trusted_runtime(paths(), hosted_by_scm=True, frozen=True, **inputs)
    text = str(err.value)
    assert "\n" not in text and "\r" not in text and "y 15 más" in text


DEV = dict(
    elevated=lambda: True, local_system=lambda: False, has_console=lambda: True,
    program_files=lambda: "C:\\Program Files", base_prefix="C:\\Program Files\\Python312",
)  # fmt: skip


def test_depuracion_sin_congelar_avisa_y_exige_elevacion() -> None:
    shown: list[str] = []
    report = assert_trusted_runtime(paths(), hosted_by_scm=False, frozen=False, emit=shown.append, **DEV)
    assert report.mode == "desarrollo" and report.warnings == (DEV_WARNING,) and shown == [DEV_WARNING]
    with pytest.raises(UntrustedRuntimeError, match="elevado"):
        assert_trusted_runtime(paths(), hosted_by_scm=False, frozen=False, emit=shown.append, **(DEV | {"elevated": lambda: False}))
    assert len(shown) == 1  # sin elevar no se muestra el aviso: se rechaza antes


def test_depuracion_sin_congelar_registra_el_aviso(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level("WARNING", logger="tangie.service.runtime"):
        assert_trusted_runtime(paths(), hosted_by_scm=False, frozen=False, emit=lambda t: None, **DEV)
    assert any("DESARROLLO" in r.getMessage() for r in caplog.records)


def test_sec10_depuracion_se_niega_como_localsystem_o_sin_consola() -> None:
    with pytest.raises(UntrustedRuntimeError, match="LocalSystem"):
        assert_trusted_runtime(paths(), hosted_by_scm=False, frozen=False, emit=print, **(DEV | {"local_system": lambda: True}))
    with pytest.raises(UntrustedRuntimeError, match="consola"):
        assert_trusted_runtime(paths(), hosted_by_scm=False, frozen=False, emit=print, **(DEV | {"has_console": lambda: False}))


def test_sec10_avisa_si_python_no_esta_bajo_program_files() -> None:
    shown: list[str] = []
    report = assert_trusted_runtime(
        paths(), hosted_by_scm=False, frozen=False, emit=shown.append, **(DEV | {"base_prefix": "C:\\Users\\x\\Python"})
    )
    assert len(report.warnings) == 2 and "Program Files" in report.warnings[1] and shown == list(report.warnings)


# --- SEC-06: ACL de cada archivo cargado
def test_sec06_se_verifica_el_ejecutable_los_modulos_y_las_entradas_de_sys_path(tmp_path: Path) -> None:
    exe = tmp_path / "TangieService.exe"
    mod = tmp_path / "m.pyd"
    zip_ = tmp_path / "base_library.zip"
    for f in (exe, mod, zip_):
        f.write_bytes(b"x")
    paths_ = paths()
    paths_ = type(paths_)(**{**paths_.__dict__, "install_dir": str(tmp_path), "resources_dir": str(tmp_path / "res")})
    seen: list[str] = []
    assert_trusted_runtime(
        paths_, hosted_by_scm=True, frozen=True, verify_chain=lambda p, r: None, program_files=lambda: "C:\\x",
        verify_path=seen.append, executable=str(exe),
        sys_path=[str(zip_), str(zip_), str(tmp_path), str(tmp_path / "no-existe")], module_files=[str(mod), str(mod)],
    )  # fmt: skip
    norm = [os.path.normcase(str(p)) for p in (exe, zip_, tmp_path, mod)]
    assert seen == norm  # ejecutable, entradas y módulos; sin duplicados ni inexistentes


def test_sec06_un_archivo_con_acl_insegura_se_rechaza(tmp_path: Path) -> None:
    mod = tmp_path / "m.pyd"
    mod.write_bytes(b"x")
    paths_ = paths()
    paths_ = type(paths_)(**{**paths_.__dict__, "install_dir": str(tmp_path), "resources_dir": str(tmp_path / "res")})

    def verify(path: str) -> None:
        if path.endswith("m.pyd"):
            raise InsecurePathError("concede permisos peligrosos")

    with pytest.raises(UntrustedRuntimeError, match="ACL"):
        assert_trusted_runtime(
            paths_, hosted_by_scm=True, frozen=True, verify_chain=lambda p, r: None, program_files=lambda: "C:\\x",
            verify_path=verify, executable=str(tmp_path / "no.exe"), sys_path=[str(tmp_path)], module_files=[str(mod)],
        )  # fmt: skip


def test_depuracion_congelada_hace_la_comprobacion_completa() -> None:
    inputs = good_inputs()
    inputs["sys_path"] = ["C:\\Users\\x"]
    with pytest.raises(UntrustedRuntimeError):
        assert_trusted_runtime(paths(), hosted_by_scm=False, frozen=True, **inputs)
    assert assert_trusted_runtime(paths(), hosted_by_scm=False, frozen=True, **good_inputs()).mode == "congelado"


def test_importar_runtime_no_carga_pywin32() -> None:
    script = (
        "import sys; sys.path.insert(0, %r)\n"
        "import tangie.service.runtime, tangie.service.__main__\n"
        "bad = [m for m in ('win32api','win32security','win32file','servicemanager','pythoncom') if m in sys.modules]\n"
        "assert not bad, bad\nprint('ok')\n" % str(ROOT)
    )
    proc = subprocess.run(
        [sys.executable, "-I", "-c", script], capture_output=True, stdin=subprocess.DEVNULL, timeout=60, check=False
    )
    assert proc.returncode == 0 and b"ok" in proc.stdout, proc.stderr.decode("utf-8", "replace")
