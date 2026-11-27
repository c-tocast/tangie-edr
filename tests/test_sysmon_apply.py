"""Flujo de tangie.sysmon.apply con dobles: NUNCA se ejecuta Sysmon ni se toca el sistema."""

from __future__ import annotations

import contextlib
import hashlib
import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Iterator

import pytest

from tangie.common.config import TangieConfig
from tangie.common.paths import TangiePaths
from tangie.sysmon import __main__ as cli
from tangie.sysmon.apply import (
    RUN_TIMEOUT_SECONDS,
    ApplyError,
    ApplyResult,
    apply_config,
    decode_output,
    hold_share_read,
    safe_text,
)
from tangie.sysmon.configstate import Baseline, ConfigStateError, read_baseline, write_baseline
from tangie.sysmon.locate import LocateError, SysmonInstall
from tangie.sysmon.verify import SysmonVerdict

REPO = Path(__file__).resolve().parent.parent
SHIPPED = (REPO / "tangie" / "resources" / "sysmon" / "tangie-sysmon.xml").read_bytes()
SHIPPED_SHA = hashlib.sha256(SHIPPED).hexdigest().upper()
SYSMON = "C:\\WINDOWS\\Sysmon64.exe"
SHA = "AB" * 32
FP = "CD" * 32
NOW = datetime(2026, 11, 18, 12, 0, tzinfo=timezone.utc)
INSTALL = SysmonInstall("Sysmon64", SYSMON, True, "running", "running")


def _verdict(trusted: bool = True, sha: str = SHA) -> SysmonVerdict:
    return SysmonVerdict(
        trusted, () if trusted else ("firma no válida",), (), SYSMON, sha256=sha, version=(15, 22, 0, 0)
    )


class Harness:
    def __init__(self, tmp: Path, *, xml: bytes = SHIPPED, frozen: bool = False) -> None:
        self.tmp = tmp
        self.frozen = frozen
        self.pd = tmp / "ProgramData"
        self.pf = tmp / "ProgramFiles"
        if frozen:
            self.resources = self.pf / "Tangie-EDR" / "resources"
        else:
            self.resources = tmp / "repo" / "resources"
        (self.resources / "sysmon").mkdir(parents=True)
        (self.resources / "sysmon" / "tangie-sysmon.xml").write_bytes(xml)
        self.data_dir = self.pd / "Tangie-EDR" / "data"
        self.paths = TangiePaths(
            install_dir=str(tmp / "repo"), resources_dir=str(self.resources),
            data_root=str(self.pd / "Tangie-EDR"), data_dir=str(self.data_dir),
            logs_dir=str(self.pd / "logs"), config_path=str(self.pd / "c.json"),
            db_path=str(self.data_dir / "t.db"),
        )  # fmt: skip
        self.events: list[str] = []
        self.run_calls: list[tuple[list[str], dict[str, Any]]] = []
        self.verdicts = [_verdict(), _verdict()]
        self.run_result: Any = SimpleNamespace(returncode=0, stdout=b"Configuration updated", stderr=b"")
        self.run_error: Exception | None = None
        self.fingerprint: Any = FP
        self.elevated = True
        self.install: Any = INSTALL

    # --- dobles ---
    def verify(self, install: SysmonInstall, cfg: Any) -> SysmonVerdict:
        self.events.append("verify")
        return self.verdicts.pop(0)

    @contextlib.contextmanager
    def hold(self, path: str) -> Iterator[None]:
        self.events.append(f"hold-enter:{path}")
        try:
            yield
        finally:
            self.events.append("hold-exit")

    def run(self, args: list[str], **kwargs: Any) -> Any:
        self.events.append("run")
        self.run_calls.append((args, kwargs))
        if self.run_error is not None:
            raise self.run_error
        return self.run_result

    def fp(self) -> str | None:
        self.events.append("fingerprint")
        if isinstance(self.fingerprint, Exception):
            raise self.fingerprint
        return self.fingerprint

    def save(self, data_dir: str, root: str, baseline: Baseline) -> str:
        self.events.append("baseline")
        return write_baseline(data_dir, root, baseline, verify_security=False)

    def secure_directory(self, path: str, allow_users_read: bool = False, *, root: str) -> None:
        self.events.append(f"secure:{path}")
        os.makedirs(path, exist_ok=True)

    def call(self, **overrides: Any) -> Any:
        source = self.resources / "sysmon" / "tangie-sysmon.xml"
        expect = hashlib.sha256(source.read_bytes()).hexdigest() if source.exists() and not self.frozen else None
        kwargs: dict[str, Any] = dict(
            paths=self.paths, config=TangieConfig(), frozen=self.frozen, expect_sha256=expect,
            is_elevated=lambda: self.elevated, locate=lambda: self.install, verify=self.verify,
            run=self.run, fingerprint=self.fp, save_baseline=self.save, now=lambda: NOW,
            hold=self.hold, opener=lambda p, r: open(p, "rb"), secure_directory=self.secure_directory,
            chain=lambda p, r: None, program_data=lambda: str(self.pd),
            program_files=lambda: str(self.pf), windir=lambda: "C:\\WINDOWS",
            system_dir=lambda: "C:\\WINDOWS\\system32",
        )  # fmt: skip
        kwargs.update(overrides)
        return apply_config(**kwargs)


@pytest.fixture
def h(tmp_path: Path) -> Harness:
    return Harness(tmp_path)


def test_exige_elevacion_y_no_hace_nada_mas(h: Harness) -> None:
    h.elevated = False
    with pytest.raises(ApplyError, match="administrador"):
        h.call(dev_source=True)
    assert h.events == [] and h.run_calls == []


def test_modo_desarrollo_exige_dev_source(h: Harness) -> None:
    with pytest.raises(ApplyError, match="--dev-source"):
        h.call(dev_source=False)
    assert h.run_calls == [] and h.events == []


def test_dev_source_no_vale_en_una_instalacion(tmp_path: Path) -> None:
    hf = Harness(tmp_path, frozen=True)
    with pytest.raises(ApplyError, match="modo desarrollo"):
        hf.call(dev_source=True)
    assert hf.run_calls == []


def test_en_desarrollo_expect_sha256_es_obligatorio(h: Harness) -> None:
    with pytest.raises(ApplyError, match="obligatorio"):
        h.call(dev_source=True, expect_sha256=None)
    assert h.run_calls == [] and h.events == []


@pytest.mark.parametrize(
    "stdout,stderr,ok",
    [
        (b"Configuration updated", b"", True),
        (b"", b"CONFIGURATION UPDATED.", True),
        ("xx Configuration Updated".encode("utf-16-le"), b"", True),
        (b"ok", b"", False),
        (b"", b"", False),
        (b"Configuration NOT applied", b"", False),
    ],
)
def test_exige_configuration_updated_ademas_del_codigo_de_salida(
    h: Harness, stdout: bytes, stderr: bytes, ok: bool
) -> None:
    h.run_result = SimpleNamespace(returncode=0, stdout=stdout, stderr=stderr)
    if ok:
        h.call(dev_source=True)
        assert (h.data_dir / "sysmon_baseline.json").exists()
    else:
        with pytest.raises(ApplyError, match="no confirmó"):
            h.call(dev_source=True)
        assert not (h.data_dir / "sysmon_baseline.json").exists() and "baseline" not in h.events


def test_sysmon_no_instalado_o_no_consultable(h: Harness) -> None:
    h.install = None
    with pytest.raises(ApplyError, match="no está instalado"):
        h.call(dev_source=True)

    def boom() -> Any:
        raise LocateError("denegado")

    with pytest.raises(ApplyError, match="No se pudo localizar"):
        h.call(dev_source=True, locate=boom)
    assert h.run_calls == []


def test_sysmon_no_confiable_se_rechaza_sin_ejecutar_ni_escribir(h: Harness) -> None:
    h.verdicts = [_verdict(trusted=False)]
    with pytest.raises(ApplyError, match="no es de confianza"):
        h.call(dev_source=True)
    assert h.run_calls == [] and not (h.data_dir / "sysmon_baseline.json").exists()
    assert not (h.data_dir / "sysmon").exists()


def test_flujo_correcto_en_desarrollo(h: Harness) -> None:
    result = h.call(dev_source=True)
    copy = h.data_dir / "sysmon" / "tangie-sysmon.xml"
    assert copy.read_bytes() == SHIPPED
    assert result.xml_path == str(copy) and result.config_sha256 == SHIPPED_SHA
    ((args, kwargs),) = h.run_calls
    assert args == [SYSMON, "-accepteula", "-c", str(copy)]
    assert kwargs["shell"] is False
    assert kwargs["cwd"] == "C:\\WINDOWS\\system32"
    assert kwargs["env"] == {"SystemRoot": "C:\\WINDOWS"}
    assert kwargs["timeout"] == RUN_TIMEOUT_SECONDS == 60
    assert kwargs["stdin"] == subprocess.DEVNULL and kwargs["check"] is False
    assert os.path.isabs(args[0])
    base = read_baseline(str(h.data_dir), str(h.pd), opener=lambda p, r: open(p, "rb"))
    assert base == Baseline(FP, SHIPPED_SHA, NOW.isoformat())
    assert result.fingerprint == FP and result.baseline_path.endswith("sysmon_baseline.json")
    assert result.sysmon_sha256 == SHA
    assert result.pin_snippet() == '"sysmon": {"allowed_sha256": ["' + SHA + '"]}'


def test_crea_primero_la_raiz_de_datos_y_luego_data(h: Harness) -> None:
    """CreateDirectory no crea intermedios: sin ProgramData\\Tangie-EDR, crear data\\ fallaría."""
    h.call(dev_source=True)
    secure = [e for e in h.events if e.startswith("secure:")]
    root = "secure:" + str(h.pd / "Tangie-EDR")
    data = "secure:" + str(h.data_dir)
    assert root in secure and data in secure
    assert secure.index(root) < secure.index(data)


def test_orden_verificar_bloquear_reverificar_ejecutar_y_solo_despues_la_linea_base(h: Harness) -> None:
    h.call(dev_source=True)
    ev = [e for e in h.events if not e.startswith("secure:")]
    assert ev == ["verify", f"hold-enter:{SYSMON}", "verify", "run", "hold-exit", "fingerprint", "baseline"]


def test_binario_cambiado_entre_verificaciones_no_se_ejecuta(h: Harness) -> None:
    h.verdicts = [_verdict(), _verdict(sha="EF" * 32)]
    with pytest.raises(ApplyError, match="cambió"):
        h.call(dev_source=True)
    assert h.run_calls == [] and not (h.data_dir / "sysmon_baseline.json").exists()
    assert h.events[-1] == "hold-exit"

    h2 = Harness(h.tmp / "otra")
    h2.verdicts = [_verdict(), _verdict(trusted=False)]
    with pytest.raises(ApplyError, match="cambió"):
        h2.call(dev_source=True)
    assert h2.run_calls == []


@pytest.mark.parametrize("code", [1, 2, 5, -1])
def test_codigo_de_salida_distinto_de_cero_es_error_y_no_hay_linea_base(h: Harness, code: int) -> None:
    h.run_result = SimpleNamespace(returncode=code, stdout=b"", stderr="fallo\x1b[31m".encode("utf-16-le"))
    with pytest.raises(ApplyError, match=f"código {code}") as info:
        h.call(dev_source=True)
    assert "\x1b" not in str(info.value)
    assert not (h.data_dir / "sysmon_baseline.json").exists()
    assert "fingerprint" not in h.events and "baseline" not in h.events


def test_tiempo_agotado_y_fallo_al_ejecutar(h: Harness) -> None:
    h.run_error = subprocess.TimeoutExpired(["x"], 60)
    with pytest.raises(ApplyError, match="60 s"):
        h.call(dev_source=True)
    h.run_error = OSError("no se pudo")
    h.verdicts = [_verdict(), _verdict()]
    with pytest.raises(ApplyError, match="No se pudo ejecutar"):
        h.call(dev_source=True)
    assert not (h.data_dir / "sysmon_baseline.json").exists()


def test_huella_ausente_o_ilegible_no_escribe_linea_base(h: Harness) -> None:
    h.fingerprint = None
    with pytest.raises(ApplyError, match="Rules"):
        h.call(dev_source=True)
    h.verdicts = [_verdict(), _verdict()]
    h.fingerprint = ConfigStateError("denegado")
    with pytest.raises(ApplyError, match="huella"):
        h.call(dev_source=True)
    assert not (h.data_dir / "sysmon_baseline.json").exists()


def test_expect_sha256(h: Harness) -> None:
    with pytest.raises(ApplyError, match="no coincide"):
        h.call(dev_source=True, expect_sha256="00" * 32)
    assert h.run_calls == [] and not (h.data_dir / "sysmon").exists()
    with pytest.raises(ApplyError, match="64 caracteres"):
        h.call(dev_source=True, expect_sha256="zz")
    h.verdicts = [_verdict(), _verdict()]
    assert h.call(dev_source=True, expect_sha256=SHIPPED_SHA.lower()).config_sha256 == SHIPPED_SHA


@pytest.mark.parametrize(
    "xml",
    [
        b"<Sysmon",
        b'<Sysmon schemaversion="4.50"/>',
        b'<!DOCTYPE a [<!ENTITY b "c">]><Sysmon schemaversion="4.91"/>',
        b" " * (2 * 1024 * 1024),
    ],
)
def test_xml_invalido_no_se_aplica(tmp_path: Path, xml: bytes) -> None:
    hx = Harness(tmp_path, xml=xml)
    with pytest.raises(ApplyError):
        hx.call(dev_source=True)
    assert hx.run_calls == []


def test_xml_de_origen_enlace_o_ausente(tmp_path: Path) -> None:
    hx = Harness(tmp_path)
    (hx.resources / "sysmon" / "tangie-sysmon.xml").unlink()
    with pytest.raises(ApplyError):
        hx.call(dev_source=True)
    assert hx.run_calls == []


def test_instalacion_congelada_usa_el_xml_verificado_sin_copiarlo(tmp_path: Path) -> None:
    hf = Harness(tmp_path, frozen=True)
    opened: list[tuple[str, str]] = []

    def opener(path: str, root: str) -> Any:
        opened.append((path, root))
        return open(path, "rb")

    result = hf.call(opener=opener)
    xml = str(hf.resources / "sysmon" / "tangie-sysmon.xml")
    assert result.xml_path == xml
    assert hf.run_calls[0][0] == [SYSMON, "-accepteula", "-c", xml]
    assert (xml, str(hf.pf)) in opened
    assert not (hf.data_dir / "sysmon").exists()


def test_instalacion_congelada_fuera_de_program_files_se_rechaza(tmp_path: Path) -> None:
    hf = Harness(tmp_path, frozen=True)
    with pytest.raises(ApplyError, match="Program Files"):
        hf.call(program_files=lambda: str(tmp_path / "otro"))
    assert hf.run_calls == []


def test_xml_modificado_durante_la_aplicacion_no_registra_linea_base(h: Harness) -> None:
    copy = h.data_dir / "sysmon" / "tangie-sysmon.xml"

    def run(args: list[str], **kw: Any) -> Any:
        copy.write_bytes(SHIPPED + b"\n")
        return SimpleNamespace(returncode=0, stdout=b"Configuration updated", stderr=b"")

    with pytest.raises(ApplyError, match="cambió"):
        h.call(dev_source=True, run=run)
    assert not (h.data_dir / "sysmon_baseline.json").exists()


def test_decodificacion_y_escape_de_la_salida() -> None:
    assert decode_output(None) == "" and decode_output(b"") == ""
    assert decode_output("hola".encode("utf-16-le")) == "hola"
    assert decode_output(b"\xff\xfe" + "hola".encode("utf-16-le")) == "hola"
    assert decode_output(b"plain") == "plain"
    out = safe_text("a\x1b[31mb\u202ec\nd")
    assert "\x1b" not in out and "\u202e" not in out and "\n" not in out
    assert len(safe_text("x" * 10000)) == 1500


def test_hold_share_read_impide_escribir_mientras_dura(tmp_path: Path) -> None:
    target = tmp_path / "bin.exe"
    target.write_bytes(b"MZ")
    with hold_share_read(str(target)):
        with pytest.raises(OSError):
            open(target, "ab").close()
        with pytest.raises(OSError):
            target.unlink()
        assert target.read_bytes() == b"MZ"  # la lectura sigue permitida
    target.write_bytes(b"MZ2")
    with pytest.raises(ApplyError):
        with hold_share_read(str(tmp_path / "no-existe.exe")):
            pass


# --- CLI ------------------------------------------------------------------------------------


def test_cli_parser_y_codigos_de_salida(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    args = cli.build_parser().parse_args(["apply", "--dev-source", "--expect-sha256", SHIPPED_SHA])
    assert args.command == "apply" and args.dev_source and args.expect_sha256 == SHIPPED_SHA
    with pytest.raises(SystemExit):
        cli.build_parser().parse_args(["otra"])

    monkeypatch.setattr(cli, "get_paths", lambda: SimpleNamespace(config_path="x", data_dir="d"))
    monkeypatch.setattr(cli, "_load", lambda paths: TangieConfig())
    calls: list[dict[str, Any]] = []

    def fake_apply(**kw: Any) -> Any:
        calls.append(kw)
        raise ApplyError("sin permisos\x1b")

    monkeypatch.setattr(cli, "apply_config", fake_apply)
    assert cli.main(["apply"]) == 1
    assert calls[0]["dev_source"] is False and calls[0]["expect_sha256"] is None
    assert "\x1b" not in capsys.readouterr().out

    ok = ApplyResult("S", "X", "A", "B", "C", "salida", SHA)
    monkeypatch.setattr(cli, "apply_config", lambda **kw: ok)
    assert cli.main(["apply", "--dev-source", "--expect-sha256", SHIPPED_SHA]) == 0
    captured = capsys.readouterr()
    assert SHA in captured.out and '"allowed_sha256"' in captured.out
    assert "python -I tools\\sysmon_cli.py" in captured.err and "accepteula" in captured.err


def test_cli_configuracion_invalida_devuelve_2(monkeypatch: pytest.MonkeyPatch) -> None:
    from tangie.common.config import ConfigError

    monkeypatch.setattr(cli, "get_paths", lambda: SimpleNamespace())

    def bad(paths: Any) -> Any:
        raise ConfigError("mala")

    monkeypatch.setattr(cli, "_load", bad)
    assert cli.main(["status"]) == 2
