"""Huella de Rules, línea base y registro del proveedor ETW (con dobles del registro)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from tangie.common.acl import InsecurePathError
from tangie.sysmon.configstate import (
    MAX_BASELINE_BYTES,
    Baseline,
    BaselineError,
    ConfigStateError,
    baseline_path,
    evaluate,
    read_baseline,
    read_rules_fingerprint,
    rules_key_path,
    write_baseline,
)
from tangie.sysmon.publisher import PUBLISHER_KEY, publisher_mismatch, read_publisher
from tangie.sysmon.registry import (
    REG_BINARY,
    REG_EXPAND_SZ,
    REG_SZ,
    RegistryError,
    RegistryValueTooLarge,
    RegValue,
)

FP = "AA" * 32
CFG = "BB" * 32
WHEN = "2026-11-18T10:00:00+00:00"


class FakeRegistry:
    def __init__(self, values: dict[tuple[str, str], RegValue | Exception] | None = None) -> None:
        self.values = values or {}
        self.calls: list[tuple[str, str, int]] = []

    def read_value(self, subkey: str, name: str, max_bytes: int) -> RegValue | None:
        self.calls.append((subkey, name, max_bytes))
        value = self.values.get((subkey, name))
        if isinstance(value, Exception):
            raise value
        if value is not None and len(value.data) > max_bytes:
            raise RegistryValueTooLarge("grande")
        return value

    def read_values(self, subkey: str, max_bytes: int, max_values: int) -> dict[str, RegValue] | None:
        self.calls.append((subkey, "*", max_bytes))
        found: dict[str, RegValue] = {}
        exists = False
        for (key, name), value in self.values.items():
            if key != subkey:
                continue
            exists = True
            if isinstance(value, Exception):
                raise value
            if len(value.data) > max_bytes:
                raise RegistryValueTooLarge("grande")
            found[name] = value
        return found if exists else None


def _text(value: str, kind: int = REG_EXPAND_SZ) -> RegValue:
    return RegValue((value + "\x00").encode("utf-16-le"), kind)


# --- huella --------------------------------------------------------------------------


ALT_KEY = "SYSTEM\\CurrentControlSet\\Services\\SysmonDrv\\Instances\\Sysmon Instance"


def _params(**extra: Any) -> FakeRegistry:
    values: dict[tuple[str, str], RegValue | Exception] = {
        (rules_key_path(), "Rules"): RegValue(b"\x01\x02rules", REG_BINARY),
        (rules_key_path(), "Options"): RegValue(b"\x01\x00\x00\x00", 4),
        (ALT_KEY, "Altitude"): _text("385201", REG_SZ),
    }
    for key, value in extra.items():
        if value is None:
            values.pop((rules_key_path() if key != "Altitude" else ALT_KEY, key), None)
        else:
            values[(rules_key_path() if key != "Altitude" else ALT_KEY, key)] = value
    return FakeRegistry(values)


def test_huella_cubre_todos_los_valores_de_parameters_y_la_altitud() -> None:
    reg = _params()
    base = read_rules_fingerprint(reg=reg)
    assert base is not None and len(base) == 64 and base == base.upper()
    assert read_rules_fingerprint(reg=_params()) == base  # determinista
    assert reg.calls[0] == (rules_key_path(), "*", 8 * 1024 * 1024)
    cambios = [
        _params(Rules=RegValue(b"\x01\x02rulez", REG_BINARY)),
        _params(Options=RegValue(b"\x02\x00\x00\x00", 4)),  # otra opción, no Rules
        _params(Options=RegValue(b"\x01\x00\x00\x00", 11)),  # mismo dato, otro tipo
        _params(Extra=RegValue(b"x", REG_BINARY)),  # valor nuevo
        _params(Options=None),  # valor eliminado
        _params(Altitude=_text("385202", REG_SZ)),
        _params(Altitude=None),
    ]
    huellas = {read_rules_fingerprint(reg=r) for r in cambios}
    assert base not in huellas and len(huellas) == len(cambios)


def test_huella_ignora_el_orden_y_las_mayusculas_de_los_nombres() -> None:
    a = FakeRegistry({(rules_key_path(), "Rules"): RegValue(b"r", REG_BINARY), (rules_key_path(), "Zeta"): RegValue(b"z", 3)})
    b = FakeRegistry({(rules_key_path(), "ZETA"): RegValue(b"z", 3), (rules_key_path(), "rules"): RegValue(b"r", REG_BINARY)})
    assert read_rules_fingerprint(reg=a) == read_rules_fingerprint(reg=b)


def test_huella_ausente_es_none() -> None:
    assert read_rules_fingerprint(reg=FakeRegistry()) is None


def test_huella_valor_demasiado_grande() -> None:
    reg = FakeRegistry({(rules_key_path(), "Rules"): RegValue(b"x" * 100, REG_BINARY)})
    with pytest.raises(ConfigStateError):
        read_rules_fingerprint(reg=reg, max_bytes=50)
    reg = FakeRegistry({(ALT_KEY, "Altitude"): _text("9" * 100)})
    reg.values[(rules_key_path(), "Rules")] = RegValue(b"x", REG_BINARY)
    with pytest.raises(ConfigStateError):
        read_rules_fingerprint(reg=reg, max_bytes=50)


def test_huella_ilegible_y_tipo_incorrecto() -> None:
    reg = FakeRegistry({(rules_key_path(), "Rules"): RegistryError("Acceso denegado")})
    with pytest.raises(ConfigStateError):
        read_rules_fingerprint(reg=reg)
    reg = FakeRegistry({(rules_key_path(), "Rules"): _text("x", REG_SZ)})
    with pytest.raises(ConfigStateError):
        read_rules_fingerprint(reg=reg)


# --- línea base ------------------------------------------------------------------------


def _open_plain(path: str, root: str) -> Any:
    return open(path, "rb")


def _write_raw(data_dir: Path, text: str | bytes) -> None:
    raw = text if isinstance(text, bytes) else text.encode("utf-8")
    (data_dir / "sysmon_baseline.json").write_bytes(raw)


def test_baseline_ausente_es_none(tmp_path: Path) -> None:
    assert read_baseline(str(tmp_path), str(tmp_path), opener=_open_plain) is None


def test_baseline_escritura_atomica_y_lectura(tmp_path: Path) -> None:
    base = Baseline(FP, CFG, WHEN)
    path = write_baseline(str(tmp_path), str(tmp_path), base, verify_security=False)
    assert path == baseline_path(str(tmp_path))
    assert json.loads(Path(path).read_text("utf-8")) == {
        "fingerprint": FP, "config_sha256": CFG, "applied_utc": WHEN,
    }  # fmt: skip
    assert read_baseline(str(tmp_path), str(tmp_path), opener=_open_plain) == base
    assert [p.name for p in tmp_path.iterdir()] == ["sysmon_baseline.json"]  # sin temporales


def test_baseline_normaliza_mayusculas(tmp_path: Path) -> None:
    _write_raw(tmp_path, json.dumps({"fingerprint": FP.lower(), "config_sha256": CFG.lower(), "applied_utc": WHEN}))
    base = read_baseline(str(tmp_path), str(tmp_path), opener=_open_plain)
    assert base is not None and base.fingerprint == FP and base.config_sha256 == CFG


@pytest.mark.parametrize(
    "text",
    [
        "no es json",
        "[]",
        "{}",
        json.dumps({"fingerprint": FP, "config_sha256": CFG}),
        json.dumps({"fingerprint": FP, "config_sha256": CFG, "applied_utc": WHEN, "extra": 1}),
        json.dumps({"fingerprint": "zz", "config_sha256": CFG, "applied_utc": WHEN}),
        json.dumps({"fingerprint": FP, "config_sha256": 5, "applied_utc": WHEN}),
        json.dumps({"fingerprint": FP, "config_sha256": CFG, "applied_utc": "ayer"}),
        json.dumps({"fingerprint": FP, "config_sha256": CFG, "applied_utc": "2026-11-18T10:00:00"}),
        '{"fingerprint": "' + FP + '", "fingerprint": "' + FP + '", "config_sha256": "' + CFG + '", "applied_utc": "' + WHEN + '"}',
        '{"fingerprint": NaN, "config_sha256": "x", "applied_utc": "y"}',
    ],
)
def test_baseline_invalida(tmp_path: Path, text: str) -> None:
    _write_raw(tmp_path, text)
    with pytest.raises(BaselineError):
        read_baseline(str(tmp_path), str(tmp_path), opener=_open_plain)


def test_baseline_demasiado_grande_o_no_utf8(tmp_path: Path) -> None:
    _write_raw(tmp_path, b" " * (MAX_BASELINE_BYTES + 10))
    with pytest.raises(BaselineError):
        read_baseline(str(tmp_path), str(tmp_path), opener=_open_plain)
    _write_raw(tmp_path, b"\xff\xfe\x00")
    with pytest.raises(BaselineError):
        read_baseline(str(tmp_path), str(tmp_path), opener=_open_plain)


def test_baseline_insegura_o_ilegible(tmp_path: Path) -> None:
    _write_raw(tmp_path, "{}")

    def insecure(path: str, root: str) -> Any:
        raise InsecurePathError("ACL")

    def unreadable(path: str, root: str) -> Any:
        raise PermissionError("denegado")

    for opener in (insecure, unreadable):
        with pytest.raises(BaselineError):
            read_baseline(str(tmp_path), str(tmp_path), opener=opener)


def test_baseline_usa_la_apertura_verificada_con_la_raiz(tmp_path: Path) -> None:
    _write_raw(tmp_path, json.dumps({"fingerprint": FP, "config_sha256": CFG, "applied_utc": WHEN}))
    seen: list[tuple[str, str]] = []

    def opener(path: str, root: str) -> Any:
        seen.append((path, root))
        return open(path, "rb")

    read_baseline(str(tmp_path), "RAIZ", opener=opener)
    assert seen == [(baseline_path(str(tmp_path)), "RAIZ")]


def test_baseline_escritura_verifica_cadena_y_archivo(tmp_path: Path) -> None:
    calls: list[tuple[str, ...]] = []
    write_baseline(
        str(tmp_path), "RAIZ", Baseline(FP, CFG, WHEN),
        chain=lambda d, r: calls.append(("chain", d, r)),
        verify_path=lambda p: calls.append(("path", p)),
    )  # fmt: skip
    assert calls == [("chain", str(tmp_path), "RAIZ"), ("path", baseline_path(str(tmp_path)))]


def test_baseline_escritura_con_directorio_inseguro_no_escribe(tmp_path: Path) -> None:
    def chain(d: str, r: str) -> None:
        raise InsecurePathError("inseguro")

    with pytest.raises(BaselineError):
        write_baseline(str(tmp_path), "RAIZ", Baseline(FP, CFG, WHEN), chain=chain, verify_path=lambda p: None)
    assert list(tmp_path.iterdir()) == []


def test_baseline_escritura_rechaza_datos_invalidos(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        write_baseline(str(tmp_path), str(tmp_path), Baseline("x", CFG, WHEN), verify_security=False)
    assert list(tmp_path.iterdir()) == []


def test_baseline_escritura_conserva_la_anterior_si_falla_la_sustitucion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write_baseline(str(tmp_path), str(tmp_path), Baseline(FP, CFG, WHEN), verify_security=False)
    import os as _os

    def boom(src: str, dst: str) -> None:
        raise PermissionError("bloqueado")

    monkeypatch.setattr(_os, "replace", boom)
    with pytest.raises(BaselineError):
        write_baseline(str(tmp_path), str(tmp_path), Baseline("CC" * 32, CFG, WHEN), verify_security=False)
    monkeypatch.undo()
    assert read_baseline(str(tmp_path), str(tmp_path), opener=_open_plain) == Baseline(FP, CFG, WHEN)
    assert [p.name for p in tmp_path.iterdir()] == ["sysmon_baseline.json"]


def test_evaluate() -> None:
    base = Baseline(FP, CFG, WHEN)
    assert evaluate(FP, None).state == "no_baseline"
    assert evaluate(None, None).state == "no_baseline"
    assert evaluate(FP, base).state == "match"
    assert evaluate(FP.lower(), base).state == "match"
    drift = evaluate("CC" * 32, base)
    assert (drift.state, drift.current, drift.expected) == ("drift", "CC" * 32, FP)
    assert evaluate(None, base).state == "drift"


# --- proveedor ETW -----------------------------------------------------------------------

EXPECTED = "C:\\WINDOWS\\Sysmon64.exe"


def _publisher(resource: str | None, message: str | None) -> FakeRegistry:
    values: dict[tuple[str, str], RegValue | Exception] = {}
    if resource is not None:
        values[(PUBLISHER_KEY, "ResourceFileName")] = _text(resource)
    if message is not None:
        values[(PUBLISHER_KEY, "MessageFileName")] = _text(message)
    return FakeRegistry(values)


def _mismatch(reg: FakeRegistry) -> str | None:
    return publisher_mismatch(EXPECTED, reg=reg, windir=lambda: "C:\\WINDOWS")


def test_publisher_correcto() -> None:
    assert _mismatch(_publisher(EXPECTED, EXPECTED)) is None
    assert _mismatch(_publisher("c:\\windows\\sysmon64.exe", "%SystemRoot%\\Sysmon64.exe")) is None
    assert _mismatch(_publisher("%windir%\\Sysmon64.exe", EXPECTED)) is None


def test_publisher_redirigido_a_otra_dll() -> None:
    result = _mismatch(_publisher("C:\\Users\\x\\evil.dll", EXPECTED))
    assert result is not None and "ResourceFileName=C:\\Users\\x\\evil.dll" in result
    assert _mismatch(_publisher(EXPECTED, "C:\\Windows\\System32\\other.dll")) is not None


def test_publisher_ausente_o_incompleto_o_con_variables_ajenas() -> None:
    assert _mismatch(_publisher(None, None)) == "sin registro del proveedor"
    assert "MessageFileName ausente" in (_mismatch(_publisher(EXPECTED, None)) or "")
    assert _mismatch(_publisher("%TEMP%\\Sysmon64.exe", EXPECTED)) is not None
    assert read_publisher(reg=_publisher(None, None)) is None


def test_publisher_error_de_lectura_se_propaga() -> None:
    reg = FakeRegistry({(PUBLISHER_KEY, "ResourceFileName"): RegistryError("denegado")})
    with pytest.raises(RegistryError):
        _mismatch(reg)


def test_read_values_real_comprueba_el_tamano_maximo_antes_de_enumerar() -> None:
    from tangie.sysmon.registry import Win32Registry

    key = "SYSTEM\\CurrentControlSet\\Services\\EventLog"
    reg = Win32Registry()
    values = reg.read_values(key, 1024 * 1024, 256)
    assert values is not None and values  # EventLog tiene valores (Start, ImagePath...)
    assert all(isinstance(v, RegValue) for v in values.values())
    with pytest.raises(RegistryValueTooLarge):
        reg.read_values(key, 1, 256)  # algún valor ocupa más de 1 byte
    with pytest.raises(RegistryValueTooLarge):
        reg.read_values(key, 1024 * 1024, 1)
    assert reg.read_values("SYSTEM\\CurrentControlSet\\Services\\Tangie-No-Existe", 10, 10) is None


def test_to_bytes_cubre_los_tipos_que_devuelve_pywin32() -> None:
    from tangie.sysmon.registry import _to_bytes

    assert _to_bytes(b"ab", 3) == b"ab"
    assert _to_bytes(1, 4) == b"\x01\x00\x00\x00"
    assert _to_bytes(1, 11) == b"\x01" + b"\x00" * 7
    assert _to_bytes("a", 1) == "a\x00".encode("utf-16-le")
    assert _to_bytes(["a", "b"], 7) == "a\x00b\x00\x00".encode("utf-16-le")
    assert _to_bytes(None, 0) == b""
    with pytest.raises(RegistryError):
        _to_bytes(1.5, 0)


def test_regvalue_as_text_rechaza_binarios() -> None:
    with pytest.raises(RegistryError):
        RegValue(b"\x00", REG_BINARY).as_text()
    assert RegValue("ab\x00cd\x00".encode("utf-16-le"), REG_SZ).as_text() == "ab"
