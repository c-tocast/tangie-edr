"""Integración de H1e: alertas del monitor de manipulación con el motor real y CLI de apply.

Todo con dobles: no se ejecuta Sysmon ni se toca el sistema.
"""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from collectors_support import make_engine
from test_collectors_tamper import FP, FP2, RUNNING, SYSMON, World, _cycle, _integrity, _untrusted
from test_sysmon_apply import SHIPPED_SHA, Harness
from tangie.collectors import tamper as tm
from tangie.sysmon import __main__ as cli
from tangie.sysmon.apply import ApplyError, apply_config
from tangie.sysmon.configstate import Baseline
from tangie.sysmon.locate import SysmonInstall


def _alerts(engine: Any, obs_list: list[Any]) -> list[str]:
    out: list[str] = []
    for obs in obs_list:
        out.extend(a.rule_id for a in engine.evaluate(obs))
    return out


@pytest.fixture(scope="module")
def engine_factory():
    from collectors_support import load_shipped_ruleset

    rules = load_shipped_ruleset()
    return lambda: make_engine(rules)


def _scenario_missing(w: World) -> None:
    w.install, w.driver = None, None


def _scenario_untrusted(w: World) -> None:
    w.verdict = _untrusted("firma no válida")


def _scenario_stopped(w: World) -> None:
    w.install = SysmonInstall("Sysmon64", SYSMON, True, "stopped", "running")


def _scenario_drift(w: World) -> None:
    w.fingerprint = FP2


@pytest.mark.parametrize(
    ("scenario", "event_id"),
    [(_scenario_missing, 1), (_scenario_untrusted, 2), (_scenario_stopped, 3), (_scenario_drift, 4)],
)
def test_ids_1_a_4_disparan_tg_tmp_004_una_vez(engine_factory, scenario, event_id) -> None:
    w = World()
    m = w.monitor()
    eng = engine_factory()
    assert _cycle(w, m) == []
    scenario(w)
    for _ in range(6):
        _cycle(w, m, 600)  # 600 s: tambien cubre el intervalo de reverificacion del binario
    assert [o.event_id for o in w.sink.obs] == [event_id]
    alerts = _alerts(eng, w.sink.obs)
    assert alerts == ["TG-TMP-004"], alerts
    m.stop()


def test_detenido_repite_cada_hora_y_la_deriva_solo_una_vez_por_huella(engine_factory) -> None:
    w = World()
    m = w.monitor()
    eng = engine_factory()
    _cycle(w, m)
    _scenario_stopped(w)
    _cycle(w, m)
    w.mono.t += 3600
    _cycle(w, m)
    assert [o.event_id for o in w.sink.obs] == [3, 3]
    w.install = RUNNING
    _cycle(w, m)
    w.fingerprint = FP2
    for _ in range(5):
        _cycle(w, m)
    ids = [o.event_id for o in w.sink.obs]
    assert ids == [3, 3, 4]
    w.fingerprint = "CC" * 32
    _cycle(w, m)
    assert [o.event_id for o in w.sink.obs] == [3, 3, 4, 4]
    assert _alerts(eng, w.sink.obs).count("TG-TMP-004") >= 1
    m.stop()


def test_id_8_dispara_tg_tmp_007(engine_factory, tmp_path: Path) -> None:
    integ, _install, resources = _integrity(tmp_path)
    w = World()
    m = w.monitor(integrity=integ)
    assert _cycle(w, m) == []
    (resources / "rules" / "a.yml").write_text("MODIFICADO", "utf-8")
    assert _cycle(w, m, 600) == [8]
    assert _alerts(engine_factory(), w.sink.obs) == ["TG-TMP-007"]
    m.stop()


def test_id_7_dispara_tg_tmp_006(engine_factory) -> None:
    w = World()
    now = w.clock()
    obs = tm.downtime_observation(now - timedelta(minutes=10), now)
    assert obs is not None and obs.event_id == 7
    assert _alerts(engine_factory(), [obs]) == ["TG-TMP-006"]
    assert tm.downtime_observation(now - timedelta(seconds=60), now) is None


def test_hash_no_fijado_y_sin_linea_base_no_emiten(engine_factory) -> None:
    w = World()
    w.baseline = None
    w.verdict = tm_trusted_with_warning()
    m = w.monitor()
    for _ in range(4):
        _cycle(w, m)
    assert w.sink.obs == []
    assert "línea base" in m.health().reason
    m.stop()


def tm_trusted_with_warning():
    from test_collectors_tamper import _trusted

    return _trusted(warnings=("hash de Sysmon no fijado en la configuración",))


# --- CLI apply (sin ejecutar nada real) ---------------------------------------------------


def _patch_cli(monkeypatch: pytest.MonkeyPatch, h: Harness, **overrides: Any) -> None:
    monkeypatch.setattr(cli, "get_paths", lambda: h.paths)
    monkeypatch.setattr(cli, "_load", lambda paths: __import__("tangie.common.config", fromlist=["x"]).TangieConfig())
    real = apply_config

    def fake(**kw: Any) -> Any:
        base: dict[str, Any] = dict(
            frozen=False, is_elevated=lambda: h.elevated, locate=lambda: h.install, verify=h.verify,
            run=h.run, fingerprint=h.fp, save_baseline=h.save, hold=h.hold, opener=lambda p, r: open(p, "rb"),
            secure_directory=h.secure_directory, chain=lambda p, r: None, program_data=lambda: str(h.pd),
            program_files=lambda: str(h.pf), windir=lambda: "C:\\WINDOWS", system_dir=lambda: "C:\\WINDOWS\\system32",
        )  # fmt: skip
        base.update(overrides)
        base.update(kw)
        return real(**base)

    monkeypatch.setattr(cli, "apply_config", fake)


def test_cli_apply_sin_elevar_rechaza_con_mensaje(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    h = Harness(tmp_path)
    h.elevated = False
    _patch_cli(monkeypatch, h)
    assert cli.main(["apply", "--dev-source"]) == 1
    out = capsys.readouterr().out
    assert "administrador" in out and out.startswith("ERROR")
    assert h.run_calls == [] and h.events == []


def test_cli_expect_sha256_distinto_rechaza_y_no_ejecuta(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    h = Harness(tmp_path)
    _patch_cli(monkeypatch, h)
    assert cli.main(["apply", "--dev-source", "--expect-sha256", "00" * 32]) == 1
    assert "no coincide" in capsys.readouterr().out
    assert h.run_calls == [] and not (h.data_dir / "sysmon_baseline.json").exists()
    assert cli.main(["apply", "--dev-source", "--expect-sha256", "zz"]) == 1
    assert h.run_calls == []


def test_cli_sin_dev_source_en_desarrollo_rechaza(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    h = Harness(tmp_path)
    _patch_cli(monkeypatch, h)
    assert cli.main(["apply"]) == 1
    assert "--dev-source" in capsys.readouterr().out and h.run_calls == []


def test_cli_dev_source_correcto_con_hash_esperado(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    h = Harness(tmp_path)
    _patch_cli(monkeypatch, h)
    assert cli.main(["apply", "--dev-source", "--expect-sha256", SHIPPED_SHA.lower()]) == 0
    out = capsys.readouterr().out
    assert SHIPPED_SHA in out
    ((args, kwargs),) = h.run_calls
    assert args[0] == SYSMON and args[1:3] == ["-accepteula", "-c"] and kwargs["shell"] is False
    assert (h.data_dir / "sysmon_baseline.json").exists()


def test_apply_error_es_apply_error() -> None:
    assert issubclass(ApplyError, Exception) and Baseline  # sanity de importaciones
