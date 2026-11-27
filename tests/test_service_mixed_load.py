"""Integración H1g: mezcla grande (~2000 observaciones, inundación 4104), presión REAL del escritor y reintentos."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import pytest

from storage_support import env  # noqa: F401
from test_service_e2e import SYSMON, Feeder, Rig, burst, sysmon_obs  # noqa: F401
from tangie.common.config import CollectorsConfig, StorageConfig, TangieConfig
from tangie.detection.observation import Observation, make_observation
from tangie.storage.writer import SUBMIT_PRESSURE

DEFENDER = "Microsoft-Windows-Windows Defender/Operational"


def _ps(now: datetime, rid: int) -> Observation:
    return make_observation(
        "powershell", 4104, {"ScriptBlockText": f"Get-Date # {rid}"},
        time_utc=now, channel="Microsoft-Windows-PowerShell/Operational",
        provider="Microsoft-Windows-PowerShell", record_id=rid,
    )  # fmt: skip


def _benign_sysmon(now: datetime, rid: int) -> Observation:
    return make_observation(
        "sysmon", 1,
        {
            "Image": "C:\\Windows\\System32\\notepad.exe", "OriginalFileName": "NOTEPAD.EXE",
            "CommandLine": f"notepad.exe file{rid}.txt", "ParentImage": "C:\\Windows\\explorer.exe",
            "User": "PC\\usuario",
        },
        time_utc=now, channel=SYSMON, provider="Microsoft-Windows-Sysmon", record_id=rid,
    )  # fmt: skip


def _defender(now: datetime, rid: int) -> Observation:
    return make_observation(
        "defender", 1116, {"Threat Name": f"Trojan:Win32/Test{rid}", "Path": "C:\\x.exe"},
        time_utc=now, channel=DEFENDER, provider="Microsoft-Windows-Windows Defender", record_id=rid,
    )  # fmt: skip


class MixedRig(Rig):
    N_SYSMON = 1200
    N_PS = 700
    N_DEF = 3

    def makers(self) -> dict[str, Any]:
        def sysmon(ctx: Any) -> Feeder:
            items = [_benign_sysmon(self.now, 1000 + i) for i in range(self.N_SYSMON)] + [sysmon_obs(self.now, 5)]
            f = Feeder("evtlog-sysmon", ctx.sink, items, SYSMON, "<S/>")
            self.feeders["sysmon"] = f
            return f

        def security(ctx: Any) -> Feeder:
            f = Feeder("evtlog-security", ctx.sink, burst(self.now), "Security", "<Sec/>")
            self.feeders["security"] = f
            return f

        def powershell(ctx: Any) -> Feeder:
            items = [_ps(self.now, 9000 + i) for i in range(self.N_PS)]
            f = Feeder("evtlog-powershell", ctx.sink, items, "PS", "<PS/>")
            self.feeders["powershell"] = f
            return f

        def defender(ctx: Any) -> Feeder:
            items = [_defender(self.now, 300 + i) for i in range(self.N_DEF)]
            f = Feeder("evtlog-defender", ctx.sink, items, DEFENDER, "<Def/>")
            self.feeders["defender"] = f
            return f

        return {
            "evtlog-sysmon": sysmon, "evtlog-security": security,
            "evtlog-powershell": powershell, "evtlog-defender": defender,
        }  # fmt: skip


@pytest.fixture
def mixed(env, tmp_path):  # noqa: F811
    cfg = TangieConfig(
        collectors=CollectorsConfig(
            sysmon=True, security=True, system=False, defender=True, powershell=True,
            arp=False, persistence=False, tamper=False,
        ),  # fmt: skip
        storage=StorageConfig(batch_timeout_seconds=0.1),
    )
    return MixedRig(env, tmp_path, config=cfg)


def test_mezcla_de_2000_observaciones_con_inundacion_4104(mixed: MixedRig) -> None:
    mixed.run_once()
    total = mixed.N_SYSMON + 1 + 6 + mixed.N_PS + mixed.N_DEF
    assert total > 1900
    counts = dict(mixed.query("SELECT source, COUNT(*) FROM events GROUP BY source"))
    assert counts["sysmon"] == mixed.N_SYSMON + 1  # la inundación 4104 no dejó sin atender a Sysmon
    assert counts["powershell"] == mixed.N_PS
    assert counts["defender"] == mixed.N_DEF
    assert counts["security"] == 6
    sev = dict(mixed.query("SELECT source, MAX(severity) FROM events GROUP BY source"))
    assert sev["defender"] == 3 and sev["powershell"] == 0 and sev["security"] == 4 and sev["sysmon"] == 3
    # eventos benignos de sysmon: Info
    assert mixed.query("SELECT COUNT(*) FROM events WHERE source='sysmon' AND severity=0") == [(mixed.N_SYSMON,)]
    rules = sorted(r[0] for r in mixed.query("SELECT rule_id FROM alerts"))
    assert rules == ["TG-IDN-001", "TG-IDN-002", "TG-MAL-001", "TG-PRC-003"] or (
        set(rules) >= {"TG-IDN-001", "TG-IDN-002", "TG-MAL-001", "TG-PRC-003"}
    )
    # sin alertas duplicadas por (regla, evento)
    dup = mixed.query("SELECT COUNT(*) FROM (SELECT event_uid, rule_id FROM alerts GROUP BY 1,2 HAVING COUNT(*)>1)")
    assert dup == [(0,)]
    # un marcador por canal, guardado tras haberse guardado todos sus eventos
    marks = dict(mixed.query("SELECT channel, bookmark_xml FROM bookmarks"))
    assert marks[SYSMON] == "<S/>" and marks["PS"] == "<PS/>" and marks[DEFENDER] == "<Def/>"
    for f in mixed.feeders.values():
        assert f.done.is_set()


def test_presion_dura_real_guarda_medias_y_alertas_sin_bloquear_el_canal(mixed: MixedRig, monkeypatch) -> None:
    core = mixed.core()
    core.startup()
    try:
        w = core.writer
        monkeypatch.setattr(w, "_maybe_check_pressure", lambda force=False: None)
        with w._lock:
            w._pressure = 2
        info = _benign_sysmon(mixed.now, 1)
        med = sysmon_obs(mixed.now, 2)  # PowerShell codificado: Alta
        assert core.pipeline.submit_observation(info) is True  # Info: descartado, el marcador avanza
        # SEC-01: la presión no retiene un evento Alta: se guarda con su alerta y el canal avanza
        assert core.pipeline.submit_observation(med) is True
        assert w.flush(10)
        assert mixed.query("SELECT COUNT(*) FROM alerts WHERE rule_id='TG-PRC-003'") == [(1,)]
        assert mixed.query("SELECT COUNT(*) FROM events WHERE source='sysmon'") == [(1,)]
        assert not w.tainted_channels()
        with w._lock:
            w._pressure = 0  # recuperación
        assert core.pipeline.submit_observation(med) is True  # releer lo mismo no duplica nada
        assert w.flush(10)
        assert mixed.query("SELECT COUNT(*) FROM events WHERE source='sysmon'") == [(1,)]
    finally:
        assert core.shutdown(20.0).clean


def test_contrapresion_del_escritor_con_reintento_no_duplica_alertas(mixed: MixedRig, monkeypatch) -> None:
    core = mixed.core()
    core.startup()
    try:
        w = core.writer
        real = w.submit_result
        calls = {"n": 0}

        def flaky(item: Any, timeout: float = 0.5, *, will_retry: bool = False) -> str:
            calls["n"] += 1
            if calls["n"] % 2 == 1:
                return "rejected"
            return real(item, timeout, will_retry=will_retry)

        monkeypatch.setattr(w, "submit_result", flaky)
        obs = sysmon_obs(mixed.now, 3)
        tries = 0
        while not core.pipeline.submit_observation(obs):
            tries += 1
            assert tries < 20
        assert w.flush(10)
        assert mixed.query("SELECT COUNT(*) FROM alerts WHERE rule_id='TG-PRC-003'") == [(1,)]
        assert mixed.query("SELECT COUNT(*) FROM events WHERE source='sysmon'") == [(1,)]
    finally:
        assert core.shutdown(20.0).clean
