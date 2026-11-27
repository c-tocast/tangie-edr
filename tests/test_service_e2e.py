"""Extremo a extremo en proceso: almacenamiento REAL, reglas y motor REALES, colectores falsos que alimentan la canalización."""

from __future__ import annotations

import os
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from storage_support import Env as StorageEnv  # noqa: F401
from storage_support import env  # noqa: F401  (fixture: ACL anulada en un directorio temporal)
from tangie.collectors.base import CollectorHealth
from tangie.common.config import CollectorsConfig, StorageConfig, TangieConfig, load_config
from tangie.common.paths import TangiePaths
from tangie.detection.loader import load_rules
from tangie.detection.observation import Observation, make_observation
from tangie.service.core import CoreDeps, ServiceCore
from tangie.storage import db, repository

ROOT = Path(__file__).resolve().parent.parent
RESOURCES = ROOT / "tangie" / "resources"
SYSMON = "Microsoft-Windows-Sysmon/Operational"
PS_CMD = (
    "powershell.exe -NoProfile -EncodedCommand "
    "SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA"
)


class Feeder:
    """Colector falso: entrega sus observaciones por la canalización (reintentando ante contrapresión)."""

    def __init__(self, name: str, sink: Any, items: list[Observation], channel: str, bookmark: str) -> None:
        self.name = name
        self._sink, self._items, self._channel, self._bookmark = sink, items, channel, bookmark
        self._stop = threading.Event()
        self.done = threading.Event()
        self._thread = threading.Thread(target=self._run, name=f"feeder-{name}")

    def start(self) -> None:
        self._thread.start()

    def _run(self) -> None:
        for item in self._items:
            while not self._sink.submit_observation(item):
                if self._stop.wait(0.01):
                    return
        while not self._sink.submit_bookmark(self._channel, self._bookmark):
            if self._stop.wait(0.01):
                return
        self.done.set()

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        self._thread.join(timeout)

    def alive(self) -> bool:
        return self._thread.is_alive()

    def health(self) -> CollectorHealth:
        return CollectorHealth(name=self.name, state="stopped" if self._stop.is_set() else "running")


def sysmon_obs(now: datetime, rid: int) -> Observation:
    return make_observation(
        "sysmon", 1,
        {
            "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "OriginalFileName": "PowerShell.EXE",
            "CommandLine": PS_CMD,
            "ParentImage": "C:\\Windows\\explorer.exe",
            "User": "PC\\usuario",
        },
        time_utc=now, channel=SYSMON, provider="Microsoft-Windows-Sysmon", record_id=rid,
    )  # fmt: skip


def security_obs(event_id: int, now: datetime, rid: int) -> Observation:
    return make_observation(
        "security", event_id,
        {"IpAddress": "203.0.113.9", "TargetUserName": "admin", "LogonType": "3", "WorkstationName": "X"},
        time_utc=now, channel="Security", provider="Microsoft-Windows-Security-Auditing", record_id=rid,
    )  # fmt: skip


def burst(now: datetime) -> list[Observation]:
    items = [security_obs(4625, now + timedelta(milliseconds=100 * i), 1000 + i) for i in range(5)]
    items.append(security_obs(4624, now + timedelta(seconds=1), 1010))
    return items


class Rig:
    def __init__(self, env: Any, tmp_path: Path, *, config: TangieConfig | None = None) -> None:
        self.env = env
        base = Path(env.root) / "Tangie-EDR"
        self.paths = TangiePaths(
            install_dir=str(ROOT),
            resources_dir=str(RESOURCES),
            data_root=str(base),
            data_dir=str(base / "data"),
            logs_dir=str(base / "logs"),
            config_path=str(base / "config.json"),
            db_path=str(base / "data" / "tangie.db"),
        )
        self.config = config or TangieConfig(
            collectors=CollectorsConfig(
                sysmon=True, security=True, system=False, defender=False, powershell=False,
                arp=False, persistence=False, tamper=False,
            ),  # fmt: skip
            storage=StorageConfig(batch_timeout_seconds=0.1),
        )
        self.feeders: dict[str, Feeder] = {}
        self.contexts: list[Any] = []
        self.now = datetime.now(timezone.utc)

    def deps(self) -> CoreDeps:
        def secure(path: str, allow_users_read: bool = False, *, root: str) -> None:
            os.makedirs(path, exist_ok=True)

        return CoreDeps(
            program_data_dir=lambda: self.env.root,
            secure_directory=secure,
            verify_secure_tree=lambda path, root: None,
            configure_logging=lambda *a, **k: None,
            load_config=load_config,
            load_rules=lambda rules_dir, root, *, disabled_ids=(): load_rules(
                str(RESOURCES / "rules"), str(RESOURCES), disabled_ids=disabled_ids
            ),
        )

    def makers(self) -> dict[str, Any]:
        def sysmon(ctx: Any) -> Feeder:
            self.contexts.append(ctx)
            feeder = Feeder("evtlog-sysmon", ctx.sink, [sysmon_obs(self.now, 77)], SYSMON, "<Bookmark Sysmon/>")
            self.feeders["sysmon"] = feeder
            return feeder

        def security(ctx: Any) -> Feeder:
            feeder = Feeder("evtlog-security", ctx.sink, burst(self.now), "Security", "<Bookmark Security/>")
            self.feeders["security"] = feeder
            return feeder

        return {"evtlog-sysmon": sysmon, "evtlog-security": security}

    def core(self) -> ServiceCore:
        return ServiceCore(self.paths, self.config, deps=self.deps(), makers=self.makers(), frozen=True)

    def run_once(self, *, wait: bool = True) -> ServiceCore:
        core = self.core()
        core.startup()
        core._start_collectors()
        if wait:
            for feeder in self.feeders.values():
                assert feeder.done.wait(20), "los colectores falsos no terminaron"
        core.tick()
        report = core.shutdown(20.0)
        assert report.clean, report
        return core

    def query(self, sql: str, params: tuple = ()) -> list[tuple]:
        conn = db.open_read_connection(self.paths.db_path, self.env.root)
        try:
            return conn.execute(sql, params).fetchall()
        finally:
            conn.close()


@pytest.fixture
def rig(env, tmp_path):  # noqa: F811
    return Rig(env, tmp_path)


def test_alertas_eventos_y_marcadores_llegan_a_la_base(rig: Rig) -> None:
    rig.run_once()
    alerts = {r[0]: (r[1], r[2], r[3]) for r in rig.query("SELECT rule_id, severity, category, is_tamper FROM alerts")}
    assert alerts["TG-PRC-003"][0] == 3  # PowerShell codificado: Alta
    assert alerts["TG-IDN-001"][0] == 3  # fuerza bruta: Alta
    assert alerts["TG-IDN-002"][0] == 4  # inicio de sesión tras la fuerza bruta: Crítica
    assert set(alerts) == {"TG-PRC-003", "TG-IDN-001", "TG-IDN-002"}
    events = rig.query("SELECT source, channel, record_id, severity, title FROM events ORDER BY id")
    assert len(events) == 7
    by_title = {}
    for source, channel, rid, severity, title in events:
        by_title.setdefault(title, []).append(severity)
    assert by_title["Proceso creado"] == [3]
    assert sorted(by_title["Inicio de sesión fallido"]) == [0, 0, 0, 0, 3]  # solo el quinto cruza el umbral
    assert by_title["Inicio de sesión correcto"] == [4]
    assert {(e[1], e[2]) for e in events if e[0] == "sysmon"} == {(SYSMON, 77)}
    # cada alerta apunta a su evento almacenado
    linked = rig.query("SELECT COUNT(*) FROM alerts a JOIN events e ON e.event_uid = a.event_uid")
    assert linked == [(3,)]
    bookmarks = dict(rig.query("SELECT channel, bookmark_xml FROM bookmarks"))
    assert bookmarks == {SYSMON: "<Bookmark Sysmon/>", "Security": "<Bookmark Security/>"}


def test_latido_y_cierre_limpio_quedan_guardados(rig: Rig) -> None:
    rig.run_once()
    state = dict(rig.query("SELECT key, value FROM service_state"))
    assert state["clean_shutdown"] == "1"
    beat = datetime.fromisoformat(state["last_seen"])
    assert abs((datetime.now(timezone.utc) - beat).total_seconds()) < 60


def test_segundo_arranque_recibe_los_marcadores_y_no_duplica_eventos_ni_alertas(rig: Rig) -> None:
    rig.run_once()
    second = rig.core()
    second.startup()
    try:
        assert second.state.bookmarks == {SYSMON: "<Bookmark Sysmon/>", "Security": "<Bookmark Security/>"}
        assert second.state.last_seen is not None
        second._start_collectors()  # releen lo mismo (el marcador no los cubre en esta prueba)
        for feeder in rig.feeders.values():
            assert feeder.done.wait(20)
    finally:
        assert second.shutdown(20.0).clean
    assert rig.query("SELECT COUNT(*) FROM events") == [(7,)]  # misma identidad: ni un evento más
    rules = [r[0] for r in rig.query("SELECT rule_id FROM alerts ORDER BY id")]
    assert sorted(rules) == ["TG-IDN-001", "TG-IDN-002", "TG-PRC-003"]  # las nuevas se fusionaron en las abiertas
    counts = dict(rig.query("SELECT rule_id, count FROM alerts"))
    assert counts["TG-PRC-003"] == 2


def test_hueco_de_servicio_real_genera_la_alerta_de_interrupcion(rig: Rig) -> None:
    rig.run_once()
    conn, _ = db.open_write_connection(rig.paths.db_path, rig.env.root, max_db_mb=50)
    old = (datetime.now(timezone.utc) - timedelta(minutes=30)).isoformat()
    conn.execute("UPDATE service_state SET value = ? WHERE key = 'last_seen'", (old,))
    conn.close()
    rig.feeders.clear()
    core = rig.core()
    core.startup()
    assert core.shutdown(20.0).clean
    rules = [r[0] for r in rig.query("SELECT rule_id FROM alerts WHERE is_tamper = 1")]
    assert rules == ["TG-TMP-006"]
    ev = rig.query("SELECT details_json FROM events WHERE source = 'tamper'")
    assert len(ev) == 1 and "estuvo inactivo" in ev[0][0]


def test_base_vacia_sin_colectores_arranca_y_se_apaga_sin_alertas(env, tmp_path) -> None:  # noqa: F811
    config = TangieConfig(
        collectors=CollectorsConfig(
            sysmon=False, security=False, system=False, defender=False, powershell=False,
            arp=False, persistence=False, tamper=False,
        ),  # fmt: skip
        storage=StorageConfig(batch_timeout_seconds=0.1),
    )
    r = Rig(env, tmp_path, config=config)
    core = r.core()
    core.startup()
    stop = threading.Event()
    stop.set()
    assert core.run(stop) == 0
    assert core.shutdown(20.0).clean
    assert r.query("SELECT COUNT(*) FROM alerts") == [(0,)]


def test_las_ayudas_de_estado_leen_lo_que_escribio_el_servicio(rig: Rig) -> None:
    rig.run_once()
    conn = db.open_read_connection(rig.paths.db_path, rig.env.root)
    try:
        assert repository.get_service_state(conn, "last_seen") is not None
        assert repository.device_map(conn) == {} and repository.list_persistence_items(conn) == {}
    finally:
        conn.close()
