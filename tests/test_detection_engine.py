"""Pruebas de engine."""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

import pytest

from tangie.common.config import DetectionConfig
from tangie.common.models import Severity
from tangie.detection import engine as engine_mod
from tangie.detection.engine import BREAKER_RULE_ID, DetectionEngine
from tangie.detection.loader import CompiledRule, build_ruleset, parse_rules_text
from tangie.detection.observation import make_observation
from tangie.storage.records import AlertRecord
from test_detection_loader import rule_text

T0 = datetime(2026, 5, 1, 12, 0, 0, tzinfo=timezone.utc)


class Clock:
    def __init__(self) -> None:
        self.now = T0

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)


class Mono:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


class Cpu:
    def __init__(self) -> None:
        self.t = 0

    def __call__(self) -> int:
        return self.t


def build(texts, config=None, **kw):
    rules = [parse_rules_text(t.encode(), "x")[0] for t in texts]
    ruleset = build_ruleset(rules)
    assert ruleset.rejected == ()
    clock = kw.pop("clock", None) or Clock()
    return DetectionEngine(ruleset, config or DetectionConfig(), clock=clock, **kw), clock


_n = [0]


def obs(image="C:\\x\\a.exe", *, source="sysmon", event_id=1, time_utc=T0, **fields):
    _n[0] += 1
    return make_observation(
        source, event_id, {"Image": image, **fields}, time_utc=time_utc, channel="Ch",
        provider="Pv", record_id=_n[0],
    )


def test_enrutamiento_por_origen_e_id() -> None:
    eng, _ = build([rule_text()])
    assert len(eng.evaluate(obs())) == 1
    assert eng.evaluate(obs(event_id=2)) == []
    assert eng.evaluate(obs(source="security")) == []
    assert eng.evaluate(obs("C:\\x\\b.exe")) == []


def test_solo_se_evalua_lo_indexado(monkeypatch) -> None:
    seen: list[str] = []
    real = CompiledRule.matches

    def spy(self, o):
        seen.append(self.id)
        return real(self, o)

    monkeypatch.setattr(CompiledRule, "matches", spy)
    eng, _ = build([rule_text("TG-TST-001"), rule_text("TG-TST-002").replace("event_ids: [1]", "event_ids: [3]")])
    eng.evaluate(obs())
    assert seen == ["TG-TST-001"]


def test_reglas_desactivadas_por_configuracion() -> None:
    cfg = DetectionConfig(disabled_rule_ids=("TG-TST-001",))
    eng, _ = build([rule_text("TG-TST-001"), rule_text("TG-TST-002")], cfg)
    assert [a.rule_id for a in eng.evaluate(obs())] == ["TG-TST-002"]
    assert eng.health().rules_inactive_config == ("TG-TST-001",)
    off, _ = build([rule_text()], DetectionConfig(enabled=False))
    assert off.evaluate(obs()) == []


def test_after_inactiva_si_se_desactiva_la_referenciada() -> None:
    count = rule_text("TG-TST-001").replace(
        "evidence_fields: [Image]",
        "correlation: {type: count, group_by: [User], threshold: 2, window_seconds: 60}",
    )
    after = rule_text("TG-TST-002").replace(
        "evidence_fields: [Image]",
        "correlation: {type: after, rule: TG-TST-001, group_by: [User], window_seconds: 60}",
    )
    eng, _ = build([count, after], DetectionConfig(disabled_rule_ids=("TG-TST-001",)))
    assert eng.health().rules_inactive_config == ("TG-TST-001", "TG-TST-002")


def test_mapeo_de_alerta_y_evidencia() -> None:
    text = rule_text("TG-TST-001").replace("evidence_fields: [Image]", "is_tamper: true\nevidence_fields: [Image, CommandLine, User]")
    eng, _ = build([text])
    big = "A" * 40000
    o = obs(CommandLine=big, User="PC\\x")
    (alert,) = eng.evaluate(o)
    assert isinstance(alert, AlertRecord)
    assert alert.rule_id == "TG-TST-001" and alert.severity is Severity.MEDIUM
    assert alert.mitre_tactic == "TA0002" and alert.mitre_technique == "T1059"
    assert alert.is_tamper and alert.recommendation == "Revisa"
    assert alert.event_id == o.event_uid()
    assert alert.first_seen == alert.last_seen == T0
    ev = alert.evidence
    assert ev["Image"] == "C:\\x\\a.exe" and ev["User"] == "PC\\x"
    assert ev["source"] == "sysmon" and ev["channel"] == "Ch" and ev["event_id"] == "1"
    assert ev["record_id"] == str(o.record_id)
    assert ev["CommandLine_len"] == "40000" and len(ev["CommandLine_sha256"]) == 64
    assert "Image_len" not in ev
    assert len(ev["CommandLine"]) <= 4096  # AlertRecord sanea cada valor


def test_group_key_hash_determinista_y_dependiente_de_la_evidencia() -> None:
    eng, _ = build([rule_text()])
    (a1,) = eng.evaluate(obs("C:\\x\\a.exe"))
    (a2,) = eng.evaluate(obs("C:\\X\\A.EXE"))  # misma vista de comparación
    (a3,) = eng.evaluate(obs("C:\\y\\a.exe"))
    assert a1.group_key_hash == a2.group_key_hash != a3.group_key_hash
    eng2, _ = build([rule_text()])
    (b1,) = eng2.evaluate(obs("C:\\x\\a.exe"))
    assert b1.group_key_hash == a1.group_key_hash
    other, _ = build([rule_text("TG-TST-002")])
    (c1,) = other.evaluate(obs("C:\\x\\a.exe"))
    assert c1.group_key_hash != a1.group_key_hash


def test_marca_de_tiempo_se_ajusta() -> None:
    eng, _ = build([rule_text()])
    (a,) = eng.evaluate(obs(time_utc=datetime(9999, 1, 1, tzinfo=timezone.utc)))
    assert a.first_seen == T0 + timedelta(minutes=5)
    (b,) = eng.evaluate(obs(time_utc=datetime(1970, 1, 1, tzinfo=timezone.utc)))
    assert b.last_seen == T0 - timedelta(minutes=5)


def test_correlacion_count_en_el_motor() -> None:
    count = rule_text("TG-TST-001").replace(
        "evidence_fields: [Image]",
        "correlation: {type: count, group_by: [User], threshold: 3, window_seconds: 60}",
    )
    eng, clock = build([count])
    assert eng.evaluate(obs(User="u1", time_utc=T0)) == []
    assert eng.evaluate(obs(User="u2", time_utc=T0)) == []
    clock.advance(1)
    assert eng.evaluate(obs(User="u1", time_utc=clock())) == []
    clock.advance(1)
    (alert,) = eng.evaluate(obs(User="U1", time_utc=clock()))
    assert alert.first_seen == T0 and alert.last_seen == T0 + timedelta(seconds=2)
    assert alert.evidence["correlation_count"] == "3"
    assert alert.first_seen <= alert.last_seen


def test_correlacion_after_en_el_motor() -> None:
    count = rule_text("TG-TST-001").replace(
        "evidence_fields: [Image]",
        "correlation: {type: count, group_by: [User], threshold: 2, window_seconds: 60}",
    )
    after = rule_text("TG-TST-002").replace("event_ids: [1]", "event_ids: [3]").replace(
        "evidence_fields: [Image]",
        "correlation: {type: after, rule: TG-TST-001, group_by: [User], window_seconds: 600}",
    )
    eng, clock = build([count, after])
    assert eng.evaluate(obs(event_id=3, User="u1")) == []  # aún no hay disparo previo
    eng.evaluate(obs(User="u1"))
    (fired,) = eng.evaluate(obs(User="u1"))
    assert fired.rule_id == "TG-TST-001"
    clock.advance(300)
    assert eng.evaluate(obs(event_id=3, User="otro", time_utc=clock())) == []
    (alert,) = eng.evaluate(obs(event_id=3, User="U1", time_utc=clock()))
    assert alert.rule_id == "TG-TST-002" and alert.evidence["after_rule"] == "TG-TST-001"
    clock.advance(400)
    assert eng.evaluate(obs(event_id=3, User="u1", time_utc=clock())) == []


def test_evictiones_en_health() -> None:
    count = rule_text("TG-TST-001").replace(
        "evidence_fields: [Image]",
        "correlation: {type: count, group_by: [User], threshold: 5, window_seconds: 60}",
    )
    eng, _ = build([count], DetectionConfig(max_correlation_keys=100))
    for i in range(150):
        eng.evaluate(obs(User=f"u{i}"))
    assert eng.health().correlation_evictions == 50


def test_aislamiento_de_excepciones(monkeypatch) -> None:
    real = CompiledRule.matches

    def boom(self, o):
        if self.id == "TG-TST-001":
            raise RuntimeError("fallo interno")
        return real(self, o)

    monkeypatch.setattr(CompiledRule, "matches", boom)
    eng, _ = build([rule_text("TG-TST-001"), rule_text("TG-TST-002")])
    assert [a.rule_id for a in eng.evaluate(obs())] == ["TG-TST-002"]
    eng.evaluate(obs())
    health = eng.health()
    assert health.eval_errors == 2 and health.eval_errors_by_rule == {"TG-TST-001": 2}


def _normal(alerts) -> list:
    return [a for a in alerts if a.rule_id != engine_mod.SUPPRESSION_RULE_ID]


def _notices(alerts) -> list:
    return [a for a in alerts if a.rule_id == engine_mod.SUPPRESSION_RULE_ID]


def test_limite_por_grupo_100_por_minuto() -> None:
    mono = Mono()
    eng, _ = build([rule_text()], monotonic=mono)
    out = [a for _ in range(130) for a in eng.evaluate(obs("C:\\mismo\\a.exe"))]
    assert len(_normal(out)) == 100
    assert eng.health().suppressed == {"TG-TST-001": 30}
    (notice,) = _notices(out)  # un solo aviso aunque se sigan suprimiendo
    assert notice.is_tamper and notice.severity is Severity.HIGH
    assert notice.title == "Alertas suprimidas por exceso de volumen"
    assert notice.evidence["rule_id"] == "TG-TST-001" and notice.evidence["suppressed"] == "1"
    mono.t += 6.0  # 10 fichas
    assert len(_normal(eng.evaluate(obs("C:\\mismo\\a.exe")))) == 1


def test_muchos_grupos_no_superan_300_por_minuto() -> None:
    mono = Mono()
    eng, _ = build([rule_text()], monotonic=mono)
    out = [a for i in range(450) for a in eng.evaluate(obs(f"C:\\x{i}\\a.exe"))]
    assert len(_normal(out)) == 300
    assert eng.health().suppressed == {"TG-TST-001": 150}
    assert len(_notices(out)) == 1


def test_el_aviso_se_repite_cada_10_minutos_y_nunca_se_suprime() -> None:
    mono = Mono()
    eng, _ = build([rule_text()], monotonic=mono)
    first = [a for i in range(320) for a in eng.evaluate(obs(f"C:\\x{i}\\a.exe"))]
    assert len(_notices(first)) == 1
    mono.t += 300  # menos de 10 min: no hay segundo aviso
    out = [a for i in range(900) for a in eng.evaluate(obs(f"C:\\y{i}\\a.exe"))]
    assert _notices(out) == []
    mono.t += 301
    out = [a for i in range(900) for a in eng.evaluate(obs(f"C:\\z{i}\\a.exe"))]
    (notice,) = _notices(out)
    assert int(notice.evidence["suppressed"]) > 1


@pytest.mark.parametrize(
    "change",
    [("severity: media", "severity: critica"), ("evidence_fields: [Image]", "is_tamper: true\nevidence_fields: [Image]")],
)
def test_reglas_criticas_hasta_1000_por_minuto_con_aviso(change) -> None:
    mono = Mono()
    eng, _ = build([rule_text().replace(*change)], monotonic=mono)
    # Un solo origen (mismo grupo) vacía el cubo de la regla: 1000/min y el resto, suprimido.
    out = [a for _ in range(1100) for a in eng.evaluate(obs("C:\\ruidoso\\a.exe"))]
    assert len(_normal(out)) == 1000
    assert eng.health().suppressed == {"TG-TST-001": 100}
    (notice,) = _notices(out)
    assert notice.evidence["rule_id"] == "TG-TST-001" and notice.evidence["suppressed"] == "1"
    # Con el cubo vacío, otro grupo nuevo conserva su primer alert crítico...
    assert len(_normal(eng.evaluate(obs("C:\\otro\\a.exe")))) == 1
    # ...pero ese mismo grupo, dentro de la ventana, queda suprimido, igual que el ruidoso.
    assert _normal(eng.evaluate(obs("C:\\otro\\a.exe"))) == []
    assert _normal(eng.evaluate(obs("C:\\ruidoso\\a.exe"))) == []


def test_la_garantia_del_primer_alert_tiene_tope_y_ventana() -> None:
    mono = Mono()
    text = rule_text().replace("severity: media", "severity: critica")
    eng, _ = build([text], monotonic=mono)
    out = [a for i in range(2300) for a in eng.evaluate(obs(f"C:\\x{i}\\a.exe"))]
    assert len(_normal(out)) == 2000  # 1000 del cubo de la regla + 1000 garantizados
    assert eng.health().suppressed == {"TG-TST-001": 300}
    mono.t += 61  # ambos cubos se rellenan
    assert len(_normal(eng.evaluate(obs("C:\\x0\\a.exe")))) == 1  # hay fichas: pasa por el cubo normal
    mono.t += 601  # fuera de la ventana de 10 min, el grupo vuelve a ser "nuevo"
    for _ in range(1100):
        eng.evaluate(obs("C:\\ruido\\a.exe"))
    assert len(_normal(eng.evaluate(obs("C:\\x1\\a.exe")))) == 1


def test_resumen_del_aviso_acotado_a_10_pares_distintos() -> None:
    mono = Mono()
    text = rule_text().replace("severity: media", "severity: critica")
    eng, _ = build([text], monotonic=mono)
    for _ in range(1000):  # vacía el cubo con un grupo
        eng.evaluate(obs("C:\\ruidoso\\a.exe"))
    first = [a for _ in range(30) for a in eng.evaluate(obs("C:\\ruidoso\\a.exe"))]
    (notice,) = _notices(first)
    samples = {k: v for k, v in notice.evidence.items() if k.startswith("sample_")}
    assert list(samples) == ["sample_1"]  # un solo par distinto (mismo grupo y misma evidencia)
    gkey, digest = samples["sample_1"].split(":")
    assert len(gkey) == 64 and len(digest) == 64 and notice.evidence["suppressed"] == "1"
    # 40 grupos distintos suprimidos (cubo de garantía vacío): el resumen llega a 10 como mucho
    for i in range(1000):
        eng.evaluate(obs(f"C:\\g{i}\\a.exe"))
    for i in range(40):
        eng.evaluate(obs(f"C:\\h{i}\\a.exe"))
    mono.t += 601
    for _ in range(1000):  # vuelve a vaciar el cubo de la regla con otro grupo
        eng.evaluate(obs("C:\\ruido2\\a.exe"))
    out = [a for _ in range(5) for a in eng.evaluate(obs("C:\\ruido2\\a.exe"))]
    (second,) = _notices(out)
    keys = [k for k in second.evidence if k.startswith("sample_")]
    assert 1 <= len(keys) <= 10
    pairs = [second.evidence[k] for k in keys]
    assert len(set(pairs)) == len(pairs) and all(len(p) == 129 for p in pairs)
    assert len(second.evidence) <= 4 + 10  # acotado


def test_la_expulsion_del_lru_no_crea_fichas(monkeypatch) -> None:
    monkeypatch.setattr(engine_mod, "MAX_BUCKETS", 5)
    mono = Mono()
    eng, _ = build([rule_text()], monotonic=mono)
    out = [a for i in range(300) for a in eng.evaluate(obs(f"C:\\x{i}\\a.exe"))]
    assert len(_normal(out)) == 300 and len(eng._buckets) == 5
    # x0 fue expulsado del LRU: su cubo nuevo hereda las fichas del cubo de la regla (0)
    assert _normal(eng.evaluate(obs("C:\\x0\\a.exe"))) == []
    assert _normal(eng.evaluate(obs("C:\\x1\\a.exe"))) == []
    mono.t += 60  # el cubo de la regla se rellena entero
    out = [a for i in range(320) for a in eng.evaluate(obs(f"C:\\w{i}\\a.exe"))]
    assert len(_normal(out)) == 300


def test_salud_basica() -> None:
    eng, _ = build([rule_text()])
    h = eng.health()
    assert h.rules_loaded == 1 and h.rules_rejected == 0 and h.eval_errors == 0
    assert h.rules_disabled_runtime == () and h.suppressed == {} and h.budget_overruns == {}
    eng.tick()


# --- disyuntor de CPU ---------------------------------------------------------


def _slow(monkeypatch, cpu: Cpu, ns: int):
    real = CompiledRule.matches

    def slow(self, o):
        cpu.t += ns
        return real(self, o)

    monkeypatch.setattr(CompiledRule, "matches", slow)


def test_se_mide_con_tiempo_de_cpu_del_hilo() -> None:
    eng, _ = build([rule_text()])
    assert eng._cpu is time.thread_time_ns
    assert engine_mod.RULE_BUDGET_NS == 20_000_000


def _trip(eng, mono) -> list:
    out = []
    for _ in range(3):
        out = eng.evaluate(obs())
    return out


def test_disyuntor_semiabierto_y_alerta_de_manipulacion(monkeypatch) -> None:
    cpu, mono = Cpu(), Mono()
    _slow(monkeypatch, cpu, 25_000_000)
    eng, _ = build([rule_text()], cpu_timer=cpu, monotonic=mono)
    assert len(eng.evaluate(obs())) == 1 and len(eng.evaluate(obs())) == 1  # 2 excesos: sigue activa
    third = eng.evaluate(obs())
    assert [a.rule_id for a in third] == ["TG-TST-001", BREAKER_RULE_ID]
    tamper = third[1]
    assert tamper.is_tamper and tamper.severity is Severity.HIGH
    assert tamper.category.value == "manipulacion"
    assert (tamper.mitre_tactic, tamper.mitre_technique) == ("TA0112", "T1685")
    assert tamper.evidence["rule_id"] == "TG-TST-001" and tamper.evidence["cooldown_seconds"] == "600"
    assert eng.health().rules_disabled_runtime == ("TG-TST-001",)
    assert eng.evaluate(obs()) == []
    mono.t += 599
    assert eng.evaluate(obs()) == []
    mono.t += 1  # fin del enfriamiento: vuelve a evaluarse
    assert [a.rule_id for a in eng.evaluate(obs())] == ["TG-TST-001"]
    assert eng.health().rules_disabled_runtime == ()
    assert eng.health().budget_overruns["TG-TST-001"] == 4


def test_enfriamiento_exponencial_con_tope(monkeypatch) -> None:
    cpu, mono = Cpu(), Mono()
    _slow(monkeypatch, cpu, 30_000_000)
    eng, _ = build([rule_text()], cpu_timer=cpu, monotonic=mono)
    cooldowns = []
    for _ in range(6):
        out = _trip(eng, mono)
        tamper = [a for a in out if a.rule_id == BREAKER_RULE_ID]
        assert len(tamper) == 1
        cooldown = int(tamper[0].evidence["cooldown_seconds"])
        cooldowns.append(cooldown)
        mono.t += cooldown  # espera exactamente el enfriamiento
    assert cooldowns == [600, 1200, 2400, 3600, 3600, 3600]


def test_excesos_antiguos_no_cuentan(monkeypatch) -> None:
    cpu, mono = Cpu(), Mono()
    _slow(monkeypatch, cpu, 25_000_000)
    eng, _ = build([rule_text()], cpu_timer=cpu, monotonic=mono)
    eng.evaluate(obs())
    eng.evaluate(obs())
    mono.t += 601
    out = eng.evaluate(obs())
    assert [a.rule_id for a in out] == ["TG-TST-001"]  # solo 1 exceso reciente
    assert eng.health().rules_disabled_runtime == ()


def test_dentro_del_presupuesto_no_cuenta(monkeypatch) -> None:
    cpu, mono = Cpu(), Mono()
    _slow(monkeypatch, cpu, 20_000_000)  # justo en el límite
    eng, _ = build([rule_text()], cpu_timer=cpu, monotonic=mono)
    for _ in range(10):
        eng.evaluate(obs())
    assert eng.health().budget_overruns == {} and eng.health().rules_disabled_runtime == ()


@pytest.mark.parametrize(
    "change",
    [
        ("severity: media", "severity: alta"),
        ("severity: media", "severity: critica"),
        ("evidence_fields: [Image]", "is_tamper: true\nevidence_fields: [Image]"),
    ],
)
def test_reglas_criticas_nunca_se_desactivan(monkeypatch, change) -> None:
    cpu, mono = Cpu(), Mono()
    _slow(monkeypatch, cpu, 50_000_000)
    eng, _ = build([rule_text().replace(*change)], cpu_timer=cpu, monotonic=mono)
    for i in range(12):
        out = eng.evaluate(obs(f"C:\\{i}\\a.exe"))
        assert [a.rule_id for a in out] == ["TG-TST-001"]
    health = eng.health()
    assert health.rules_disabled_runtime == () and health.budget_overruns == {"TG-TST-001": 12}


def test_la_ventana_del_reloj_de_pared_no_desactiva(monkeypatch) -> None:
    """Un reloj de pared lento (equipo cargado) no cuenta: solo el tiempo de CPU."""
    mono = Mono()
    eng, _ = build([rule_text()], monotonic=mono)
    real = CompiledRule.matches

    def wall_slow(self, o):
        mono.t += 5.0  # tarda 5 s de pared pero 0 de CPU
        return real(self, o)

    monkeypatch.setattr(CompiledRule, "matches", wall_slow)
    for _ in range(10):
        eng.evaluate(obs())
    assert eng.health().rules_disabled_runtime == () and eng.health().budget_overruns == {}


def test_las_vistas_se_calculan_antes_del_cronometro(monkeypatch) -> None:
    from tangie.detection import observation as observation_mod

    cpu = Cpu()
    real = observation_mod.match_view

    def slow_view(name, value, *, cased=False):
        cpu.t += 50_000_000  # normalizar "cuesta" 50 ms de CPU
        return real(name, value, cased=cased)

    monkeypatch.setattr(observation_mod, "match_view", slow_view)
    eng, _ = build([rule_text()], cpu_timer=cpu, monotonic=Mono())
    for i in range(10):
        eng.evaluate(obs(f"C:\\{i}\\a.exe"))
    assert eng.health().budget_overruns == {} and eng.health().rules_disabled_runtime == ()


def test_el_contador_de_disparos_decae_tras_6_horas(monkeypatch) -> None:
    cpu, mono = Cpu(), Mono()
    _slow(monkeypatch, cpu, 25_000_000)
    eng, _ = build([rule_text()], cpu_timer=cpu, monotonic=mono)
    first = [a for a in _trip(eng, mono) if a.rule_id == BREAKER_RULE_ID]
    assert first[0].evidence["cooldown_seconds"] == "600"
    mono.t += 601
    second = [a for a in _trip(eng, mono) if a.rule_id == BREAKER_RULE_ID]
    assert second[0].evidence["cooldown_seconds"] == "1200"
    mono.t += 1201 + 6 * 3600
    third = [a for a in _trip(eng, mono) if a.rule_id == BREAKER_RULE_ID]
    assert third[0].evidence["cooldown_seconds"] == "600" and third[0].evidence["trips"] == "1"


# --- correlación: tormenta de expulsiones ------------------------------------------


def test_tormenta_de_expulsiones_genera_alerta_integrada() -> None:
    count = rule_text("TG-TST-001").replace(
        "evidence_fields: [Image]",
        "correlation: {type: count, group_by: [User], threshold: 5, window_seconds: 3600}",
    )
    eng, _ = build([count], DetectionConfig(max_correlation_keys=100))
    out = [a for i in range(400) for a in eng.evaluate(obs(User=f"u{i}"))]
    storms = [a for a in out if a.rule_id == engine_mod.EVICTION_RULE_ID]
    assert len(storms) == 1
    (storm,) = storms
    assert storm.is_tamper and storm.severity is Severity.HIGH and storm.category.value == "manipulacion"
    assert storm.evidence["rule_id"] == "TG-TST-001" and int(storm.evidence["evictions"]) > 100
    assert (storm.mitre_tactic, storm.mitre_technique) == ("TA0112", "T1685")


def test_pulverizacion_no_desaloja_al_atacante_real() -> None:
    count = rule_text("TG-TST-001").replace(
        "evidence_fields: [Image]",
        "correlation: {type: count, group_by: [User], threshold: 5, window_seconds: 3600}",
    )
    eng, _ = build([count], DetectionConfig(max_correlation_keys=100))
    for _ in range(4):
        eng.evaluate(obs(User="atacante"))
    import random

    rng = random.Random(7)
    for _ in range(10_000):
        eng.evaluate(obs(User=f"u{rng.getrandbits(48):x}"))
    fired = [a for a in eng.evaluate(obs(User="atacante")) if a.rule_id == "TG-TST-001"]
    assert len(fired) == 1


# --- evidencia, proveedores, campos descartados, reglas tamper -------------------------


def test_evidencia_larga_se_compacta_con_hash_del_valor_completo() -> None:
    import hashlib

    text = rule_text().replace("evidence_fields: [Image]", "evidence_fields: [Image, CommandLine]")
    eng, _ = build([text])
    full = "x" + " " * 4000 + "PAYLOAD-VISIBLE"
    (alert,) = eng.evaluate(obs(CommandLine=full))
    value = alert.evidence["CommandLine"]
    assert "PAYLOAD-VISIBLE" in value and "␠" in value and len(value) < 100
    assert alert.evidence["CommandLine_len"] == str(len(full))
    assert alert.evidence["CommandLine_sha256"] == hashlib.sha256(full.encode()).hexdigest()
    big = "A" * 2000 + "\u200b" + "B" * 3000 + "FIN"
    (alert,) = eng.evaluate(obs(CommandLine=big))
    value = alert.evidence["CommandLine"]
    assert value.startswith("A" * 1800) and value.endswith("B" * 1797 + "FIN") and " … " in value
    assert "\u200b" not in value and len(value) == 1800 + 3 + 1800
    assert alert.evidence["CommandLine_len"] == str(len(big))
    (short,) = eng.evaluate(obs(CommandLine="corto"))
    assert "CommandLine_len" not in short.evidence and short.evidence["CommandLine"] == "corto"


def test_el_proveedor_falsificado_no_activa_la_regla() -> None:
    text = rule_text().replace("event_ids: [1]", "providers: [Prov-X]\nevent_ids: [1]")
    eng, _ = build([text])

    def with_provider(p):
        return make_observation(
            "sysmon", 1, {"Image": "C:\\x\\a.exe"}, time_utc=T0, provider=p, record_id=1
        )

    assert len(eng.evaluate(with_provider("PROV-x"))) == 1
    assert eng.evaluate(with_provider("Prov-X2")) == []
    assert eng.evaluate(with_provider("")) == []


def test_campos_descartados_en_evidencia_y_salud() -> None:
    eng, _ = build([rule_text()])
    (alert,) = eng.evaluate(obs(**{"1mala": "x", "otra-mala": "y"}))
    assert alert.evidence["_dropped_fields"] == "2"
    (clean,) = eng.evaluate(obs())
    assert "_dropped_fields" not in clean.evidence
    assert eng.health().dropped_fields == 2


def test_reglas_tamper_desactivadas_por_configuracion_en_salud() -> None:
    tamper = rule_text("TG-TST-002").replace("evidence_fields: [Image]", "is_tamper: true\nevidence_fields: [Image]")
    cfg = DetectionConfig(disabled_rule_ids=("TG-TST-002", "TG-TST-001"))
    eng, _ = build([rule_text("TG-TST-001"), tamper], cfg)
    assert eng.health().inactive_tamper_rules == ("TG-TST-002",)
    ok, _ = build([rule_text("TG-TST-001"), tamper])
    assert ok.health().inactive_tamper_rules == ()


def test_regla_de_integridad_con_always_no_depende_de_campos() -> None:
    always = """id: TG-TST-009
title: Integridad
description: d
category: manipulacion
severity: critica
mitre: {tactic: TA0112, technique: T1685}
recommendation: r
source: tamper
event_ids: [3]
selections: {}
condition: always
is_tamper: true
evidence_fields: [Detail]
"""
    eng, _ = build([always])
    o = make_observation("tamper", 3, {}, time_utc=T0, record_id=1)
    (alert,) = eng.evaluate(o)
    assert alert.rule_id == "TG-TST-009" and alert.is_tamper
