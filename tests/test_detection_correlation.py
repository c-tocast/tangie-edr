"""Pruebas de correlation."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from tangie.detection.correlation import (
    MAX_WINDOW_SECONDS,
    CorrelationState,
    clamp_time,
    group_hash,
    group_values,
)
from tangie.detection.observation import make_observation

T0 = datetime(2026, 5, 1, 12, 0, 0, tzinfo=timezone.utc)


class Clock:
    def __init__(self) -> None:
        self.now = T0

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)


def _state(max_keys: int = 100):
    clock = Clock()
    return CorrelationState(max_keys, clock), clock


def test_umbral_y_reinicio() -> None:
    state, clock = _state()
    for i in range(4):
        assert state.record("R", "g", clock(), 5, 60) is None
        clock.advance(1)
    fired = state.record("R", "g", clock(), 5, 60)
    assert fired is not None and fired.count == 5
    assert fired.first == T0 and fired.last == T0 + timedelta(seconds=4)
    # tras disparar, el grupo empieza de cero
    for _ in range(4):
        assert state.record("R", "g", clock(), 5, 60) is None
    assert state.record("R", "g", clock(), 5, 60) is not None


def test_grupos_independientes() -> None:
    state, clock = _state()
    for _ in range(4):
        state.record("R", "a", clock(), 5, 60)
        state.record("R", "b", clock(), 5, 60)
    assert state.record("R", "a", clock(), 5, 60) is not None
    assert state.record("R", "b", clock(), 5, 60) is not None
    assert state.record("S", "a", clock(), 5, 60) is None


def test_caducidad_de_ventana() -> None:
    state, clock = _state()
    for _ in range(4):
        state.record("R", "g", clock(), 5, 60)
    clock.advance(61)
    assert state.record("R", "g", clock(), 5, 60) is None  # los 4 anteriores caducaron
    for _ in range(3):
        state.record("R", "g", clock(), 5, 60)
    assert state.record("R", "g", clock(), 5, 60) is not None


def test_marcas_falsas_no_amplian_la_ventana() -> None:
    state, clock = _state()
    far = datetime(9999, 12, 31, tzinfo=timezone.utc)
    for _ in range(4):
        state.record("R", "g", far, 5, 60)
    clock.advance(5 * 60 + 61 + 1)  # límite de ajuste (5 min) + ventana
    assert state.record("R", "g", far, 5, 60) is None
    state.tick()
    assert len(state) == 1  # solo queda la entrada recién creada


def test_marcas_antiguas_se_ajustan() -> None:
    state, clock = _state()
    old = datetime(1970, 1, 1, tzinfo=timezone.utc)
    for _ in range(4):
        assert state.record("R", "g", old, 5, 3600) is None
    fired = state.record("R", "g", old, 5, 3600)
    assert fired is not None
    assert fired.first == T0 - timedelta(minutes=5)  # ajustada a ahora - 5 min


def test_clamp_time() -> None:
    now = T0
    assert clamp_time(datetime(1970, 1, 1, tzinfo=timezone.utc), now) == now - timedelta(minutes=5)
    assert clamp_time(datetime(9999, 1, 1, tzinfo=timezone.utc), now) == now + timedelta(minutes=5)
    inside = now + timedelta(seconds=30)
    assert clamp_time(inside, now) == inside


def test_tope_por_regla_con_expulsion_lru() -> None:
    state, clock = _state(max_keys=3)
    for g in ("a", "b", "c"):
        state.record("R", g, clock(), 5, 60)
    state.record("R", "a", clock(), 5, 60)  # "a" pasa a ser la más reciente
    state.record("R", "d", clock(), 5, 60)  # expulsa a "b"
    assert state.evicted == 1
    assert len(state._counts) == 3
    assert ("R", "b") not in state._counts.all and ("R", "a") in state._counts.all
    state.record("OTRA", "x", clock(), 5, 60)  # otra regla tiene su propio tope
    assert state.evicted == 1


def test_sin_expulsion_entre_reglas() -> None:
    state, clock = _state(max_keys=3)
    for r in range(6):
        for g in range(3):
            state.record(f"R{r}", f"g{g}", clock(), 5, 60)
    assert len(state._counts) == 18  # capacidad global = suma de las capacidades por regla
    assert state.evicted == 0
    for g in range(100):  # una regla saturada no desaloja a las demás
        state.record("R0", f"nuevo{g}", clock(), 5, 60)
    assert len(state._counts) == 18
    assert all(sum(1 for (r, _) in state._counts.all if r == f"R{i}") == 3 for i in range(6))


def test_la_expulsion_prefiere_la_entrada_con_menos_marcas() -> None:
    state, clock = _state(max_keys=100)
    for _ in range(4):
        state.record("R", "atacante", clock(), 5, 60)  # el grupo más antiguo, con 4 marcas
    for i in range(10_000):  # pulverización de nombres aleatorios (una marca cada uno)
        state.record("R", f"azar{i}", clock(), 5, 60)
    assert ("R", "atacante") in state._counts.all
    assert state.evicted >= 9_900
    assert state.record("R", "atacante", clock(), 5, 60) is not None  # sigue acumulando y dispara


def test_expulsion_entre_las_64_mas_antiguas() -> None:
    state, clock = _state(max_keys=100)
    for i in range(100):
        state.record("R", f"g{i}", clock(), 50, 60)
    # g70 es la única con 2 marcas pero está fuera de las 64 más antiguas; g0 es la más antigua
    state.record("R", "g70", clock(), 50, 60)
    # Tocar g70 la mueve al final del LRU; las 64 más antiguas son g0..g63 (todas con 1 marca).
    state.record("R", "nuevo", clock(), 50, 60)
    assert ("R", "g0") not in state._counts.all
    assert ("R", "g70") in state._counts.all


def test_tormenta_de_expulsiones() -> None:
    state, clock = _state(max_keys=100)
    for i in range(100):
        state.record("R", f"g{i}", clock(), 5, 3600)
    for i in range(100):  # 100 expulsiones: aún no es una tormenta (hace falta superar 100)
        state.record("R", f"a{i}", clock(), 5, 3600)
    assert state.take_storms() == []
    state.record("R", "a100", clock(), 5, 3600)
    assert state.take_storms() == [("R", 101)]
    for i in range(300):  # no se repite el aviso dentro de los 10 minutos
        state.record("R", f"b{i}", clock(), 5, 3600)
    assert state.take_storms() == []
    clock.advance(601)
    for i in range(150):
        state.record("R", f"c{i}", clock(), 5, 3600)
    (storm,) = state.take_storms()
    assert storm[0] == "R" and storm[1] > 100
    assert state.take_storms() == []


def test_disparos_acotados_igual() -> None:
    state, clock = _state(max_keys=3)
    for g in range(10):
        for _ in range(2):
            state.record("R", f"g{g}", clock(), 2, 60)
    assert len(state._fired) == 3
    assert state.evicted >= 7


def test_after_dentro_y_fuera_de_ventana_y_otro_grupo() -> None:
    state, clock = _state()
    for _ in range(2):
        state.record("R", "g", clock(), 2, 60)
    assert state.fired_within("R", "g", 600) is True
    assert state.fired_within("R", "otro", 600) is False
    assert state.fired_within("S", "g", 600) is False
    clock.advance(601)
    assert state.fired_within("R", "g", 600) is False
    assert state.fired_within("R", "g", 700) is True


def test_ventana_maxima_24h() -> None:
    state, clock = _state()
    state.record("R", "g", clock(), 2, 10**9)
    state.record("R", "g", clock(), 2, 10**9)
    clock.advance(MAX_WINDOW_SECONDS + 1)
    assert state.fired_within("R", "g", 10**9) is False
    state.tick()
    assert len(state) == 0


def test_tick_poda() -> None:
    state, clock = _state()
    state.record("R", "g", clock(), 5, 60)
    assert len(state) == 1
    clock.advance(30)
    state.tick()
    assert len(state) == 1
    clock.advance(400)
    state.tick()
    assert len(state) == 0
    state.record("R", "g", clock(), 5, 60)
    state.tick(clock() + timedelta(days=2))
    assert len(state) == 0


def test_group_hash_y_valores() -> None:
    assert group_hash("R", ("a", "b")) == group_hash("R", ("a", "b"))
    assert group_hash("R", ("a", "b")) != group_hash("R", ("ab", ""))
    assert group_hash("R", ("a",)) != group_hash("S", ("a",))
    assert len(group_hash("R", ())) == 64
    obs = make_observation("sysmon", 1, {"User": "PC\\X" + "z" * 400}, time_utc=T0)
    (value,) = group_values(obs, ["User"])
    assert len(value) == 256 and value.startswith("pc\\x")
    assert group_values(obs, ["Image"]) == ("",)
