"""Unión de fragmentos 4104 y su efecto de extremo a extremo con el motor real."""

from __future__ import annotations

import pytest
from collectors_support import (
    FakeEvt, FakeHandle, FakeSink, FakeWin, Mono, Clock, make_engine, make_renderer,
    make_validator, spec_of,
)

from tangie.collectors.channels import P_POWERSHELL
from tangie.collectors.evtlog import EventLogCollector
from tangie.detection.observation import make_observation
from tangie.collectors.scriptblocks import (
    MAX_BLOCK_CHARS, MAX_BLOCKS, MAX_MESSAGES, TAIL_CHARS, TTL_SECONDS, ScriptBlockTracker,
)

BID = "{11111111-2222-3333-4444-555555555555}"


def join(tracker: ScriptBlockTracker, n: int, total: int, text: str, bid: str = BID) -> str:
    return tracker.join(bid, str(n), str(total), text)


def test_une_la_cola_del_fragmento_anterior() -> None:
    t = ScriptBlockTracker()
    assert join(t, 1, 3, "A" * 600 + "Ams") == "A" * 600 + "Ams"
    second = join(t, 2, 3, "iUtils BBB")
    assert second == ("A" * 600 + "Ams")[-TAIL_CHARS:] + "iUtils BBB"
    assert "AmsiUtils" in second
    third = join(t, 3, 3, "fin")
    assert third == "iUtils BBB"[-TAIL_CHARS:] + "fin"
    assert len(t) == 0  # el bloque completo libera su estado


def test_bloque_de_un_solo_mensaje_no_guarda_estado() -> None:
    t = ScriptBlockTracker()
    assert join(t, 1, 1, "hola") == "hola"
    assert len(t) == 0


def test_fragmento_no_contiguo_no_se_une() -> None:
    t = ScriptBlockTracker()
    join(t, 1, 5, "aaa")
    assert join(t, 3, 5, "bbb") == "bbb"


def test_bloques_distintos_no_se_mezclan() -> None:
    t = ScriptBlockTracker()
    join(t, 1, 2, "uno-final", bid="A")
    assert join(t, 1, 2, "otro", bid="B") == "otro"
    assert join(t, 2, 2, "-resto", bid="A") == "uno-final-resto"


def test_maximo_256_bloques_abiertos_con_expulsion_lru_contada() -> None:
    t = ScriptBlockTracker()
    for i in range(MAX_BLOCKS + 10):
        join(t, 1, 2, f"frag{i}", bid=f"b{i}")
    assert len(t) == MAX_BLOCKS and t.evictions == 10
    assert join(t, 2, 2, "x", bid="b0") == "x"  # expulsado: no hay cola
    assert join(t, 2, 2, "y", bid=f"b{MAX_BLOCKS + 9}") == f"frag{MAX_BLOCKS + 9}y"


def test_lru_actualiza_con_la_actividad() -> None:
    t = ScriptBlockTracker(max_blocks=2)
    join(t, 1, 3, "a", bid="A")
    join(t, 1, 3, "b", bid="B")
    join(t, 2, 3, "a2", bid="A")  # A pasa a ser el más reciente
    join(t, 1, 3, "c", bid="C")  # expulsa B
    assert join(t, 3, 3, "a3", bid="A") == "a2a3"  # A sobrevivió
    assert join(t, 2, 3, "b2", bid="B") == "b2"  # B fue expulsado
    assert t.evictions >= 1


def test_ttl_de_10_minutos_caduca_y_se_cuenta() -> None:
    mono = Mono(0.0)
    t = ScriptBlockTracker(monotonic=mono)
    join(t, 1, 2, "inicio")
    mono.t = TTL_SECONDS - 1
    assert join(t, 2, 2, "-fin", bid="otro") == "-fin"  # purga sin caducar nada aún
    assert len(t) == 1
    mono.t = TTL_SECONDS + 1
    assert join(t, 2, 2, "-fin") == "-fin"
    assert t.expired == 1


def test_message_total_mayor_de_100_se_rechaza_sin_estado() -> None:
    t = ScriptBlockTracker()
    assert join(t, 1, MAX_MESSAGES + 1, "texto") == "texto"
    assert len(t) == 0 and t.rejected == 1
    assert join(t, 1, MAX_MESSAGES, "ok") == "ok"
    assert len(t) == 1 and t.rejected == 1


@pytest.mark.parametrize(
    ("number", "total"),
    [("x", "2"), ("1", "y"), ("0", "2"), ("3", "2"), ("-1", "2"), ("1", ""), ("１", "2"), ("1" * 20, "2")],
)
def test_numeros_invalidos_se_rechazan(number: str, total: str) -> None:
    t = ScriptBlockTracker()
    assert t.join(BID, number, total, "txt") == "txt"
    assert t.rejected == 1 and len(t) == 0


def test_id_vacio_o_enorme_se_rechaza() -> None:
    t = ScriptBlockTracker()
    assert t.join("", "1", "2", "a") == "a"
    assert t.join("x" * 65, "1", "2", "a") == "a"
    assert t.rejected == 2


def test_limite_de_1_mib_por_bloque_deja_de_unir_y_se_cuenta() -> None:
    t = ScriptBlockTracker()
    chunk = "z" * 65536
    for n in range(1, 17):
        join(t, n, 100, chunk)
    assert t.oversize == 0
    joined = join(t, 17, 100, chunk)  # supera 1 MiB (17 * 64 KiB)
    assert t.oversize == 1
    assert joined == chunk or joined.endswith(chunk)
    assert join(t, 18, 100, "sig") == "sig"  # ya no se une
    assert t.oversize == 1  # se cuenta una vez por bloque
    assert 17 * 65536 > MAX_BLOCK_CHARS


def test_solo_se_guarda_la_cola_no_el_bloque() -> None:
    t = ScriptBlockTracker()
    join(t, 1, 100, "q" * 65536)
    (block,) = t._blocks.values()
    assert len(block.tail) == TAIL_CHARS


# --- de extremo a extremo con el motor real ------------------------------------------------------


def ps_event(rid: int, number: int, total: int, text: str, bid: str = BID) -> FakeHandle:
    data = {
        "ScriptBlockText": text, "ScriptBlockId": bid, "MessageNumber": (number, 8),
        "MessageTotal": (total, 8), "Path": "",
    }
    return FakeHandle(rid, 4104, P_POWERSHELL, data, user="S-1-5-21-1-2-3-1001")


def run_events(events: list[FakeHandle]) -> list:
    spec = spec_of("powershell")
    evt = FakeEvt(spec.channel)
    sink = FakeSink()
    collector = EventLogCollector(
        spec, sink, clock=Clock(), evt=evt, win=FakeWin(), renderer=make_renderer(spec, evt),
        validator=make_validator(spec), monotonic=Mono(), wait_ms=1,
    )
    import threading
    collector._thread = threading.current_thread()
    evt.events.extend(events)
    for _ in range(20):
        collector._step()
        if len(sink.obs) >= len(events):
            break
    assert len(sink.obs) == len(events)
    return sink.obs


def alerts_for(observations: list) -> list[str]:
    engine = make_engine()
    out: list[str] = []
    for obs in observations:
        out += [a.rule_id for a in engine.evaluate(obs)]
    return out


def test_marcador_partido_entre_fragmentos_dispara_tg_pws_001() -> None:
    obs = run_events([
        ps_event(1, 1, 2, "$a = [Ref].Assembly.GetType('System.Management.Automation.Ams"),
        ps_event(2, 2, 2, "iUtils')"),
    ])
    assert alerts_for(obs[:1]) == []
    assert "amsiutils" not in obs[1].fields["ScriptBlockText"].casefold()
    assert "amsiutils" in obs[1].fields["ScriptBlockJoined"].casefold()
    assert alerts_for(obs).count("TG-PWS-001") == 1
    # sin la unión (solo ScriptBlockText) el marcador partido no se vería
    bare = make_observation(
        "powershell", 4104, {"ScriptBlockText": obs[1].fields["ScriptBlockText"]},
        time_utc=obs[1].time_utc, provider=P_POWERSHELL, record_id=2,
    )
    assert alerts_for([bare]) == []


def test_base64_e_iex_en_fragmentos_distintos_dispara_la_regla() -> None:
    obs = run_events([
        ps_event(1, 1, 2, "$d=[Convert]::FromBase64String($s)"),
        ps_event(2, 2, 2, "; iex $x"),
    ])
    assert alerts_for(obs[:1]) == []
    assert alerts_for(obs).count("TG-PWS-001") == 1


def test_script_normal_no_dispara_y_siempre_hay_scriptblockjoined() -> None:
    obs = run_events([
        ps_event(1, 1, 2, "Get-ChildItem C:\\temp"),
        ps_event(2, 2, 2, " | Sort-Object Length"),
        ps_event(3, 1, 1, "Write-Host hola"),
        ps_event(4, 1, 999, "Write-Host total invalido"),
    ])
    assert alerts_for(obs) == []
    assert [o.fields["ScriptBlockJoined"] for o in obs][2:] == ["Write-Host hola", "Write-Host total invalido"]
    assert obs[1].fields["ScriptBlockJoined"] == "Get-ChildItem C:\\temp | Sort-Object Length"
    assert all(o.source == "powershell" and o.provider == P_POWERSHELL for o in obs)
