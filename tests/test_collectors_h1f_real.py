"""Pruebas H1f en la máquina real: SOLO lectura (no escriben registro, tareas ni red).

Se omiten si el sistema deniega el acceso. Muestran recuentos, nunca contenidos. El sondeo ARP activo
y la consulta PTR real solo se ejecutan con ``TANGIE_REAL_NET=1`` (≤ 20 sondeos/s, ≤ 256 direcciones).
"""

from __future__ import annotations

import os
import threading
import time
from typing import Any

import pytest
import win32con

from tangie.collectors import netinventory as ni
from tangie.collectors import persistence as pers
from tangie.collectors.netinventory import NetInventoryCollector, Win32NetApi, compute_scope
from tangie.collectors.persistence import KINDS, KeyWatcher, PersistenceCollector, Snapshotter, WatchTarget, WinRegistry
from tangie.common import winpaths
from tangie.common.config import NetworkConfig, TangieConfig

REAL_NET = os.environ.get("TANGIE_REAL_NET") == "1"


class Sink:
    def __init__(self) -> None:
        self.obs: list[Any] = []
        self.records: list[Any] = []

    def submit_observation(self, obs: Any) -> bool:
        self.obs.append(obs)
        return True

    def submit_bookmark(self, channel: str, xml: str) -> bool:
        return True

    def submit_record(self, record: Any) -> bool:
        self.records.append(record)
        return True


def _in_thread(fn: Any, timeout: float = 120.0) -> Any:
    """Ejecuta ``fn`` en un hilo con un plazo (COM se inicializa en sus propios trabajadores)."""
    box: dict[str, Any] = {}

    def target() -> None:
        try:
            box["value"] = fn()
        except BaseException as exc:  # noqa: BLE001 - se relanza en el hilo de la prueba
            box["error"] = exc

    t = threading.Thread(target=target, daemon=True)
    t.start()
    t.join(timeout)
    assert not t.is_alive(), "la operación real superó su plazo"
    if "error" in box:
        raise box["error"]
    return box["value"]


# --- red ----------------------------------------------------------------------------------------------------------


def test_real_interfaces_y_puerta_de_enlace(capsys: pytest.CaptureFixture[str]) -> None:
    try:
        ifaces = Win32NetApi().interfaces()
    except OSError as exc:
        pytest.skip(f"GetAdaptersAddresses no disponible: {exc}")
    scope = compute_scope(ifaces, NetworkConfig())
    with capsys.disabled():
        print(
            f"\n[H1f real] interfaces IPv4 activas={len(ifaces)} con puerta de enlace="
            f"{sum(1 for i in ifaces if i.gateway)} subredes en alcance={[str(n.network) for n in scope.nets]} "
            f"notas={len(scope.notes)} problemas={len(scope.problems)}"
        )
    assert all(0 <= i.prefix <= 32 and i.index > 0 for i in ifaces)
    assert all(n.network.prefixlen >= ni.MAX_SUBNET_PREFIX_CAP for n in scope.nets)


def test_real_tabla_de_vecinos_pasiva(capsys: pytest.CaptureFixture[str]) -> None:
    api = Win32NetApi()
    try:
        table = api.neighbours()
    except OSError as exc:
        pytest.skip(f"GetIpNetTable2 no disponible: {exc}")
    with capsys.disabled():
        print(f"\n[H1f real] entradas de la tabla de vecinos (Probe/Delay/Stale/Reachable/Permanent)={len(table)}")
    assert all(n.state in ni._NEIGHBOUR_STATES and ni.normalize_mac(n.mac) for n in table)


def test_real_analisis_pasivo_completo(capsys: pytest.CaptureFixture[str]) -> None:
    sink = Sink()
    cfg = TangieConfig(network=NetworkConfig(active_probe=False, resolve_hostnames=False))
    c = NetInventoryCollector(cfg, sink)
    try:
        c.run_cycle()
    finally:
        c.stop(1.0)
    stats = c.stats()
    with capsys.disabled():
        print(
            f"\n[H1f real] análisis pasivo: subredes={stats['subnets']} interfaces={stats['interfaces']} "
            f"dispositivos vistos={stats['devices_seen']} observaciones={len(sink.obs)} registros={len(sink.records)} "
            f"razones={sorted(c._reasons)}"
        )
    assert stats["probes_sent"] == 0 and c.check_errors == 0
    if stats["subnets"]:
        assert len(sink.records) == stats["devices_seen"] and sink.obs == []  # primer análisis = aprendizaje
        assert stats["learning"] is False


@pytest.mark.skipif(not REAL_NET, reason="sondeo ARP activo real: defina TANGIE_REAL_NET=1")
def test_real_sondeo_activo_acotado(capsys: pytest.CaptureFixture[str]) -> None:
    ifaces = Win32NetApi().interfaces()
    scope = compute_scope(ifaces, NetworkConfig())
    if not scope.nets:
        pytest.skip("sin subred privada en enlace")
    primary = next((n for n in scope.nets if any(i.gateway and i.index == n.interface_index for i in ifaces)), scope.nets[0])
    cfg = TangieConfig(
        network=NetworkConfig(subnets=[str(primary.network)], active_probe=True, probe_rate_per_second=20, resolve_hostnames=True)  # type: ignore[arg-type]
    )
    sink = Sink()
    c = NetInventoryCollector(cfg, sink)
    t0 = time.monotonic()
    try:
        _in_thread(c.run_cycle, timeout=200)
    finally:
        c.stop(1.0)
    elapsed = time.monotonic() - t0
    s = c.stats()
    with capsys.disabled():
        print(
            f"\n[H1f real] sondeo activo de {primary.network}: sondeos={s['probes_sent']} errores={s['probe_errors']} "
            f"abandonados={s['probes_abandoned']} dispositivos={s['devices_seen']} nombres consultados={s['lookups']} "
            f"consultas abandonadas={s['lookups_abandoned']} duración={elapsed:.1f}s"
        )
    assert s["probes_sent"] <= 256 and elapsed >= (s["probes_sent"] - 1) / 20.0 * 0.9  # ritmo ≤ 20/s


# --- persistencia ---------------------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def snapshotter() -> Any:
    snap = Snapshotter()
    yield snap
    snap.close()


_PREFIXES = ("ILEGIBLE:", "BLOQUEADO:", "TRUNCADO:", "LNK no válido", "LNK ambiguo:", "OCULTA:", "HUERFANA:")


@pytest.mark.parametrize("kind", KINDS)
def test_real_instantanea_por_tipo(kind: str, snapshotter: Snapshotter, capsys: pytest.CaptureFixture[str]) -> None:
    problems = pers.Problems()
    t0 = time.monotonic()
    try:
        snap = _in_thread(lambda: getattr(snapshotter, kind)(problems), timeout=150)
    except (pers.SnapshotError, PermissionError) as exc:
        pytest.skip(f"acceso denegado o no disponible para {kind}: {type(exc).__name__}")
    elapsed = time.monotonic() - t0
    marks = {p: sum(1 for v in snap.values() if v[0].startswith(p)) for p in _PREFIXES}
    with capsys.disabled():
        print(
            f"\n[H1f real] {kind}: elementos={len(snap)} fallos parciales={len(problems.errors)} "
            f"contenedores fallidos={len(problems.failed)} todo={problems.whole} "
            f"marcas={ {k: v for k, v in marks.items() if v} } duración={elapsed:.2f}s notas={sorted(snapshotter.notes)}"
        )
    assert all(k[0] == kind and len(k[1]) <= 1024 and len(v[0]) <= 16384 and len(v[1]) == 64 for k, v in snap.items())
    assert elapsed < 100


def test_real_carpeta_inicio_comun_sin_variables_de_entorno() -> None:
    path = winpaths.common_startup_dir()
    assert path.casefold().startswith(os.path.splitdrive(winpaths.windows_dir())[0].casefold())
    assert path.casefold().endswith("\\startup")


def test_real_ciclo_completo_de_persistencia_en_aprendizaje(capsys: pytest.CaptureFixture[str]) -> None:
    sink = Sink()
    c = PersistenceCollector(TangieConfig(), sink)
    c.enable_backup_privilege()  # lo hace el hilo del colector al arrancar; aquí el ciclo se llama directamente
    t0 = time.monotonic()
    try:
        _in_thread(c.run_cycle, timeout=300)
    finally:
        c.stop(1.0)
    s = c.stats()
    with capsys.disabled():
        print(
            f"\n[H1f real] ciclo de persistencia (aprendizaje): elementos={s['items']} duraciones={s['durations']} "
            f"fallos={s['snapshot_failures']} parciales={s['snapshot_partials']} plazos={s['snapshot_timeouts']} "
            f"registros enviados={s['records_sent']} total={time.monotonic() - t0:.1f}s"
        )
    assert sink.obs == [], "la primera lectura de una línea base vacía no debe generar observaciones"
    assert s["records_sent"] == len(sink.records) > 0
    failed = {k for k, v in s["snapshot_failures"].items() if v}
    if not s["snapshot_timeouts"]:
        assert set(s["learning"]) == failed  # SEC-01: lo leído (aun parcial) termina su aprendizaje
    assert s["backup_privilege"] in (True, False)


def _handles() -> int:
    import ctypes

    count = ctypes.c_ulong()
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetProcessHandleCount.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
    assert kernel32.GetProcessHandleCount(ctypes.c_void_p(-1), ctypes.byref(count))
    return int(count.value)


def test_real_sin_crecimiento_de_identificadores_en_30_ciclos(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """QA-01: 30 ciclos completos (tareas y WMI por el trabajador COM persistente) sin fuga de identificadores.

    WMI se limita al espacio ``root`` (profundidad 0) para que 30 ciclos sin elevar quepan en el plazo: cada
    conexión denegada cuesta segundos; el trabajo COM (conexión, consulta, liberación) es el mismo."""
    monkeypatch.setattr(pers, "MAX_WMI_DEPTH", 0)
    sink = Sink()
    c = PersistenceCollector(TangieConfig(), sink)

    def cycles() -> list[int]:
        out = []
        for _ in range(30):
            c.run_cycle()
            out.append(_handles())
        return out

    try:
        _in_thread(c.run_cycle, timeout=300)  # calentamiento (carga de DLL y del trabajador COM)
        before = _handles()
        counts = _in_thread(cycles, timeout=600)
    finally:
        c.stop(1.0)
    growth = counts[-1] - before
    with capsys.disabled():
        print(
            f"\n[H1f real] identificadores en 30 ciclos: antes={before} después={counts[-1]} "
            f"min={min(counts)} max={max(counts)} crecimiento={growth} com_abandonados={c.stats()['com_abandoned']}"
        )
    assert growth < 30 and counts[-1] - counts[9] < 15  # sin crecimiento lineal (≥ 1 por ciclo)


def test_real_lectura_nt_sin_enlaces_y_lnk_de_inicio(capsys: pytest.CaptureFixture[str]) -> None:
    """NtCreateFile con OBJ_DONT_REPARSE abre un archivo real y el analizador lee los .lnk reales de Inicio."""
    from tangie.collectors.lnkparse import LnkError, ambiguity, parse_lnk
    from tangie.common import win32util

    exe = os.path.join(winpaths.system_dir(), "notepad.exe")
    r = win32util.read_hash_nofollow(exe, require_oplock=True)
    assert r.meta.size > 0 and len(r.sha256) == 64
    folders = [winpaths.common_startup_dir()]
    profile = os.path.expanduser("~")  # solo para localizar la carpeta en esta prueba (no lo usa el colector)
    folders.append(os.path.join(profile, r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"))
    results: list[str] = []
    for folder in folders:
        try:
            entries = win32util.list_dir_nofollow(folder, 256)
        except OSError:
            continue
        for e in entries:
            if not e.name.casefold().endswith(".lnk"):
                continue
            data = win32util.read_hash_nofollow(os.path.join(folder, e.name), keep_bytes=1024 * 1024).data
            try:
                info = parse_lnk(data or b"")
                results.append("ambiguo" if ambiguity(info) else "ok")
            except LnkError:
                results.append("no válido")
    with capsys.disabled():
        print(f"\n[H1f real] NtCreateFile: notepad.exe leído ({r.meta.size} bytes); .lnk de Inicio: {results}")
    if not results:
        pytest.skip("no hay accesos directos en las carpetas de Inicio")
    assert "no válido" not in results


def test_real_vigilante_del_registro_sin_cambios(capsys: pytest.CaptureFixture[str]) -> None:
    sids = pers.user_sids(WinRegistry())
    targets = pers.default_watch_targets(sids)
    watcher = KeyWatcher(targets)
    try:
        watcher.refresh()
        active, failed = watcher.active, watcher.failed
        with capsys.disabled():
            print(f"\n[H1f real] vigilancia del registro: objetivos={len(targets)} activos={active} fallidos={failed}")
        assert active >= 1 and len(watcher.handles()) == active
    finally:
        watcher.close()
    assert watcher.active == 0
    assert WatchTarget(win32con.HKEY_USERS, "x").hive == win32con.HKEY_USERS
