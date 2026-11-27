"""Línea base de persistencia (H1f): instantáneas con registro/COM/WMI/archivos
simulados, fallos parciales por contenedor, aprendizaje y diferencias."""

from __future__ import annotations

import hashlib
import threading
import time
from pathlib import Path
from typing import Any, Callable

import pytest

from collectors_support import Clock, FakeSignal, FakeWin, Mono, make_engine
from test_collectors_lnkparse import build as build_lnk
from test_collectors_lnkparse import link_info
from tangie.collectors import persistence as pers
from tangie.collectors.base import Collector, RecordSink
from tangie.collectors.persistence import (
    KINDS,
    FileEntry,
    KeyWatcher,
    PersistenceCollector,
    Problems,
    RegList,
    ServiceInfo,
    Snapshotter,
    SnapshotError,
    SnapshotTimeout,
    TaskInfo,
    WatchTarget,
    WmiNotFound,
    default_watch_targets,
    make_item,
    render_value,
    service_command,
    user_sids,
)
from tangie.collectors.synthetic import BoundedCaller
from tangie.common.config import CollectorsConfig, TangieConfig
from tangie.common.win32util import DirectoryIsReparse, DirectoryTruncated, FileMeta, FileRead, OplockError
from tangie.detection.observation import Observation, make_observation
from tangie.storage.records import PersistenceRecord

SID = "S-1-5-21-1-2-3-1001"
SID2 = "S-1-5-21-1-2-3-1002"
RUN = r"Software\Microsoft\Windows\CurrentVersion\Run"
USF = r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
TREE = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree"
TASKS = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks"
PROFILELIST = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"
SZ, EXPAND, BIN, DWORD, MULTI, QWORD = 1, 2, 3, 4, 7, 11
WINDIR = "C:\\Windows"


# --- dobles --------------------------------------------------------------------------------------------------


class FakeReg:
    """Registro en memoria; conserva las mayúsculas de los nombres de clave."""

    def __init__(self) -> None:
        self.data: dict[tuple[str, int, str], list[tuple[str, Any, int]]] = {}
        self.originals: dict[tuple[str, int, str], str] = {}
        self.denied: set[tuple[str, str]] = set()
        self.truncated: set[tuple[str, str]] = set()

    def add(self, hive: str, path: str, values: list[tuple[str, Any, int]] | None = None, view: int = 64) -> None:
        self.data[(hive, view, path.casefold())] = list(values or [])
        self.originals[(hive, view, path.casefold())] = path

    def _children(self, hive: str, path: str, view: int) -> list[str]:
        prefix = path.casefold() + "\\" if path else ""
        out: dict[str, str] = {}
        for (h, v, p) in self.data:
            if h == hive and v == view and p.startswith(prefix) and p != path.casefold():
                first = p[len(prefix):].split("\\")[0]
                real = next(seg for seg in self.originals[(h, v, p)].split("\\") if seg.casefold() == first)
                out.setdefault(first, real)
        return list(out.values())

    def _check(self, hive: str, path: str, view: int) -> None:
        if (hive, path.casefold()) in self.denied:
            raise PermissionError(5, "denegado")
        if not ((hive, view, path.casefold()) in self.data or self._children(hive, path, view) or not path):
            raise FileNotFoundError(2, "no existe")

    def _wrap(self, items: list[Any], hive: str, path: str) -> list[Any]:
        out = RegList(items)
        out.truncated = (hive, path.casefold()) in self.truncated
        return out

    def values(self, hive: str, path: str, view: int = 64) -> list[tuple[str, Any, int]]:
        self._check(hive, path, view)
        return self._wrap(list(self.data.get((hive, view, path.casefold()), [])), hive, path)

    def subkeys(self, hive: str, path: str, view: int = 64) -> list[str]:
        self._check(hive, path, view)
        return self._wrap(self._children(hive, path, view), hive, path)


class FakeServices:
    def __init__(self) -> None:
        self.services: list[ServiceInfo] = []
        self.error: Exception | None = None

    def list_services(self) -> list[ServiceInfo]:
        if self.error is not None:
            raise self.error
        return list(self.services)


class FakeTasks:
    def __init__(self) -> None:
        self.tasks: list[TaskInfo] = []
        self.direct: dict[str, TaskInfo] = {}
        self.error: Exception | None = None
        self.on_call: Callable[[], None] | None = None
        self.threads: list[int] = []
        self.asked: list[str] = []

    def list_tasks(self, expired: Callable[[], bool]) -> list[TaskInfo]:
        self.threads.append(threading.get_ident())
        if self.on_call is not None:
            self.on_call()
        if self.error is not None:
            raise self.error
        if expired():
            raise SnapshotTimeout("t")
        return list(self.tasks)

    def get_task(self, path: str) -> TaskInfo | None:
        self.asked.append(path)
        return self.direct.get(path)


class FakeWmi:
    def __init__(self) -> None:
        self.children: dict[str, list[str]] = {"root": ["subscription", "default", "cimv2"]}
        self.rows: dict[tuple[str, str], list[dict[str, str]]] = {}
        self.errors: dict[tuple[str, str], Exception] = {}
        self.ns_errors: dict[str, Exception] = {}
        self.hang: threading.Event | None = None
        self.queried: list[str] = []

    def namespaces(self, namespace: str) -> list[str]:
        if self.hang is not None:
            self.hang.wait(10)
        if namespace in self.ns_errors:
            raise self.ns_errors[namespace]
        return list(self.children.get(namespace, []))

    def query(self, namespace: str, class_name: str, props: Any) -> list[dict[str, str]]:
        self.queried.append(namespace)
        if (namespace, class_name) in self.errors:
            raise self.errors[(namespace, class_name)]
        return list(self.rows.get((namespace, class_name), []))


def meta(size: int = 10, *, mtime: int = 1_700_000_000_000_000_000, index: int = 7, change: int = 5) -> FileMeta:
    return FileMeta(size, mtime, index, 1, change)


class FakeFiles:
    def __init__(self) -> None:
        self.backup = False
        self.dirs: dict[str, list[FileEntry]] = {}
        self.dir_errors: dict[str, Exception] = {}
        self.contents: dict[str, bytes] = {}
        self.errors: dict[str, Exception] = {}
        self.metas: dict[str, FileMeta] = {}
        self.hang: set[str] = set()
        self.release = threading.Event()
        self.calls: list[tuple[str, str, bool]] = []

    def list_dir(self, path: str) -> list[FileEntry]:
        self.calls.append(("list", path, self.backup))
        if path in self.dir_errors:
            raise self.dir_errors[path]
        if path not in self.dirs:
            raise FileNotFoundError(2, "no existe")
        return list(self.dirs[path])

    def read(self, path: str, keep_bytes: int) -> FileRead:
        self.calls.append(("read", path, self.backup))
        if path in self.hang:
            self.release.wait(10)
        if path in self.errors:
            raise self.errors[path]
        data = self.contents.get(path, b"x" * 10)
        digest = hashlib.sha256(data).hexdigest().upper()
        return FileRead(digest, self.metas.get(path, meta(len(data))), data if len(data) <= keep_bytes else None)

    def stat(self, path: str) -> FileMeta:
        self.calls.append(("stat", path, self.backup))
        return self.metas.get(path, meta())


COMMON = "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp"
BOB = "C:\\Users\\Bob"
BOB_STARTUP = BOB + "\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"


def entry(name: str, size: int = 10, *, is_dir: bool = False, reparse: bool = False) -> FileEntry:
    return FileEntry(name, is_dir, reparse, size, 1_700_000_000_000_000_000)


class World:
    def __init__(self) -> None:
        self.reg = FakeReg()
        self.services = FakeServices()
        self.tasks = FakeTasks()
        self.wmi = FakeWmi()
        self.files = FakeFiles()
        self.made: list[Snapshotter] = []

    def snap(self, **kw: Any) -> Snapshotter:
        args: dict[str, Any] = dict(
            monotonic=time.monotonic, task_listing_complete=True, system_drive="C:", windows_dir=WINDIR,
            common_startup=lambda: COMMON,
            hash_caller=BoundedCaller(max_abandoned=8, name="t-hash", persistent=True),
            com_caller=BoundedCaller(max_abandoned=4, com=True, name="t-com"),
        )
        args.update(kw)
        s = Snapshotter(self.reg, self.services, self.tasks, self.wmi, self.files, **args)
        self.made.append(s)
        return s


@pytest.fixture
def w():
    world = World()
    yield world
    world.files.release.set()
    if world.wmi.hang is not None:
        world.wmi.hang.set()
    for s in world.made:
        s.close()


def run(snap: Snapshotter, kind: str) -> tuple[dict[tuple[str, str], tuple[str, str]], Problems]:
    p = Problems()
    return getattr(snap, kind)(p), p


def data_of(res: dict[tuple[str, str], tuple[str, str]], kind: str, key: str) -> str:
    return res[(kind, key)][0]


# --- utilidades ----------------------------------------------------------------------------------------------------


def test_render_de_valores_del_registro() -> None:
    assert render_value("C:\\a.exe", SZ) == "C:\\a.exe"
    assert render_value("%SystemRoot%\\x.exe", EXPAND) == "%SystemRoot%\\x.exe"  # sin expandir
    assert render_value(["a", "b"], MULTI) == "a | b"
    assert render_value(255, DWORD) == "0x000000ff" and render_value(-1, DWORD) == "0xffffffff"
    assert render_value(1 << 40, QWORD) == "0x0000010000000000"
    assert render_value(b"\x01\xab", BIN) == "hex:01ab"
    assert render_value(b"\x00" * 5000, BIN).endswith("...")
    assert render_value(None, 0) == ""


def test_item_datos_acotados_y_hash_estable() -> None:
    data, sha = make_item("x" * 20000)
    assert len(data) == 16384 and sha == hashlib.sha256(("x" * 20000).encode()).hexdigest()
    assert make_item("a\r\nb") == make_item("a\r\nb") and "\n" not in make_item("a\r\nb")[0]
    assert make_item("d", "otra base")[1] != make_item("d")[1]
    assert len(pers.fit_key("k" * 5000)) <= 1024 and pers.fit_key("k" * 5000) != pers.fit_key("k" * 4999 + "j")


@pytest.mark.parametrize(
    ("image_path", "binary", "args", "launcher"),
    [
        ('"C:\\Program Files\\App\\svc.exe" -run', "C:\\Program Files\\App\\svc.exe", "-run", True),
        ('"C:\\Program Files\\App\\svc.exe"', "C:\\Program Files\\App\\svc.exe", "", False),
        ("C:\\Windows\\system32\\svchost.exe -k netsvcs -p", "C:\\Windows\\system32\\svchost.exe", "-k netsvcs -p", False),
        ("C:\\Windows\\system32\\svchost.exe -k LocalService -p -s Dnscache", "C:\\Windows\\system32\\svchost.exe", "-k LocalService -p -s Dnscache", False),
        ("C:\\Windows\\system32\\svchost.exe -k netsvcs -x", "C:\\Windows\\system32\\svchost.exe", "-k netsvcs -x", True),
        ("C:\\Users\\x\\svchost.exe -k netsvcs", "C:\\Users\\x\\svchost.exe", "-k netsvcs", True),  # svchost fuera de System32
        ("\\SystemRoot\\System32\\drivers\\ntfs.sys", "C:\\Windows\\System32\\drivers\\ntfs.sys", "", False),
        ("system32\\drivers\\a.sys", "C:\\Windows\\system32\\drivers\\a.sys", "", False),
        ("C:\\Windows\\System32\\cmd.exe /c C:\\p.exe", "C:\\Windows\\System32\\cmd.exe", "/c C:\\p.exe", True),
        ("C:\\Windows\\System32\\cmd.exe", "C:\\Windows\\System32\\cmd.exe", "", True),  # LOLBin aun sin argumentos
        ("C:\\Windows\\System32\\cmd /c payload", "C:\\Windows\\System32\\cmd \\c payload", "", True),  # sin extensión
        ("C:\\Windows\\System32\\rundll32 x.dll,Run", "C:\\Windows\\System32\\rundll32 x.dll", ",Run", True),
        ("C:\\Windows\\System32\\tool.bat", "C:\\Windows\\System32\\tool.bat", "", True),  # extensión no ejecutable
        ("C:\\Program Files\\App\\svc.exe", "C:\\Program Files\\App\\svc.exe", "", True),  # sin comillas con espacios
        ("C:\\Windows\\System32\\..\\..\\Users\\x\\evil.exe", "C:\\Users\\x\\evil.exe", "", False),
        ("..\\..\\evil.exe", "(no canónica) ..\\..\\evil.exe", "", False),
    ],
)
def test_comando_de_servicio(image_path: str, binary: str, args: str, launcher: bool) -> None:
    assert service_command(image_path, WINDIR) == (binary, args, launcher)


# --- run_key --------------------------------------------------------------------------------------------------------


def test_run_key_tipos_de_valor_y_claves_de_hklm(w: World) -> None:
    w.reg.add("HKLM", RUN, [
        ("OneDrive", '"C:\\x\\OneDrive.exe" /background', SZ), ("Exp", "%ProgramFiles%\\a.exe", EXPAND),
        ("Multi", ["a", "b"], MULTI), ("Dword", 7, DWORD), ("Qword", 1 << 33, QWORD), ("Bin", b"\xde\xad", BIN),
        ("", "valor por defecto", SZ),
    ])  # fmt: skip
    w.reg.add("HKLM", r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon", [
        ("Shell", "explorer.exe", SZ), ("Userinit", "C:\\Windows\\system32\\userinit.exe,", SZ), ("Taskman", "e", SZ),
    ])  # fmt: skip
    w.reg.add("HKLM", USF, [("Common Startup", "%ProgramData%\\x", EXPAND), ("Desktop", "y", EXPAND)])
    res, p = run(w.snap(), "run_key")
    base = f"HKLM\\{RUN}\\"
    assert data_of(res, "run_key", base + "OneDrive") == '"C:\\x\\OneDrive.exe" /background'
    assert data_of(res, "run_key", base + "Exp") == "%ProgramFiles%\\a.exe"
    assert data_of(res, "run_key", base + "Multi") == "a | b"
    assert data_of(res, "run_key", base + "Dword") == "0x00000007"
    assert data_of(res, "run_key", base + "Qword") == "0x0000000200000000"
    assert data_of(res, "run_key", base + "Bin") == "hex:dead"
    assert data_of(res, "run_key", base + "(Default)") == "valor por defecto"
    assert {k for _, k in res if "Winlogon" in k} == {
        "HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\Shell",
        "HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\Userinit",
    }
    assert {k for _, k in res if "Shell Folders" in k} == {f"HKLM\\{USF}\\Common Startup"}
    assert not p.partial and p.loaded_sids == frozenset()


def test_run_key_hives_de_usuario_y_filtro_de_sid(w: World) -> None:
    for sid in (SID, SID2, SID + "_Classes", "S-1-5-18", ".DEFAULT", "S-1-5-21-1-2-3-1001-extra"):
        w.reg.add("HKU", sid)
    w.reg.add("HKU", f"{SID}\\{RUN}", [("Updater", "u.exe", SZ)])
    w.reg.add("HKU", f"{SID2}\\{RUN}", [("Otro", "o.exe", SZ)])
    w.reg.add("HKU", f"{SID}_Classes\\{RUN}", [("NoDebe", "n.exe", SZ)])
    w.reg.add("HKU", f"{SID}\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows", [
        ("Load", "l.exe", SZ), ("Run", "r.exe", SZ), ("Device", "x", SZ),
    ])  # fmt: skip
    w.reg.add("HKU", f"{SID}\\Environment", [("UserInitMprLogonScript", "s.bat", SZ), ("TEMP", "t", SZ)])
    w.reg.add("HKU", f"{SID}\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnceEx\\0001", [("Dep", "d.dll", SZ)])
    w.reg.add("HKU", f"{SID}\\{USF}", [("Startup", "%USERPROFILE%\\x", EXPAND), ("Personal", "y", EXPAND)])
    assert user_sids(w.reg) == sorted([SID, SID2])
    res, p = run(w.snap(), "run_key")
    keys = {k for _, k in res}
    assert f"HKU\\{SID}\\{RUN}\\Updater" in keys and f"HKU\\{SID2}\\{RUN}\\Otro" in keys
    assert not any("NoDebe" in k or "TEMP" in k or "Device" in k or "Personal" in k for k in keys)
    assert f"HKU\\{SID}\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows\\Load" in keys
    assert f"HKU\\{SID}\\Environment\\UserInitMprLogonScript" in keys
    assert f"HKU\\{SID}\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnceEx\\0001\\Dep" in keys
    assert f"HKU\\{SID}\\{USF}\\Startup" in keys
    assert not p.partial and p.loaded_sids == frozenset({SID, SID2})


def test_run_key_vistas_de_64_y_32_bits(w: World) -> None:
    w.reg.add("HKLM", RUN, [("Comun", "c", SZ), ("Solo64", "a", SZ), ("Distinta", "x64", SZ)], view=64)
    w.reg.add("HKLM", RUN, [("Comun", "c", SZ), ("Solo32", "b", SZ), ("Distinta", "x86", SZ)], view=32)
    res, _ = run(w.snap(), "run_key")
    keys = {k for _, k in res}
    assert f"HKLM\\{RUN}\\Comun" in keys and f"HKLM(x86)\\{RUN}\\Comun" not in keys
    assert f"HKLM\\{RUN}\\Solo64" in keys and f"HKLM(x86)\\{RUN}\\Solo32" in keys
    assert data_of(res, "run_key", f"HKLM(x86)\\{RUN}\\Distinta") == "x86"


def test_run_key_denegada_es_un_elemento_ilegible_y_falla_solo_su_contenedor(w: World) -> None:
    w.reg.add("HKU", SID)
    w.reg.add("HKU", f"{SID}\\{RUN}", [("a", "a.exe", SZ)])
    w.reg.add("HKLM", RUN, [("b", "b.exe", SZ)])
    w.reg.denied.add(("HKU", f"{SID}\\{RUN}".casefold()))
    res, p = run(w.snap(), "run_key")
    key = f"HKU\\{SID}\\{RUN}\\(DENEGADO)"
    assert data_of(res, "run_key", key) == "ILEGIBLE: acceso denegado a SYSTEM"
    assert p.suppresses("run_key", f"HKU\\{SID}\\{RUN}\\a") and not p.suppresses("run_key", f"HKLM\\{RUN}\\b")
    assert not p.whole and p.partial


def test_run_key_truncada(w: World) -> None:
    w.reg.add("HKLM", RUN, [("a", "a.exe", SZ)])
    w.reg.truncated.add(("HKLM", RUN.casefold()))
    res, p = run(w.snap(), "run_key")
    assert data_of(res, "run_key", f"HKLM\\{RUN}\\(TRUNCADO)") == "TRUNCADO: más de 4096 entradas"
    assert p.suppresses("run_key", f"HKLM\\{RUN}\\zzz")


def test_hkey_users_ilegible_suprime_todo(w: World) -> None:
    w.reg.denied.add(("HKU", ""))
    _, p = run(w.snap(), "run_key")
    assert p.whole and p.loaded_sids is None


def test_hive_no_cargado_no_se_elimina(w: World) -> None:
    w.reg.add("HKU", SID)
    _, p = run(w.snap(), "run_key")
    assert not p.suppresses("run_key", f"HKU\\{SID}\\{RUN}\\x")  # cargado: sí se puede eliminar
    assert p.suppresses("run_key", f"HKU\\{SID2}\\{RUN}\\x")  # no cargado: se conserva
    assert p.suppresses("run_key", f"HKU(x86)\\{SID2}\\{RUN}\\x")
    assert not p.suppresses("run_key", f"HKLM\\{RUN}\\x")


def test_registro_real_reintenta_con_copia_de_seguridad(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[int] = []

    class Key:
        def __enter__(self) -> "Key":
            return self

        def __exit__(self, *a: Any) -> None:
            return None

    def open_key(root: Any, path: str, reserved: int, access: int) -> Key:
        calls.append(reserved)
        if reserved == 0:
            raise PermissionError(5, "denegado")
        return Key()

    monkeypatch.setattr(pers.winreg, "OpenKey", open_key)
    monkeypatch.setattr(pers.winreg, "QueryInfoKey", lambda k: (5000, 2, 0))
    monkeypatch.setattr(pers.winreg, "EnumKey", lambda k, i: f"k{i}")
    monkeypatch.setattr(pers.winreg, "EnumValue", lambda k, i: (f"v{i}", "x", SZ))
    reg = pers.WinRegistry()
    subs = reg.subkeys("HKLM", "x")
    assert calls == [0, pers.winreg.REG_OPTION_BACKUP_RESTORE]
    assert len(subs) == 4096 and subs.truncated and subs.total == 5000
    vals = reg.values("HKLM", "x")
    assert len(vals) == 2 and not vals.truncated


# --- service ---------------------------------------------------------------------------------------------------------


def test_servicios_con_serviciodll_instancias_y_denegados(w: World) -> None:
    w.services.services = [
        ServiceInfo("Spooler", 0x110, 2, "C:\\Windows\\System32\\spoolsv.exe", "LocalSystem"),
        ServiceInfo("Dnscache", 0x20, 2, "C:\\Windows\\system32\\svchost.exe -k NetworkService -p", "NT AUTHORITY\\NetworkService"),
        ServiceInfo("CDPUserSvc_1a2b3", 0xE0, 2, "C:\\Windows\\system32\\svchost.exe -k Uni", "LocalSystem"),
        ServiceInfo("CDPUserSvc_9f9f9", 0xE0, 2, "C:\\Windows\\system32\\svchost.exe -k Uni", "LocalSystem"),
        ServiceInfo("ntfs", 2, 0, "\\SystemRoot\\System32\\drivers\\Ntfs.sys", ""),
        ServiceInfo("raro", 0x10, -1, "", "", readable=False),
    ]
    w.reg.add("HKLM", r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters", [("ServiceDll", "%SystemRoot%\\System32\\dnsrslvr.dll", EXPAND)])
    snap = w.snap()
    res, p = run(snap, "service")
    assert {k for _, k in res} == {"Spooler", "Dnscache", "CDPUserSvc", "ntfs", "raro\\(DENEGADO)"}
    assert "ServiceDll=%SystemRoot%\\System32\\dnsrslvr.dll" in data_of(res, "service", "Dnscache")
    assert "Start=auto" in data_of(res, "service", "Spooler") and "Account=LocalSystem" in data_of(res, "service", "Spooler")
    assert data_of(res, "service", "raro\\(DENEGADO)") == "ILEGIBLE: acceso denegado a SYSTEM"
    assert p.suppresses("service", "raro") and not p.suppresses("service", "rarox")
    assert snap.service_parts["Dnscache"]["ServiceDll"] == "%SystemRoot%\\System32\\dnsrslvr.dll"


def test_serviciodll_ilegible_es_un_elemento(w: World) -> None:
    w.services.services = [ServiceInfo("X", 0x20, 2, "C:\\Windows\\system32\\svchost.exe -k a", "")]
    w.reg.add("HKLM", r"SYSTEM\CurrentControlSet\Services\X\Parameters", [("ServiceDll", "a.dll", EXPAND)])
    w.reg.denied.add(("HKLM", r"SYSTEM\CurrentControlSet\Services\X\Parameters".casefold()))
    res, p = run(w.snap(), "service")
    assert data_of(res, "service", "X\\Parameters\\(DENEGADO)").startswith("ILEGIBLE:")
    assert "ServiceDll=(ilegible)" in data_of(res, "service", "X") and p.partial


def test_servicios_fallo_total_y_tope(w: World, monkeypatch: pytest.MonkeyPatch) -> None:
    w.services.error = OSError("scm")
    with pytest.raises(SnapshotError):
        w.snap().service(Problems())
    w.services.error = None
    monkeypatch.setattr(pers, "MAX_SERVICES", 2)
    w.services.services = [ServiceInfo(f"s{i}", 0x10, 2, f"C:\\s{i}.exe", "") for i in range(3)]
    res, p = run(w.snap(), "service")
    assert data_of(res, "service", "(servicios)\\(TRUNCADO)").startswith("TRUNCADO:") and p.whole


# --- scheduled_task -----------------------------------------------------------------------------------------------------


def _tree(w: World) -> None:
    w.reg.add("HKLM", TREE + r"\Microsoft\Windows\Foo\Bar", [("Id", "{AAA}", SZ), ("SD", b"\x01", BIN)])
    w.reg.add("HKLM", TREE + r"\Listed", [("Id", "{BBB}", SZ), ("SD", b"\x01", BIN)])
    w.reg.add("HKLM", TREE + r"\Evil", [("Id", "{CCC}", SZ)])  # sin SD
    w.reg.add("HKLM", TREE + r"\NotListed", [("Id", "{DDD}", SZ), ("SD", b"\x01", BIN)])
    w.reg.add("HKLM", TREE + r"\Orphan", [("Id", "{EEE}", SZ)])  # sin Tasks\{EEE}
    for tid in ("{AAA}", "{BBB}", "{CCC}", "{DDD}"):
        w.reg.add("HKLM", f"{TASKS}\\{tid}", [("Path", "x", SZ)])
    w.tasks.tasks = [
        TaskInfo("\\Microsoft\\Windows\\Foo\\Bar", "enabled=1; actions=[exec: a.exe]", folder="\\Microsoft\\Windows\\Foo"),
        TaskInfo("\\Listed", "enabled=0; actions=[com: {X}]"),
    ]


def test_tareas_ocultas_huerfanas_y_confirmacion_directa(w: World) -> None:
    _tree(w)
    snap = w.snap()
    res, p = run(snap, "scheduled_task")
    assert data_of(res, "scheduled_task", "\\Evil") == "OCULTA: sin descriptor de seguridad (SD); Id={CCC}"
    assert data_of(res, "scheduled_task", "\\NotListed").startswith("OCULTA: no listada por el Programador de tareas")
    assert data_of(res, "scheduled_task", "\\Orphan").startswith("HUERFANA:")
    assert w.tasks.asked == ["\\NotListed"] and not p.partial and "tasks" not in snap.notes


def test_tarea_no_listada_que_existe_por_consulta_directa_no_es_oculta(w: World) -> None:
    _tree(w)
    w.tasks.direct["\\NotListed"] = TaskInfo("\\NotListed", "enabled=1; actions=[exec: b.exe]")
    res, _ = run(w.snap(), "scheduled_task")
    assert data_of(res, "scheduled_task", "\\NotListed") == "enabled=1; actions=[exec: b.exe]"


def test_sin_privilegios_no_se_evalua_no_listada(w: World) -> None:
    _tree(w)
    snap = w.snap(task_listing_complete=False)
    res, _ = run(snap, "scheduled_task")
    assert ("scheduled_task", "\\NotListed") not in res and ("scheduled_task", "\\Evil") in res
    assert w.tasks.asked == [] and "parcial" in snap.notes["tasks"]


def test_tope_de_tareas_salta_la_evaluacion_de_no_listadas(w: World, monkeypatch: pytest.MonkeyPatch) -> None:
    _tree(w)
    monkeypatch.setattr(pers, "MAX_TASKS", 2)
    res, p = run(w.snap(), "scheduled_task")
    assert data_of(res, "scheduled_task", "\\(TRUNCADO)").startswith("TRUNCADO:") and p.whole
    assert ("scheduled_task", "\\NotListed") not in res and w.tasks.asked == []


def test_tarea_ilegible_es_un_elemento_y_parcial_de_su_carpeta(w: World) -> None:
    w.tasks.tasks = [
        TaskInfo("\\Carpeta\\(ilegible #2)", "ILEGIBLE: tarea no legible (0x80070005)", ok=False, folder="\\Carpeta"),
        TaskInfo("\\Otra", "enabled=1"),
    ]
    res, p = run(w.snap(), "scheduled_task")
    assert data_of(res, "scheduled_task", "\\Carpeta\\(ilegible #2)").startswith("ILEGIBLE:")
    assert p.suppresses("scheduled_task", "\\Carpeta\\Tarea") and not p.suppresses("scheduled_task", "\\Otra")


def test_tree_ilegible_es_un_elemento(w: World) -> None:
    _tree(w)
    w.reg.denied.add(("HKLM", (TREE + r"\Evil").casefold()))
    res, p = run(w.snap(), "scheduled_task")
    assert data_of(res, "scheduled_task", "\\Evil\\(DENEGADO)").startswith("ILEGIBLE:")
    assert p.suppresses("scheduled_task", "\\Evil")


def test_tareas_presupuesto_y_fallo_de_com(w: World) -> None:
    mono = Mono(0.0)
    w.tasks.on_call = lambda: setattr(mono, "t", mono.t + 1000)
    with pytest.raises(SnapshotTimeout):
        w.snap(monotonic=mono).scheduled_task(Problems())
    w.tasks.on_call = None
    w.tasks.error = OSError("COM roto")
    with pytest.raises(SnapshotError):
        w.snap().scheduled_task(Problems())


def test_tareas_trabajador_bloqueado_se_abandona(w: World) -> None:
    release = threading.Event()
    w.tasks.on_call = lambda: release.wait(10)
    t0 = time.monotonic()
    with pytest.raises(SnapshotTimeout):
        w.snap(task_budget=0.1, worker_grace=0.1).scheduled_task(Problems())
    assert time.monotonic() - t0 < 3
    release.set()


# --- startup_folder ------------------------------------------------------------------------------------------------------------


def _profiles(w: World) -> None:
    w.reg.add("HKLM", PROFILELIST + "\\S-1-5-18", [("ProfileImagePath", "C:\\Windows\\system32\\config\\systemprofile", EXPAND)])
    w.reg.add("HKLM", PROFILELIST + f"\\{SID}", [("ProfileImagePath", BOB, EXPAND)])
    for n, bad in enumerate(["%SystemDrive%\\Users\\X", "\\\\srv\\share\\u", "D:\\Users\\Y", "C:\\Users\\..\\Windows", "C:\\"]):
        w.reg.add("HKLM", PROFILELIST + f"\\S-1-5-21-1-2-3-20{n}", [("ProfileImagePath", bad, SZ)])


def test_perfiles_validados_y_carpetas_de_inicio(w: World) -> None:
    _profiles(w)
    w.files.dirs[COMMON] = [entry("common.bat")]
    w.files.dirs[BOB_STARTUP] = [entry("a.cmd", 5), entry("sub", is_dir=True), entry("desktop.ini", 3)]
    w.files.contents[BOB_STARTUP + "\\a.cmd"] = b"hello"
    res, p = run(w.snap(), "startup_folder")
    assert {k for _, k in res} == {COMMON + "\\common.bat", BOB_STARTUP + "\\a.cmd", BOB_STARTUP + "\\desktop.ini"}
    d = data_of(res, "startup_folder", BOB_STARTUP + "\\a.cmd")
    assert "size=5" in d and "sha256=" + hashlib.sha256(b"hello").hexdigest() in d
    assert len([e for e in p.errors if "ruta no válida" in e]) == 5


def test_carpeta_enlazada_y_entradas_con_reanalisis_no_se_siguen(w: World) -> None:
    _profiles(w)
    w.files.dirs[COMMON] = [entry("junction.exe", reparse=True), entry("ok.bat")]
    w.files.dir_errors[BOB_STARTUP] = DirectoryIsReparse("unión")
    res, p = run(w.snap(), "startup_folder")
    assert data_of(res, "startup_folder", BOB_STARTUP).startswith("ILEGIBLE:")
    assert data_of(res, "startup_folder", COMMON + "\\junction.exe").startswith("ILEGIBLE: punto de reanálisis")
    assert ("read", COMMON + "\\junction.exe", False) not in w.files.calls
    assert p.suppresses("startup_folder", BOB_STARTUP + "\\x.exe")


def test_carpeta_denegada_y_truncada(w: World) -> None:
    w.files.dir_errors[COMMON] = PermissionError(5, "x")
    res, p = run(w.snap(), "startup_folder")
    assert data_of(res, "startup_folder", COMMON + "\\(DENEGADO)") == "ILEGIBLE: acceso denegado a SYSTEM"
    assert p.suppresses("startup_folder", COMMON + "\\a.exe")
    w.files.dir_errors[COMMON] = DirectoryTruncated([entry("a.exe")], 300)
    res, p = run(w.snap(), "startup_folder")
    assert data_of(res, "startup_folder", COMMON + "\\(TRUNCADO)") == "TRUNCADO: más de 256 entradas"
    assert ("startup_folder", COMMON + "\\a.exe") in res and p.suppresses("startup_folder", COMMON + "\\b.exe")


def test_archivo_bloqueado_por_oplock_se_informa_en_cada_ciclo(w: World) -> None:
    path = COMMON + "\\a.exe"
    w.files.dirs[COMMON] = [entry("a.exe")]
    good, _ = run(w.snap(), "startup_folder")
    assert "sha256=" in good[("startup_folder", path)][0]
    w.files.errors[path] = OplockError("bloqueado", meta())
    snap = w.snap()
    first, _ = run(snap, "startup_folder")
    second, _ = run(snap, "startup_folder")
    assert first[("startup_folder", path)][0].startswith("BLOQUEADO: no se pudo leer (oplock o bloqueo)")
    assert first == second  # mismos metadatos: misma base, informado cada ciclo (nunca el hash anterior)
    assert first[("startup_folder", path)][1] != good[("startup_folder", path)][1]
    w.files.errors[path] = OplockError("bloqueado", meta(change=6))  # solo cambia ChangeTime
    third, _ = run(snap, "startup_folder")
    assert third[("startup_folder", path)][1] != first[("startup_folder", path)][1]


def test_archivo_que_no_responde_no_bloquea_la_instantanea(w: World) -> None:
    w.files.dirs[COMMON] = [entry("a.exe"), entry("lento.exe"), entry("b.exe")]
    w.files.hang = {COMMON + "\\lento.exe"}
    snap = w.snap(file_timeout=0.2)
    t0 = time.monotonic()
    res, p = run(snap, "startup_folder")
    assert time.monotonic() - t0 < 3 and len(res) == 3
    assert data_of(res, "startup_folder", COMMON + "\\lento.exe").startswith("BLOQUEADO:")
    assert ("stat", COMMON + "\\lento.exe", False) in w.files.calls and snap.hash_timeouts == 1
    assert "sha256=" in data_of(res, "startup_folder", COMMON + "\\b.exe")  # el trabajador se reemplazó


def test_presupuesto_total_y_archivo_grande_y_denegado(w: World) -> None:
    w.files.dirs[COMMON] = [entry("a.exe"), entry("grande.iso", 100 * 1024 * 1024)]
    res, _ = run(w.snap(startup_budget=0.0), "startup_folder")
    assert data_of(res, "startup_folder", COMMON + "\\a.exe").startswith("BLOQUEADO: no leído a tiempo")
    res, _ = run(w.snap(), "startup_folder")
    assert "mayor de 64 MiB" in data_of(res, "startup_folder", COMMON + "\\grande.iso")
    w.files.errors[COMMON + "\\a.exe"] = PermissionError(5, "x")
    res, _ = run(w.snap(), "startup_folder")
    assert data_of(res, "startup_folder", COMMON + "\\a.exe").startswith("ILEGIBLE: acceso denegado a SYSTEM")


def test_accesos_directos_validos_invalidos_y_ambiguos(w: World) -> None:
    good = build_lnk(info=link_info("C:\\Program Files\\App\\app.exe"), args="--silent")
    ambiguous = build_lnk(info=link_info("C:\\Program Files\\App\\app.exe"), env="C:\\Users\\Public\\evil.exe")
    w.files.dirs[COMMON] = [entry("app.lnk", len(good)), entry("roto.lnk", 20), entry("dos.lnk", len(ambiguous))]
    w.files.contents.update({COMMON + "\\app.lnk": good, COMMON + "\\roto.lnk": b"\x00" * 20, COMMON + "\\dos.lnk": ambiguous})
    res, _ = run(w.snap(), "startup_folder")
    app = data_of(res, "startup_folder", COMMON + "\\app.lnk")
    assert "target=C:\\Program Files\\App\\app.exe" in app and "args=--silent" in app
    assert data_of(res, "startup_folder", COMMON + "\\roto.lnk").startswith("LNK no válido")
    dos = data_of(res, "startup_folder", COMMON + "\\dos.lnk")
    assert dos.startswith("LNK ambiguo: el destino local y el de la variable de entorno no coinciden")
    assert "local=C:\\Program Files\\App\\app.exe" in dos and "entorno=C:\\Users\\Public\\evil.exe" in dos


def test_lnk_con_variable_de_maquina_resuelta_no_es_ambiguo(w: World, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pers.winpaths, "program_files_dir", lambda: "C:\\Program Files")
    monkeypatch.setattr(pers.winpaths, "program_data_dir", lambda: "C:\\ProgramData")
    data = build_lnk(info=link_info("C:\\Program Files\\App\\app.exe"), env="%ProgramFiles%\\App\\app.exe")
    w.files.dirs[COMMON] = [entry("app.lnk", len(data))]
    w.files.contents[COMMON + "\\app.lnk"] = data
    res, _ = run(w.snap(), "startup_folder")
    assert "target=C:\\Program Files\\App\\app.exe" in data_of(res, "startup_folder", COMMON + "\\app.lnk")


def test_carpeta_de_inicio_efectiva_dentro_del_perfil(w: World) -> None:
    _profiles(w)
    w.reg.add("HKU", SID)
    w.reg.add("HKU", f"{SID}\\{USF}", [("Startup", "%USERPROFILE%\\OtraInicio", EXPAND)])
    w.files.dirs[BOB + "\\OtraInicio"] = [entry("x.exe")]
    w.files.backup = True
    res, _ = run(w.snap(), "startup_folder")
    assert ("startup_folder", BOB + "\\OtraInicio\\x.exe") in res
    # una redirección la controla el usuario: nunca con intención de copia de seguridad
    assert ("list", BOB + "\\OtraInicio", False) in w.files.calls and ("read", BOB + "\\OtraInicio\\x.exe", False) in w.files.calls
    assert ("list", COMMON, True) in w.files.calls and w.files.backup is True


@pytest.mark.parametrize(
    ("raw", "prefix"),
    [
        ("C:\\Windows\\System32\\config", "ILEGIBLE: carpeta de inicio redirigida fuera del perfil"),
        ("%USERPROFILE%\\..\\Alice\\Secret", "ILEGIBLE: carpeta de Inicio efectiva no admitida"),  # '..' rechazado
        ("C:\\Users\\Bobby\\x", "ILEGIBLE: carpeta de inicio redirigida fuera del perfil"),
        ("%APPDATA%\\x", "ILEGIBLE: carpeta de Inicio efectiva no admitida"),
        ("\\\\srv\\share\\x", "ILEGIBLE: carpeta de Inicio efectiva no admitida"),
    ],
)
def test_carpeta_de_inicio_efectiva_no_admitida_no_se_lista(w: World, raw: str, prefix: str) -> None:
    _profiles(w)
    w.reg.add("HKU", SID)
    w.reg.add("HKU", f"{SID}\\{USF}", [("Startup", raw, EXPAND)])
    res, _ = run(w.snap(), "startup_folder")
    assert data_of(res, "startup_folder", BOB + "\\(Inicio efectivo)").startswith(prefix)
    listed = {c[1] for c in w.files.calls if c[0] == "list"}
    assert listed <= {COMMON, BOB_STARTUP}


def test_hive_descargado_conserva_la_carpeta_efectiva(w: World) -> None:
    _profiles(w)
    w.reg.add("HKU", SID)
    w.reg.add("HKU", f"{SID}\\{USF}", [("Startup", "%USERPROFILE%\\Redir", EXPAND)])
    snap = w.snap()
    run(snap, "startup_folder")
    del w.reg.data[("HKU", 64, SID.casefold())]
    del w.reg.data[("HKU", 64, f"{SID}\\{USF}".casefold())]
    _, p = run(snap, "startup_folder")
    assert p.suppresses("startup_folder", BOB + "\\Redir\\x.exe")


# --- wmi_subscription ------------------------------------------------------------------------------------------------------------------


def test_wmi_todos_los_espacios_de_nombres(w: World) -> None:
    w.wmi.children["root\\cimv2"] = ["sub"]
    w.wmi.children["root\\cimv2\\sub"] = ["deep"]
    w.wmi.children["root\\cimv2\\sub\\deep"] = ["toodeep"]
    w.wmi.rows[("root\\cimv2\\sub", "CommandLineEventConsumer")] = [{"Name": "C1", "CommandLineTemplate": "cmd /c calc"}]
    w.wmi.rows[("root\\subscription", "__EventFilter")] = [{"Name": "F1", "Query": "SELECT 1"}]
    w.wmi.rows[("root\\subscription", "__FilterToConsumerBinding")] = [{"Filter": 'F="F1"', "Consumer": 'C="C1"'}]
    w.wmi.rows[("root\\subscription", "ActiveScriptEventConsumer")] = [{"Name": "S1", "ScriptText": "x" * 30000}]
    res, p = run(w.snap(), "wmi_subscription")
    keys = {k for _, k in res}
    assert keys == {
        "root\\cimv2\\sub:CommandLineEventConsumer:C1", "root\\subscription:__EventFilter:F1",
        'root\\subscription:__FilterToConsumerBinding:F="F1"->C="C1"', "root\\subscription:ActiveScriptEventConsumer:S1",
    }  # fmt: skip
    assert "root\\cimv2\\sub\\deep" in w.wmi.queried and "root\\cimv2\\sub\\deep\\toodeep" not in w.wmi.queried
    assert len(data_of(res, "wmi_subscription", "root\\subscription:ActiveScriptEventConsumer:S1")) == 16384
    assert not p.partial


def test_wmi_tope_de_espacios_de_nombres(w: World, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pers, "MAX_WMI_NAMESPACES", 3)
    res, p = run(w.snap(), "wmi_subscription")
    assert data_of(res, "wmi_subscription", "root:(espacios de nombres)\\(TRUNCADO)").startswith("TRUNCADO:")
    assert not p.whole and "root\\cimv2" not in w.wmi.queried  # subscription y default siempre; cimv2 no cupo
    assert {"root\\subscription", "root\\default"} <= set(w.wmi.queried)
    assert p.suppresses("wmi_subscription", "root\\cimv2:__EventFilter:F")  # no revisado: no se elimina
    assert not p.suppresses("wmi_subscription", "root\\subscription:__EventFilter:F")


def test_wmi_espacio_con_enumeracion_denegada_no_se_consulta(w: World) -> None:
    w.wmi.ns_errors["root\\cimv2"] = PermissionError(5, "x")
    run(w.snap(), "wmi_subscription")
    assert "root\\cimv2" not in w.wmi.queried


def test_wmi_espacio_denegado_es_un_elemento_y_parcial_solo_alli(w: World) -> None:
    w.wmi.errors[("root\\default", "__EventFilter")] = PermissionError(5, "x")
    w.wmi.ns_errors["root\\cimv2"] = PermissionError(5, "x")
    res, p = run(w.snap(), "wmi_subscription")
    assert data_of(res, "wmi_subscription", "root\\default:(DENEGADO)") == "ILEGIBLE: espacio de nombres WMI denegado a SYSTEM"
    assert data_of(res, "wmi_subscription", "root\\cimv2:(DENEGADO)") == "ILEGIBLE: espacio de nombres WMI denegado a SYSTEM"
    assert p.suppresses("wmi_subscription", "root\\default:__EventFilter:F")
    assert not p.suppresses("wmi_subscription", "root\\subscription:__EventFilter:F")


def test_wmi_error_transitorio_no_crea_elemento(w: World) -> None:
    import pywintypes

    w.wmi.errors[("root\\default", "__EventFilter")] = pywintypes.com_error(-2147023174, "RPC no disponible", None, None)
    w.wmi.ns_errors["root\\cimv2"] = OSError("apagándose")
    res, p = run(w.snap(), "wmi_subscription")
    assert not any("(DENEGADO)" in k for _, k in res)  # sin elemento: no alerta por un fallo pasajero
    assert p.suppresses("wmi_subscription", "root\\default:__EventFilter:F")
    assert p.suppresses("wmi_subscription", "root\\cimv2:__EventFilter:F")
    assert not p.suppresses("wmi_subscription", "root\\subscription:__EventFilter:F")


def test_wmi_presupuesto_blando_devuelve_lo_reunido(w: World) -> None:
    clock = Mono(0.0)
    w.wmi.rows[("root\\subscription", "__EventFilter")] = [{"Name": "F1", "Query": "q"}]
    real_query = w.wmi.query

    def slow_query(namespace: str, class_name: str, props: Any) -> list[dict[str, str]]:
        clock.t += 5.0  # cada clase "tarda" 5 s
        return real_query(namespace, class_name, props)

    w.wmi.query = slow_query  # type: ignore[method-assign]
    snap = w.snap(monotonic=clock, wmi_soft_budget=25.0)
    res, p = run(snap, "wmi_subscription")
    # root (20 s) y root\subscription (40 s) se revisan; el resto queda sin revisar
    assert ("wmi_subscription", "root\\subscription:__EventFilter:F1") in res
    assert not p.whole and "root\\cimv2" not in w.wmi.queried
    assert p.suppresses("wmi_subscription", "root\\cimv2:__EventFilter:X")  # no revisado: no se elimina
    assert not p.suppresses("wmi_subscription", "root\\subscription:__EventFilter:X")
    assert "revisión parcial por tiempo" in snap.notes["wmi"] and any("presupuesto" in e for e in p.errors)


def test_wmi_la_parada_corta_el_recorrido(w: World) -> None:
    stop = threading.Event()
    real_query = w.wmi.query

    def query(namespace: str, class_name: str, props: Any) -> list[dict[str, str]]:
        stop.set()
        return real_query(namespace, class_name, props)

    w.wmi.query = query  # type: ignore[method-assign]
    _, p = run(w.snap(stopping=stop.is_set), "wmi_subscription")
    assert w.wmi.queried == ["root"] and p.visited is not None


def test_wmi_todo_falla_y_bloqueado(w: World) -> None:
    w.wmi.children = {"root": []}
    w.wmi.errors = {
        (ns, c): OSError("x") for ns in ("root", "root\\subscription", "root\\default") for c in pers.WMI_CLASSES
    }
    with pytest.raises(SnapshotError):
        w.snap().wmi_subscription(Problems())
    w.wmi.errors = {}
    w.wmi.hang = threading.Event()
    t0 = time.monotonic()
    with pytest.raises(SnapshotTimeout):
        w.snap(wmi_timeout=0.2).wmi_subscription(Problems())
    assert time.monotonic() - t0 < 3


def test_wmi_no_encontrado_no_es_error(w: World) -> None:
    w.wmi.errors[("root\\cimv2", "CommandLineEventConsumer")] = WmiNotFound("x")
    _, p = run(w.snap(), "wmi_subscription")
    assert not p.partial


# --- trabajador COM persistente (QA-01) -----------------------------------------------------------------------------------


def test_trabajador_com_persistente_reutiliza_el_hilo_y_se_reemplaza_si_se_bloquea(w: World) -> None:
    snap = w.snap(task_budget=0.2, worker_grace=0.2)
    for _ in range(5):
        snap.scheduled_task(Problems())
    assert len(set(w.tasks.threads)) == 1  # un solo hilo COM para todos los trabajos
    release = threading.Event()
    w.tasks.on_call = lambda: release.wait(10)
    with pytest.raises(SnapshotTimeout):
        snap.scheduled_task(Problems())
    w.tasks.on_call = None
    snap.scheduled_task(Problems())
    assert len(set(w.tasks.threads)) == 2 and snap.com_caller.abandoned_total == 1
    release.set()


# --- colector: diferencias ----------------------------------------------------------------------------------------------------------------------


class Sink:
    def __init__(self) -> None:
        self.obs: list[Observation] = []
        self.records: list[PersistenceRecord] = []
        self.reject_records = False

    def submit_observation(self, obs: Observation) -> bool:
        self.obs.append(obs)
        return True

    def submit_bookmark(self, channel: str, xml: str) -> bool:
        return True

    def submit_record(self, record: Any) -> bool:
        if self.reject_records:
            return False
        self.records.append(record)
        return True


class Stub:
    """Instantáneas controladas: ``data[kind][key] = datos``; ``problems[kind]`` se copia al ``Problems``."""

    def __init__(self) -> None:
        self.notes: dict[str, str] = {}
        self.data: dict[str, dict[str, str]] = {k: {} for k in KINDS}
        self.fail_prefixes: dict[str, set[str]] = {k: set() for k in KINDS}
        self.errors: dict[str, list[str]] = {k: [] for k in KINDS}
        self.whole: set[str] = set()
        self.loaded: frozenset[str] | None = None
        self.exc: dict[str, Exception] = {}
        self.calls: list[str] = []
        self.service_parts: dict[str, dict[str, str]] = {}
        self.backup: bool | None = None
        self.closed = False

    def enable_backup(self, enabled: bool) -> None:
        self.backup = enabled

    def close(self) -> None:
        self.closed = True

    def __getattr__(self, name: str) -> Any:
        if name not in KINDS:
            raise AttributeError(name)

        def snapshot(p: Problems) -> dict[tuple[str, str], tuple[str, str]]:
            self.calls.append(name)
            if name in self.exc:
                raise self.exc[name]
            p.errors.extend(self.errors[name])
            p.failed |= {x.casefold() for x in self.fail_prefixes[name]}
            p.whole = name in self.whole
            if name == "run_key":
                p.loaded_sids = self.loaded
            return {(name, k): make_item(v) for k, v in self.data[name].items()}

        return snapshot


class FakeWatcher:
    def __init__(self, events: list[FakeSignal] | None = None, failed: bool = False, target: Any = None) -> None:
        self.events = events or []
        self.failed = failed
        self.consumed: list[int] = []
        self.refreshed = 0
        self.closed = False
        self.target = target

    def refresh(self) -> None:
        self.refreshed += 1

    def handles(self) -> list[Any]:
        return list(self.events)

    def consume(self, position: int) -> Any:
        self.consumed.append(position)
        return self.target

    def close(self) -> None:
        self.closed = True


class Env:
    def __init__(self) -> None:
        self.stub = Stub()
        self.sink = Sink()
        self.clock = Clock()
        self.mono = Mono(1000.0)
        self.collector: PersistenceCollector | None = None

    def build(self, known: dict[tuple[str, str], str] | None = None, *, learned: Any = None, **kw: Any) -> PersistenceCollector:
        if learned is None:
            learned = frozenset(KINDS) if known else frozenset()
        self.collector = PersistenceCollector(
            TangieConfig(), self.sink, known_items=known, learned_kinds=learned, snapshotter=self.stub, reg=FakeReg(),
            watcher_factory=lambda targets: FakeWatcher(), clock=self.clock, monotonic=self.mono,
            privilege=lambda: False, windows_dir=WINDIR, **kw,
        )  # fmt: skip
        return self.collector

    def cycle(self) -> None:
        assert self.collector is not None
        self.mono.t += 300
        self.clock.advance(300)
        self.collector.run_cycle()

    @staticmethod
    def known_from(**per_kind: dict[str, str]) -> dict[tuple[str, str], str]:
        return {(kind, key): make_item(data)[1] for kind, items in per_kind.items() for key, data in items.items()}


@pytest.fixture
def env():
    e = Env()
    yield e
    if e.collector is not None:
        e.collector.stop(1.0)


def test_cumple_collector(env: Env) -> None:
    c = env.build()
    assert isinstance(c, Collector) and isinstance(env.sink, RecordSink) and c.name == "persistence"


def test_aprendizaje_primera_lectura_sin_observaciones(env: Env) -> None:
    env.stub.data["run_key"] = {"HKLM\\Run\\a": "a.exe", "HKLM\\Run\\b": "b.exe"}
    env.stub.data["service"] = {"Spooler": "x"}
    c = env.build()
    assert "aprendiendo" in c.health().reason and c.stats()["learned_kinds"] == []
    env.cycle()
    assert env.sink.obs == [] and len(env.sink.records) == 3
    assert "aprendiendo" not in c.health().reason and c.stats()["learned_kinds"] == sorted(KINDS)
    assert c.learned_kinds == frozenset(KINDS)
    env.stub.data["run_key"]["HKLM\\Run\\evil"] = "evil.exe"
    env.cycle()
    assert [o.event_id for o in env.sink.obs] == [1]
    f = env.sink.obs[0].fields
    assert f["Kind"] == "run_key" and f["Key"] == "HKLM\\Run\\evil" and f["Data"] == "evil.exe" and "PreviousData" not in f


def test_aprendizaje_termina_aunque_la_instantanea_sea_parcial(env: Env) -> None:
    env.stub.data["service"] = {"A": "1"}
    env.stub.errors["service"] = ["parcial"]
    env.stub.fail_prefixes["service"] = {"B\\"}
    c = env.build()
    env.cycle()
    assert "service" in c.stats()["learned_kinds"]  # SEC-01: no hay aprendizaje infinito
    env.stub.data["service"]["C"] = "3"
    env.cycle()
    assert [(o.event_id, o.fields["Key"]) for o in env.sink.obs] == [(1, "C")]


def test_un_tipo_que_falla_sigue_aprendiendo(env: Env) -> None:
    env.stub.exc["wmi_subscription"] = SnapshotError("sin WMI")
    c = env.build()
    env.cycle()
    assert "wmi_subscription" in c.stats()["learning"]
    del env.stub.exc["wmi_subscription"]
    env.stub.data["wmi_subscription"] = {"root:x:F": "q"}
    env.cycle()
    assert env.sink.obs == [] and c.stats()["learning"] == []


def test_tipos_aprendidos_persistidos_no_vuelven_a_aprender(env: Env) -> None:
    env.stub.data["run_key"] = {"nuevo": "n"}
    env.stub.data["service"] = {"svc": "s"}
    c = env.build(known=None, learned=frozenset({"run_key"}))
    env.cycle()
    assert [(o.event_id, o.fields["Key"]) for o in env.sink.obs] == [(1, "nuevo")]  # run_key ya aprendido
    assert c.stats()["learned_kinds"] == sorted(KINDS)


def test_anadido_eliminado_y_modificado(env: Env) -> None:
    env.stub.data["run_key"] = {"k1": "uno", "k2": "dos", "k3": "tres"}
    env.build(known=env.known_from(run_key={"k1": "uno", "k2": "dos-viejo", "k4": "cuatro"}))
    env.cycle()
    got = {(o.event_id, o.fields["Key"]): o.fields for o in env.sink.obs}
    assert [o.event_id for o in env.sink.obs] == [3, 1, 2]
    assert got[(3, "k2")]["Data"] == "dos" and "PreviousData" not in got[(3, "k2")]
    assert got[(2, "k4")]["Sha256"] == make_item("cuatro")[1]
    env.sink.obs.clear()
    env.cycle()
    assert env.sink.obs == []
    env.stub.data["run_key"]["k2"] = "dos-otra-vez"
    del env.stub.data["run_key"]["k3"]
    env.cycle()
    got = {(o.event_id, o.fields["Key"]): o.fields for o in env.sink.obs}
    assert got[(3, "k2")]["PreviousData"] == "dos" and got[(2, "k3")]["PreviousData"] == "tres"


def test_fallo_total_no_se_interpreta_como_eliminacion(env: Env) -> None:
    env.stub.data["service"] = {"A": "1"}
    c = env.build(known=env.known_from(service={"A": "1", "B": "2"}))
    env.stub.exc["service"] = SnapshotError("scm")
    env.cycle()
    assert env.sink.obs == [] and c.snapshot_failures["service"] == 1 and "snap_service" in c._reasons
    assert env.stub.calls == list(KINDS)


def test_eliminaciones_solo_suprimidas_bajo_el_contenedor_que_fallo(env: Env) -> None:
    env.stub.data["run_key"] = {}
    env.stub.fail_prefixes["run_key"] = {"HKU\\S-1-5-21-1-2-3-1001\\Run\\"}
    env.stub.errors["run_key"] = ["denegado"]
    c = env.build(known=env.known_from(run_key={"HKU\\S-1-5-21-1-2-3-1001\\Run\\a": "a", "HKLM\\Run\\b": "b"}))
    env.cycle()
    assert [(o.event_id, o.fields["Key"]) for o in env.sink.obs] == [(2, "HKLM\\Run\\b")]
    assert c.removals_suppressed == 1


def test_hive_no_cargado_no_genera_eliminaciones(env: Env) -> None:
    env.stub.loaded = frozenset()
    c = env.build(known=env.known_from(run_key={f"HKU\\{SID}\\{RUN}\\a": "a", f"HKU(x86)\\{SID}\\{RUN}\\b": "b"}))
    env.cycle()
    env.cycle()
    assert env.sink.obs == [] and c.removals_suppressed == 4
    env.stub.loaded = frozenset({SID})  # vuelve a cargarse y ya no están: ahora sí
    env.cycle()
    assert sorted(o.event_id for o in env.sink.obs) == [2, 2]


def test_instantanea_entera_suprimida(env: Env) -> None:
    env.stub.whole.add("service")
    env.build(known=env.known_from(service={"A": "1"}))
    env.cycle()
    assert env.sink.obs == []


def test_desbordamiento_de_200_observaciones(env: Env) -> None:
    env.stub.data["service"] = {f"s{n:03d}": str(n) for n in range(250)}
    c = env.build(known=env.known_from(run_key={"x": "v"}))
    env.stub.data["run_key"] = {"x": "v"}
    env.cycle()
    assert len(env.sink.obs) == pers.MAX_OBS_PER_CYCLE == 200 and c.overflow_dropped == 50
    env.cycle()
    keys = [o.fields["Key"] for o in env.sink.obs]
    assert len(keys) == 250 == len(set(keys))


def test_registros_y_contrapresion(env: Env) -> None:
    env.stub.data["run_key"] = {"viejo": "v", "nuevo": "n"}
    c = env.build(known=env.known_from(run_key={"viejo": "v"}))
    env.cycle()
    assert [r.key for r in env.sink.records] == ["nuevo", "viejo"]
    env.sink.records.clear()
    env.sink.reject_records = True
    env.cycle()
    assert env.sink.records == [] and c.record_backpressure == 1


def test_campos_de_servicio_y_partes_cambiadas(env: Env) -> None:
    parts = {"ImagePath": "C:\\Windows\\system32\\svchost.exe -k netsvcs -p", "Start": "auto", "Account": "LocalSystem",
             "Type": "0x20", "ServiceDll": "%SystemRoot%\\System32\\a.dll"}  # fmt: skip
    env.stub.service_parts = {"Svc": dict(parts)}
    env.stub.data["service"] = {"Svc": "v1"}
    env.build()
    env.cycle()  # aprendizaje: se guardan las partes
    env.stub.service_parts = {"Svc": {**parts, "ServiceDll": "C:\\Users\\Public\\evil.dll"}}
    env.stub.data["service"] = {"Svc": "v2"}
    env.cycle()
    f = env.sink.obs[-1].fields
    assert f["ChangedParts"] == "ServiceDll" and f["ImagePath"] == "C:\\Windows\\system32\\svchost.exe"
    assert f["ServiceArgs"] == "-k netsvcs -p" and f["Launcher"] == "false" and f["ServiceDll"] == "C:\\Users\\Public\\evil.dll"
    alerts = {a.rule_id for a in make_engine().evaluate(env.sink.obs[-1])}
    assert alerts == {"TG-PER-005", "TG-PER-012"}
    env.stub.service_parts = {"Svc": {**parts, "ServiceDll": "C:\\Users\\Public\\evil.dll", "Start": "disabled"}}
    env.stub.data["service"] = {"Svc": "v3"}
    env.cycle()
    f = env.sink.obs[-1].fields
    assert f["ChangedParts"] == "Start"
    assert {a.rule_id for a in make_engine().evaluate(env.sink.obs[-1])} == {"TG-PER-005"}  # solo inicio: Media


def test_cambio_de_servicio_tras_reiniciar_sin_datos_previos(env: Env) -> None:
    env.stub.service_parts = {"Svc": {"ImagePath": "C:\\Temp\\x.exe", "Start": "auto", "Account": "", "Type": "0x10"}}
    env.stub.data["service"] = {"Svc": "nuevo"}
    env.build(known=env.known_from(service={"Svc": "viejo"}))
    env.cycle()
    f = env.sink.obs[0].fields
    assert f["ChangedParts"].startswith("desconocido") and f["ImagePath"] == "C:\\Temp\\x.exe"


def test_record_id_monotono(env: Env) -> None:
    env.stub.data["service"] = {f"s{n}": "x" for n in range(5)}
    env.build(known=env.known_from(run_key={"x": "v"}))
    env.stub.data["run_key"] = {"x": "v"}
    env.cycle()
    ids = [o.record_id for o in env.sink.obs]
    assert ids == sorted(ids) and len(set(ids)) == 5 and len({o.event_uid() for o in env.sink.obs}) == 5


def test_desactivado_por_configuracion() -> None:
    cfg = TangieConfig(collectors=CollectorsConfig(persistence=False))
    c = PersistenceCollector(cfg, Sink(), snapshotter=Stub(), reg=FakeReg())
    c.start()
    assert c.health().state == "stopped" and "desactivado" in c.health().reason and c._thread is None
    c.stop(1.0)


def test_privilegio_de_copia_de_seguridad(env: Env) -> None:
    c = env.build()
    assert c.enable_backup_privilege() is False and env.stub.backup is False
    assert "SeBackupPrivilege no disponible" in c.health().reason and c.stats()["backup_privilege"] is False
    c._privilege = lambda: True
    assert c.enable_backup_privilege() is True and env.stub.backup is True
    assert "SeBackupPrivilege" not in c.health().reason


def test_hilo_inicia_y_se_detiene_acotado(env: Env) -> None:
    env.stub.data["run_key"] = {"a": "1"}
    c = env.build(interval_seconds=60)
    c.start()
    deadline = time.monotonic() + 5
    while c.cycles < 1 and time.monotonic() < deadline:
        time.sleep(0.01)
    assert c.cycles >= 1 and c.health().state == "running" and c.stats()["backup_privilege"] is False
    t0 = time.monotonic()
    c.stop(3.0)
    assert time.monotonic() - t0 < 2.5 and c.health().state == "stopped" and env.stub.closed


def test_el_ciclo_se_interrumpe_si_se_pide_parar(env: Env) -> None:
    c = env.build()
    c._win.SetEvent(c._stop_evt)
    env.cycle()
    assert env.stub.calls == []


# --- notificaciones del registro (SEC-09) ---------------------------------------------------------------------------------------------------------------------


def _event_collector(env: Env, target: Any) -> tuple[PersistenceCollector, FakeSignal, FakeWatcher]:
    sig = FakeSignal(False)
    watcher = FakeWatcher([sig], target=target)
    c = PersistenceCollector(
        TangieConfig(), env.sink, snapshotter=env.stub, reg=FakeReg(), watcher_factory=lambda t: watcher,
        win=FakeWin(), clock=env.clock, monotonic=env.mono, event_min_gap_seconds=0.0, debounce_seconds=0.0,
        privilege=lambda: False,
    )  # fmt: skip
    env.collector = c
    return c, sig, watcher


def test_notificacion_de_servicios_toma_solo_ese_tipo(env: Env) -> None:
    c, sig, watcher = _event_collector(env, WatchTarget(2, "SYSTEM\\x", False, "service", 1))
    c.run_cycle()  # ciclo completo inicial
    assert env.stub.calls == list(KINDS)
    env.stub.calls.clear()
    sig.ev.set()
    assert c._wait() is False and c.wakeups == 1 and watcher.consumed == [0]
    sig.ev.clear()
    c.run_cycle()
    assert env.stub.calls == ["service"] and c.event_cycles == 1
    env.stub.calls.clear()
    env.mono.t += 400  # pasado el intervalo: ciclo completo
    c.run_cycle()
    assert env.stub.calls == list(KINDS)


def test_notificacion_sin_tipo_toma_run_key_y_service(env: Env) -> None:
    c, sig, _ = _event_collector(env, None)
    c.run_cycle()
    env.stub.calls.clear()
    sig.ev.set()
    c._wait()
    sig.ev.clear()
    c.run_cycle()
    assert env.stub.calls == ["run_key", "service"]


def test_objetivos_de_vigilancia_por_defecto() -> None:
    targets = default_watch_targets([SID])
    services = [t for t in targets if t.subkey.endswith("Services")]
    assert len(services) == 1 and services[0].subtree is False and services[0].notify_filter == pers.REG_NOTIFY_CHANGE_NAME
    assert services[0].kind == "service" and all(t.kind == "run_key" for t in targets if t is not services[0])
    assert sum(1 for t in targets if t.subkey.startswith(SID)) == 2


def test_el_vigilante_se_reconstruye_si_cambian_los_usuarios(env: Env) -> None:
    reg = FakeReg()
    reg.add("HKU", SID)
    built: list[list[WatchTarget]] = []
    watchers: list[FakeWatcher] = []

    def factory(targets: Any) -> FakeWatcher:
        built.append(list(targets))
        watchers.append(FakeWatcher())
        return watchers[-1]

    c = PersistenceCollector(TangieConfig(), env.sink, snapshotter=env.stub, reg=reg, watcher_factory=factory,
                             win=FakeWin(), clock=env.clock, monotonic=env.mono, privilege=lambda: False)  # fmt: skip
    env.collector = c
    c._ensure_watcher()
    c._ensure_watcher()
    reg.add("HKU", SID2)
    c._ensure_watcher()
    assert len(built) == 2 and watchers[0].closed
    assert f"{SID2}\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" in {t.subkey for t in built[1]}


def test_keywatcher_registra_con_su_filtro_rearma_y_devuelve_el_objetivo() -> None:
    import pywintypes

    class Api:
        def __init__(self) -> None:
            self.notify: list[tuple[bool, int]] = []
            self.missing = {"ausente"}
            self.notify_error = False

        def RegOpenKeyEx(self, hive: int, sub: str, opts: int, sam: int) -> Any:  # noqa: N802
            if sub in self.missing:
                raise pywintypes.error(2, "RegOpenKeyEx", "no existe")
            return FakeSignal(False)

        def RegNotifyChangeKeyValue(self, key: Any, subtree: bool, flt: int, evt: Any, async_: bool) -> None:  # noqa: N802
            if self.notify_error:
                raise pywintypes.error(6, "RegNotify", "x")
            self.notify.append((subtree, flt))

    class Ev:
        def CreateEvent(self, *a: Any) -> FakeSignal:  # noqa: N802
            return FakeSignal(False)

    mono = Mono(0.0)
    api = Api()
    svc = WatchTarget(2, "Svc", False, "service", 1)
    targets = [WatchTarget(2, "Run"), WatchTarget(3, "ausente"), svc]
    wt = KeyWatcher(targets, api=api, event=Ev(), retry_seconds=60.0, monotonic=mono)
    wt.refresh()
    assert wt.active == 2 and api.notify == [(False, 0xF), (False, 1)]
    assert wt.consume(1) is svc and wt.consume(99) is None
    api.notify_error = True
    assert wt.consume(0) == targets[0] and wt.active == 1
    wt.close()
    assert wt.active == 0


# --- de principio a fin con el motor real ----------------------------------------------------------------------------------------------------------------------


def test_motor_real_tg_per_005_011_012_013(env: Env) -> None:
    env.stub.data["run_key"] = {f"HKU\\{SID}\\{RUN}\\x": "a.exe", "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce\\y": "o.exe"}
    env.stub.data["scheduled_task"] = {"\\Tarea": "enabled=1"}
    c = env.build()
    env.cycle()
    env.stub.data["run_key"][f"HKU\\{SID}\\{RUN}\\x"] = "b.exe"
    env.stub.data["run_key"]["HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce\\y"] = "p.exe"
    env.stub.data["scheduled_task"]["\\Evil"] = "OCULTA: sin descriptor de seguridad (SD); Id={1}"
    env.stub.data["scheduled_task"]["\\Huerfana"] = "HUERFANA: clave del Tree sin entrada en TaskCache\\Tasks"
    env.stub.data["startup_folder"] = {"C:\\x\\a.exe": "BLOQUEADO: no se pudo leer (oplock o bloqueo); size=1"}
    env.cycle()
    rules = {(o.event_id, o.fields["Key"]): {a.rule_id for a in make_engine().evaluate(o)} for o in env.sink.obs}
    assert rules[(3, f"HKU\\{SID}\\{RUN}\\x")] == {"TG-PER-005", "TG-PER-012"}
    assert rules[(3, "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce\\y")] == {"TG-PER-005"}
    assert rules[(1, "\\Evil")] == {"TG-PER-005", "TG-PER-011"}
    assert rules[(1, "\\Huerfana")] == {"TG-PER-005"}
    assert rules[(1, "C:\\x\\a.exe")] == {"TG-PER-005", "TG-PER-013"}
    removed = make_observation("persistence", 2, {"Kind": "service", "Key": "x"}, time_utc=env.clock.now, record_id=1)
    assert make_engine().evaluate(removed) == [] and c.health().events == 5


# --- win32util real (directorio temporal, sin tocar el sistema) -----------------------------------------------------------------------------------------


def test_lectura_real_sin_enlaces_y_listado(tmp_path: Path) -> None:
    from tangie.common import win32util

    f = tmp_path / "a.bin"
    f.write_bytes(b"hola mundo")
    r = win32util.read_hash_nofollow(str(f), keep_bytes=100)
    assert r.sha256 == hashlib.sha256(b"hola mundo").hexdigest().upper() and r.data == b"hola mundo"
    assert r.meta.size == 10 and r.meta.index and r.meta.change_ns
    assert win32util.sha256_file_nofollow(str(f)) == r.sha256
    for bad in (str(tmp_path / "no.bin"), str(tmp_path), "relativa.txt", "\\\\srv\\x\\a.txt"):
        with pytest.raises(OSError):
            win32util.read_hash_nofollow(bad)
    with pytest.raises(ValueError):
        win32util.read_hash_nofollow(str(f), max_bytes=3)
    api = pers.Win32FileApi()
    (tmp_path / "sub").mkdir()
    names = {e.name: e for e in api.list_dir(str(tmp_path))}
    assert names["a.bin"].size == 10 and names["sub"].is_dir
    with pytest.raises(FileNotFoundError):
        api.list_dir(str(tmp_path / "nada"))


def test_union_en_la_ruta_se_rechaza_atomicamente(tmp_path: Path) -> None:
    import _winapi

    from tangie.common import win32util

    real = tmp_path / "real"
    real.mkdir()
    (real / "x.txt").write_text("x")
    link = tmp_path / "enlace"
    _winapi.CreateJunction(str(real), str(link))
    with pytest.raises(OSError, match="reanálisis"):
        win32util.open_nofollow_nt(str(link / "x.txt"))
    with pytest.raises(DirectoryIsReparse):
        win32util.list_dir_nofollow(str(link), 10)
    with pytest.raises(DirectoryIsReparse):
        win32util.list_dir_nofollow(str(link / "x"), 10)
    entries = {e.name: e for e in pers.Win32FileApi().list_dir(str(tmp_path))}
    assert entries["enlace"].is_reparse and not entries["real"].is_reparse


def test_tope_real_del_listado(tmp_path: Path) -> None:
    from tangie.common import win32util

    for i in range(5):
        (tmp_path / f"f{i}").write_text("x")
    with pytest.raises(DirectoryTruncated) as info:
        win32util.list_dir_nofollow(str(tmp_path), 3)
    assert len(info.value.entries) == 3 and info.value.total == 5


def test_oplock_ajeno_falla_enseguida_y_la_peticion_propia_se_cancela(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Un tercero con un oplock RWH: la lectura con FILE_OPEN_REQUIRING_OPLOCK falla con OplockError sin esperar.
    Además, la petición de oplock propia se cancela con CancelIoEx y se espera su final antes de cerrar."""
    import struct as _struct

    import pywintypes
    import win32event
    import win32file

    from tangie.common import win32util

    f = tmp_path / "o.bin"
    f.write_bytes(b"contenido")
    cancels: list[int] = []
    real_cancel = win32util._cancel_io_ex()
    monkeypatch.setattr(win32util, "_cancel_io_ex", lambda: lambda h, o: (cancels.append(h), real_cancel(h, o))[1])
    r = win32util.read_hash_nofollow(str(f))
    assert r.meta.size == 9 and len(cancels) == 1  # se canceló la petición pendiente propia
    holder = win32util.open_nofollow_nt(str(f), require_oplock=True)
    overlapped = pywintypes.OVERLAPPED()
    overlapped.hEvent = win32event.CreateEvent(None, True, False, None)
    out = win32file.AllocateReadBuffer(24)
    inbuf = _struct.pack("<HHII", 1, 12, 1 | 2 | 4, 1)  # lectura | escritura | handle
    try:
        win32file.DeviceIoControl(holder, 0x00090240, inbuf, out, overlapped)
        t0 = time.monotonic()
        with pytest.raises(OplockError) as info:
            win32util.read_hash_nofollow(str(f))
        assert time.monotonic() - t0 < 2 and info.value.meta is not None and info.value.meta.size == 9
    finally:
        real_cancel(int(holder), None)
        try:
            win32file.GetOverlappedResult(holder, overlapped, True)
        except pywintypes.error:
            pass
        holder.Close()
        overlapped.hEvent.Close()
    assert win32util.read_hash_nofollow(str(f)).meta.size == 9  # liberado: vuelve a leerse
