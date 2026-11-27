"""Inventario de dispositivos de la red local (origen sintético ``arp``).

Un hilo acotado analiza cada ``network.scan_interval_seconds``:

1. Interfaces: ``GetAdaptersAddresses`` (IPv4, prefijo, puerta de enlace). Solo cuentan las
   interfaces activas con una IP privada RFC1918. Alcance: las subredes en enlace de esas
   interfaces (``auto_discover``), cada una acotada a /22; si el prefijo real es mayor se usa el
   /24 que contiene la IP del equipo y se anota en la salud. Las subredes configuradas solo se
   usan si están en enlace con alguna interfaz (``SendARP`` a una IP enrutada devolvería la MAC
   de la puerta de enlace y provocaría falsos cambios de MAC); si no, se omiten y se degrada.
2. Pasivo: tabla de vecinos (``GetIpNetTable2``): Reachable/Stale/Delay/Probe/Permanent con una
   MAC unicast válida y dentro del alcance.
3. Activo (``network.active_probe``): ``SendARP`` a cada dirección del alcance (no propia, ni de red
   ni de difusión) con un grupo de ≤ 16 trabajadores y un ritmo global de ≤
   ``probe_rate_per_second`` sondeos/s; tope de ``MAX_SCAN_ADDRESSES`` direcciones por análisis;
   interrumpible. El resultado del sondeo prevalece sobre la tabla de vecinos.
4. Nombres (``network.resolve_hostnames``): solo para dispositivos NUEVOS, con ``DnsQuery_W`` (PTR)
   en hilos desechables con un plazo duro (≤ 4 a la vez, 2 s). Nunca ``gethostbyaddr``. El nombre
   lo controla la red: se sanea, se acota a 253 y solo se muestra (nunca decide nada).
5. Diferencias contra la línea base (los dispositivos conocidos del almacenamiento + lo visto):
   arp 1 dispositivo nuevo; arp 2 cambio de MAC (``IsGateway`` "true" si es la puerta de enlace);
   arp 2 con ``Detail`` si una misma MAC responde por ≥ 8 IP en un análisis (posible suplantación);
   arp 3 dispositivo no visto en ``DEVICE_GONE_SECONDS`` (una vez). Cada análisis emite como mucho
   ``MAX_OBS_PER_SCAN`` observaciones (por prioridad; lo que no cabe se cuenta y se reintenta en el
   análisis siguiente porque no se añade a la línea base).

Límites documentados: un dispositivo conocido solo del almacenamiento cuenta como "visto" desde el
arranque del colector (el almacenamiento no guarda la última vez que se vio); los dispositivos
fuera del alcance actual (otra red) no se declaran desaparecidos.
"""

from __future__ import annotations

import ctypes
import ipaddress
import logging
import queue
import struct
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from ipaddress import IPv4Address, IPv4Network
from typing import Any, Callable, Final, Iterable, Mapping, Protocol

import win32event

from tangie.collectors.base import RecordSink
from tangie.collectors.synthetic import BoundedCaller, SyntheticCollector, WorkerBusy, utc_now
from tangie.common.config import NetworkConfig, TangieConfig
from tangie.common.winpaths import load_system_dll
from tangie.detection.fields import ARP_DEVICE_GONE, ARP_MAC_CHANGE, ARP_NEW_DEVICE
from tangie.storage.records import DeviceRecord

log = logging.getLogger("tangie.collectors.netinventory")

NAME: Final = "arp"
PROVIDER: Final = "Tangie-EDR.NetInventory"

MAX_SCAN_ADDRESSES: Final = 1024
MAX_SUBNET_PREFIX_CAP: Final = 22  # subredes mayores (prefijo menor) se reducen al /24 del equipo
MAX_DEVICES: Final = 4096
MAX_OBS_PER_SCAN: Final = 256
MAX_PROBE_WORKERS: Final = 16
MAX_PTR_WORKERS: Final = 4
PTR_TIMEOUT_SECONDS: Final = 2.0
MAX_LOOKUPS_PER_SCAN: Final = 64
DEVICE_GONE_SECONDS: Final = 24 * 3600.0
MAC_CHANGE_WINDOW_SECONDS: Final = 600.0
MAX_WINDOW_MACS: Final = 8
MANY_IPS_THRESHOLD: Final = 8
MAX_HOSTNAME: Final = 253
_PROBE_JOIN_SLACK_SECONDS: Final = 20.0
_PROBE_LATENCY_ALLOWANCE: Final = 0.25  # s por dirección: SendARP tarda en comprobar que nadie responde
_NEIGHBOUR_STATES: Final = frozenset({2, 3, 4, 5, 6})  # Probe, Delay, Stale, Reachable, Permanent
_STATE_STALE: Final = 4
MAX_MAC_CHANGES_PER_SCAN: Final = 16
_RFC1918: Final = (
    IPv4Network("10.0.0.0/8"),
    IPv4Network("172.16.0.0/12"),
    IPv4Network("192.168.0.0/16"),
)

_AF_INET: Final = 2
_ERROR_BUFFER_OVERFLOW: Final = 111
_MAX_ADAPTER_BUFFER: Final = 4 * 1024 * 1024
_IF_TYPE_LOOPBACK: Final = 24
_IF_TYPE_TUNNEL: Final = 131
_IF_OPER_UP: Final = 1
_DNS_TYPE_PTR: Final = 12
_DNS_QUERY_NO_NETBT: Final = 0x80
_DNS_QUERY_NO_MULTICAST: Final = 0x800
_DNS_FREE_RECORD_LIST: Final = 1


# --- modelos ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Interface:
    """Una dirección IPv4 de un adaptador activo."""

    index: int
    name: str
    ip: IPv4Address
    prefix: int
    gateway: IPv4Address | None = None
    mac: str | None = None


@dataclass(frozen=True)
class Neighbour:
    ip: IPv4Address
    mac: str
    state: int
    if_index: int = 0


@dataclass(frozen=True)
class ScopeNet:
    network: IPv4Network
    interface_index: int
    source_ip: IPv4Address
    reduced_from: IPv4Network | None = None


@dataclass(frozen=True)
class Scope:
    nets: tuple[ScopeNet, ...] = ()
    notes: tuple[str, ...] = ()  # informativas (p. ej. /16 reducido a /24)
    problems: tuple[str, ...] = ()  # degradan la salud (p. ej. subred configurada fuera de enlace)

    def find(self, ip: IPv4Address) -> ScopeNet | None:
        for net in self.nets:
            if ip in net.network:
                return net
        return None


def is_private(ip: IPv4Address) -> bool:
    return any(ip in net for net in _RFC1918)


def format_mac(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def normalize_mac(text: str) -> str | None:
    """MAC en minúsculas con ':' o ``None`` si no son 12 dígitos hexadecimales."""
    digits = text.strip().lower().replace(":", "").replace("-", "").replace(".", "")
    if len(digits) != 12 or any(c not in "0123456789abcdef" for c in digits):
        return None
    return ":".join(digits[i : i + 2] for i in range(0, 12, 2))


def is_unicast_mac(mac: str) -> bool:
    """MAC válida de un dispositivo: ni todo ceros, ni difusión, ni multidifusión."""
    norm = normalize_mac(mac)
    if norm is None or norm in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
        return False
    return int(norm[:2], 16) & 1 == 0


def sanitize_hostname(raw: object) -> str | None:
    """Nombre de host de una respuesta PTR (controlada por un atacante de la red): solo ASCII seguro."""
    try:
        text = raw if isinstance(raw, str) else str(raw)
    except Exception:  # noqa: BLE001 - __str__ arbitrario
        return None
    text = text[: MAX_HOSTNAME * 2].strip().rstrip(".")
    clean = "".join(c if (c.isascii() and (c.isalnum() or c in "-_.")) else "?" for c in text)
    clean = clean[:MAX_HOSTNAME]
    return clean if clean.strip("?._-") else None


def compute_scope(interfaces: Iterable[Interface], net: NetworkConfig) -> Scope:
    """Subredes que se vigilan (ver el docstring del módulo)."""
    ifaces = sorted(interfaces, key=lambda i: (i.index, int(i.ip)))
    notes: list[str] = []
    problems: list[str] = []
    nets: list[ScopeNet] = []

    def add(candidate: ScopeNet) -> None:
        for other in nets:
            if other.network.overlaps(candidate.network):
                return
        nets.append(candidate)

    usable: list[tuple[Interface, IPv4Network]] = []
    for iface in ifaces:
        if not is_private(iface.ip) or not 8 <= iface.prefix <= 30:
            continue
        usable.append((iface, ipaddress.IPv4Interface(f"{iface.ip}/{iface.prefix}").network))

    if net.subnets:
        for configured in net.subnets:
            for iface, on_link in usable:
                if configured.subnet_of(on_link):
                    add(ScopeNet(configured, iface.index, iface.ip))
                    break
            else:
                problems.append(
                    f"la subred configurada {configured} no está en enlace con ninguna interfaz activa (se omite)"
                )
    elif net.auto_discover:
        for iface, on_link in usable:
            if on_link.prefixlen < MAX_SUBNET_PREFIX_CAP:
                reduced = IPv4Network(f"{iface.ip}/24", strict=False)
                notes.append(
                    f"la subred {on_link} de '{iface.name}' es demasiado grande; se vigila solo {reduced}"
                )
                add(ScopeNet(reduced, iface.index, iface.ip, reduced_from=on_link))
            else:
                add(ScopeNet(on_link, iface.index, iface.ip))
    else:
        problems.append("sin subredes configuradas y el descubrimiento automático está desactivado")
    if not nets and not problems:
        problems.append("ninguna interfaz activa con una red privada")
    return Scope(tuple(nets), tuple(notes), tuple(problems))


def scan_targets(scope: Scope, own: frozenset[IPv4Address], cap: int = MAX_SCAN_ADDRESSES) -> tuple[list[tuple[IPv4Address, IPv4Address]], int]:
    """Direcciones a sondear como ``(destino, IP de origen)``; devuelve también cuántas se dejaron por el tope."""
    out: list[tuple[IPv4Address, IPv4Address]] = []
    skipped = 0
    for net in scope.nets:
        for host in net.network.hosts():  # excluye la dirección de red y la de difusión
            if host in own:
                continue
            if len(out) >= cap:
                skipped += 1
            else:
                out.append((host, net.source_ip))
    return out, skipped


class RatePacer:
    """Espaciado global de los sondeos: como mucho ``rate`` inicios por segundo entre todos los hilos."""

    def __init__(
        self,
        rate: float,
        monotonic: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], bool] | None = None,
    ) -> None:
        if rate <= 0:
            raise ValueError("rate debe ser positivo.")
        self._step = 1.0 / rate
        self._mono = monotonic
        self._sleep = sleep if sleep is not None else (lambda s: (time.sleep(s), False)[1])
        self._lock = threading.Lock()
        self._next = 0.0

    def acquire(self) -> bool:
        """Reserva el siguiente hueco y espera hasta él. ``False`` si la espera se interrumpió (parada)."""
        with self._lock:
            now = self._mono()
            start = max(now, self._next)
            self._next = start + self._step
        delay = start - now
        if delay > 0:
            return not self._sleep(delay)
        return True


# --- API de Windows ------------------------------------------------------------------------


class NetApi(Protocol):
    def interfaces(self) -> list[Interface]: ...

    def neighbours(self) -> list[Neighbour]: ...

    def send_arp(self, dest: IPv4Address, src: IPv4Address) -> str | None: ...

    def ptr_lookup(self, ip: IPv4Address) -> str | None: ...


class _SockAddr(ctypes.Structure):
    _fields_ = [("lpSockaddr", ctypes.c_void_p), ("iSockaddrLength", ctypes.c_int)]


class _Unicast(ctypes.Structure):
    _fields_ = [
        ("Length", ctypes.c_ulong),
        ("Flags", ctypes.c_ulong),
        ("Next", ctypes.c_void_p),
        ("Address", _SockAddr),
        ("PrefixOrigin", ctypes.c_int),
        ("SuffixOrigin", ctypes.c_int),
        ("DadState", ctypes.c_int),
        ("ValidLifetime", ctypes.c_ulong),
        ("PreferredLifetime", ctypes.c_ulong),
        ("LeaseLifetime", ctypes.c_ulong),
        ("OnLinkPrefixLength", ctypes.c_ubyte),
    ]


class _Gateway(ctypes.Structure):
    _fields_ = [
        ("Length", ctypes.c_ulong),
        ("Reserved", ctypes.c_ulong),
        ("Next", ctypes.c_void_p),
        ("Address", _SockAddr),
    ]


class _Adapter(ctypes.Structure):
    _fields_ = [
        ("Length", ctypes.c_ulong),
        ("IfIndex", ctypes.c_ulong),
        ("Next", ctypes.c_void_p),
        ("AdapterName", ctypes.c_void_p),
        ("FirstUnicast", ctypes.c_void_p),
        ("FirstAnycast", ctypes.c_void_p),
        ("FirstMulticast", ctypes.c_void_p),
        ("FirstDns", ctypes.c_void_p),
        ("DnsSuffix", ctypes.c_void_p),
        ("Description", ctypes.c_void_p),
        ("FriendlyName", ctypes.c_void_p),
        ("PhysicalAddress", ctypes.c_ubyte * 8),
        ("PhysicalAddressLength", ctypes.c_ulong),
        ("Flags", ctypes.c_ulong),
        ("Mtu", ctypes.c_ulong),
        ("IfType", ctypes.c_ulong),
        ("OperStatus", ctypes.c_int),
        ("Ipv6IfIndex", ctypes.c_ulong),
        ("ZoneIndices", ctypes.c_ulong * 16),
        ("FirstPrefix", ctypes.c_void_p),
        ("TransmitLinkSpeed", ctypes.c_uint64),
        ("ReceiveLinkSpeed", ctypes.c_uint64),
        ("FirstWins", ctypes.c_void_p),
        ("FirstGateway", ctypes.c_void_p),
    ]


class _NetRow(ctypes.Structure):
    """``MIB_IPNET_ROW2`` (88 bytes en x64)."""

    _fields_ = [
        ("Address", ctypes.c_ubyte * 28),
        ("InterfaceIndex", ctypes.c_ulong),
        ("InterfaceLuid", ctypes.c_uint64),
        ("PhysicalAddress", ctypes.c_ubyte * 32),
        ("PhysicalAddressLength", ctypes.c_ulong),
        ("State", ctypes.c_int),
        ("Flags", ctypes.c_ubyte),
        ("ReachabilityTime", ctypes.c_ulong),
    ]


class _DnsRecord(ctypes.Structure):
    """Prefijo de ``DNS_RECORDW`` hasta el primer miembro de la unión de datos (``PTR.pNameHost``)."""

    _fields_ = [
        ("pNext", ctypes.c_void_p),
        ("pName", ctypes.c_void_p),
        ("wType", ctypes.c_ushort),
        ("wDataLength", ctypes.c_ushort),
        ("Flags", ctypes.c_ulong),
        ("dwTtl", ctypes.c_ulong),
        ("dwReserved", ctypes.c_ulong),
        ("pNameHost", ctypes.c_void_p),
    ]


def _ipv4_from_sockaddr(address: _SockAddr) -> IPv4Address | None:
    if not address.lpSockaddr or address.iSockaddrLength < 8:
        return None
    raw = ctypes.string_at(address.lpSockaddr, 8)
    if struct.unpack_from("<H", raw)[0] != _AF_INET:
        return None
    return IPv4Address(raw[4:8])


class Win32NetApi:
    """Implementación real con ``iphlpapi`` y ``dnsapi`` (DLL de System32 vía ``load_system_dll``)."""

    def __init__(self) -> None:
        self._ip: Any = None
        self._dns: Any = None
        self._lock = threading.Lock()

    def _iphlp(self) -> Any:
        with self._lock:
            if self._ip is None:
                lib = load_system_dll("iphlpapi")
                lib.GetAdaptersAddresses.argtypes = [
                    ctypes.c_ulong, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)
                ]
                lib.GetAdaptersAddresses.restype = ctypes.c_ulong
                lib.GetIpNetTable2.argtypes = [ctypes.c_ushort, ctypes.POINTER(ctypes.c_void_p)]
                lib.GetIpNetTable2.restype = ctypes.c_ulong
                lib.FreeMibTable.argtypes = [ctypes.c_void_p]
                lib.FreeMibTable.restype = None
                lib.SendARP.argtypes = [
                    ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)
                ]
                lib.SendARP.restype = ctypes.c_ulong
                self._ip = lib
            return self._ip

    def _dnsapi(self) -> Any:
        with self._lock:
            if self._dns is None:
                lib = load_system_dll("dnsapi")
                lib.DnsQuery_W.argtypes = [
                    ctypes.c_wchar_p, ctypes.c_ushort, ctypes.c_ulong, ctypes.c_void_p,
                    ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p,
                ]
                lib.DnsQuery_W.restype = ctypes.c_long
                lib.DnsFree.argtypes = [ctypes.c_void_p, ctypes.c_int]
                lib.DnsFree.restype = None
                self._dns = lib
            return self._dns

    def interfaces(self) -> list[Interface]:
        lib = self._iphlp()
        flags = 0x2 | 0x4 | 0x8 | 0x80  # sin anycast, multicast ni DNS; con puertas de enlace
        size = ctypes.c_ulong(16384)
        buf = None
        for _ in range(4):
            buf = ctypes.create_string_buffer(size.value)
            rc = lib.GetAdaptersAddresses(_AF_INET, flags, None, buf, ctypes.byref(size))
            if rc == 0:
                break
            if rc != _ERROR_BUFFER_OVERFLOW or size.value > _MAX_ADAPTER_BUFFER:
                raise OSError(f"GetAdaptersAddresses falló (error {rc}).")
        else:
            raise OSError("GetAdaptersAddresses no obtuvo un búfer suficiente.")
        assert buf is not None
        base = ctypes.addressof(buf)
        end = base + size.value

        def inside(ptr: int | None, length: int) -> bool:
            return bool(ptr) and base <= int(ptr or 0) and int(ptr or 0) + length <= end

        out: list[Interface] = []
        addr = base
        for _ in range(512):
            if not inside(addr, 16):
                break
            ad = _Adapter.from_address(addr)
            if (
                ad.OperStatus == _IF_OPER_UP
                and ad.IfType not in (_IF_TYPE_LOOPBACK, _IF_TYPE_TUNNEL)
                and ad.Length >= ctypes.sizeof(_Adapter)
                and inside(addr, ctypes.sizeof(_Adapter))
            ):
                gateway: IPv4Address | None = None
                gw_ptr = ad.FirstGateway
                for _ in range(16):
                    if not inside(gw_ptr, ctypes.sizeof(_Gateway)):
                        break
                    gw = _Gateway.from_address(gw_ptr or 0)
                    gateway = _ipv4_from_sockaddr(gw.Address)
                    if gateway is not None:
                        break
                    gw_ptr = gw.Next
                name = ctypes.wstring_at(ad.FriendlyName) if inside(ad.FriendlyName, 2) else f"if{ad.IfIndex}"
                plen = min(int(ad.PhysicalAddressLength), 8)
                mac = format_mac(bytes(ad.PhysicalAddress[:plen])) if plen == 6 else None
                uni_ptr = ad.FirstUnicast
                for _ in range(64):
                    if not inside(uni_ptr, ctypes.sizeof(_Unicast)):
                        break
                    uni = _Unicast.from_address(uni_ptr or 0)
                    ip = _ipv4_from_sockaddr(uni.Address)
                    if ip is not None:
                        out.append(Interface(int(ad.IfIndex), name[:128], ip, int(uni.OnLinkPrefixLength), gateway, mac))
                    uni_ptr = uni.Next
            if not ad.Next:
                break
            addr = int(ad.Next)
        return out

    def neighbours(self) -> list[Neighbour]:
        lib = self._iphlp()
        table = ctypes.c_void_p()
        rc = lib.GetIpNetTable2(_AF_INET, ctypes.byref(table))
        if rc != 0 or not table.value:
            raise OSError(f"GetIpNetTable2 falló (error {rc}).")
        out: list[Neighbour] = []
        try:
            count = min(int(ctypes.c_ulong.from_address(table.value).value), 65536)
            row_size = ctypes.sizeof(_NetRow)
            for i in range(count):
                row = _NetRow.from_address(table.value + 8 + i * row_size)
                if row.State not in _NEIGHBOUR_STATES or row.PhysicalAddressLength != 6:
                    continue
                if row.Address[0] | (row.Address[1] << 8) != _AF_INET:
                    continue
                ip = IPv4Address(bytes(row.Address[4:8]))
                out.append(Neighbour(ip, format_mac(bytes(row.PhysicalAddress[:6])), int(row.State), int(row.InterfaceIndex)))
        finally:
            lib.FreeMibTable(table)
        return out

    def send_arp(self, dest: IPv4Address, src: IPv4Address) -> str | None:
        lib = self._iphlp()
        mac = (ctypes.c_ubyte * 8)()
        length = ctypes.c_ulong(6)
        rc = lib.SendARP(
            int.from_bytes(dest.packed, "little"), int.from_bytes(src.packed, "little"), mac, ctypes.byref(length)
        )
        if rc != 0 or length.value != 6:
            return None
        return format_mac(bytes(mac[:6]))

    def ptr_lookup(self, ip: IPv4Address) -> str | None:
        lib = self._dnsapi()
        name = ".".join(reversed(str(ip).split("."))) + ".in-addr.arpa"
        result = ctypes.c_void_p()
        status = lib.DnsQuery_W(name, _DNS_TYPE_PTR, _DNS_QUERY_NO_MULTICAST | _DNS_QUERY_NO_NETBT, None, ctypes.byref(result), None)
        if status != 0 or not result.value:
            return None
        try:
            ptr = result.value
            for _ in range(16):
                rec = _DnsRecord.from_address(ptr)
                if rec.wType == _DNS_TYPE_PTR and rec.pNameHost:
                    return ctypes.wstring_at(rec.pNameHost)
                if not rec.pNext:
                    break
                ptr = rec.pNext
            return None
        finally:
            lib.DnsFree(result, _DNS_FREE_RECORD_LIST)


# --- el colector ---------------------------------------------------------------------------


@dataclass
class _Device:
    ip: str
    mac: str
    hostname: str | None
    last_seen: float
    gone_reported: bool = False
    window_start: float | None = None  # inicio de la ventana de limitación de cambios de MAC
    window_macs: set[str] = field(default_factory=set)
    reported_mac: str = ""  # última MAC notificada (o de la línea base)
    burst: bool = False  # hubo cambios suprimidos en la ventana actual


def is_random_mac(mac: str) -> bool:
    """MAC administrada localmente (bit 0x02 del primer octeto): típica de las MAC aleatorias de los móviles."""
    norm = normalize_mac(mac)
    return norm is not None and bool(int(norm[:2], 16) & 0x02)


@dataclass
class _Plan:
    priority: int
    kind: str  # "chg" | "many" | "new" | "gone"
    ip: str
    mac: str
    previous: str = ""
    detail: str = ""
    ips: tuple[str, ...] = ()


class NetInventoryCollector(SyntheticCollector):
    """Colector del origen ``arp`` (ver el docstring del módulo)."""

    name = NAME
    SOURCE = "arp"
    PROVIDER = PROVIDER

    def __init__(
        self,
        config: TangieConfig,
        sink: RecordSink,
        *,
        known_devices: Mapping[str, tuple[str, str | None]] | None = None,
        learned: bool = False,
        api: NetApi | None = None,
        clock: Callable[[], datetime] = utc_now,
        monotonic: Callable[[], float] = time.monotonic,
        win: Any = win32event,
        interval_seconds: float | None = None,
        device_gone_seconds: float = DEVICE_GONE_SECONDS,
        resolver: BoundedCaller | None = None,
    ) -> None:
        net = config.network
        super().__init__(
            sink,
            interval_seconds=float(net.scan_interval_seconds if interval_seconds is None else interval_seconds),
            logger=log,
            clock=clock,
            monotonic=monotonic,
            win=win,
            enabled=net.enabled and config.collectors.arp,
            disabled_reason="inventario de red desactivado en la configuración",
        )
        self._net = net
        self._api: NetApi = api if api is not None else Win32NetApi()
        self._gone_seconds = device_gone_seconds
        self._resolver = resolver if resolver is not None else BoundedCaller(max_abandoned=8, name="tangie-ptr")
        self._devices: dict[str, _Device] = {}
        self._many_emitted: dict[str, frozenset[str]] = {}  # MAC -> IP ya notificadas (solo se repite si crece)
        self._start_mono = monotonic()
        # ``learned``: el servicio recuerda (service_state) que la línea base ya se aprendió, aunque no
        # haya dispositivos guardados (red sin vecinos en el primer análisis).
        self._learning = not known_devices and not learned
        self.stale_dropped = 0
        self.mac_changes_capped = 0
        self.final_states = 0
        # contadores
        self.scans = 0
        self.probes_sent = 0
        self.probe_errors = 0
        self.probes_abandoned = 0
        self.lookups = 0
        self.lookups_abandoned = 0
        self.overflow_dropped = 0
        self.device_cap_hits = 0
        self.mac_changes_suppressed = 0
        self.targets_capped = 0
        self.known_skipped = 0
        self.last_scope: Scope = Scope()
        self.last_devices_seen = 0
        for ip, value in (known_devices or {}).items():
            self._seed(ip, value)
        if self._learning:
            self._set_note("learning", "aprendiendo el inventario de la red (sin alertas en el primer análisis)")

    # --- línea base --------------------------------------------------------------------

    def _seed(self, ip: str, value: tuple[str, str | None]) -> None:
        try:
            addr = IPv4Address(ip)
            mac = normalize_mac(value[0])
        except (ValueError, TypeError, IndexError):
            self.known_skipped += 1
            return
        if mac is None or len(self._devices) >= MAX_DEVICES:
            self.known_skipped += 1
            return
        host = sanitize_hostname(value[1]) if value[1] else None
        self._devices[str(addr)] = _Device(str(addr), mac, host, self._start_mono, reported_mac=mac)

    def stats(self) -> dict[str, Any]:
        out = super().stats()
        out.update(
            scans=self.scans,
            interfaces=len({n.interface_index for n in self.last_scope.nets}),
            subnets=len(self.last_scope.nets),
            devices=len(self._devices),
            devices_seen=self.last_devices_seen,
            probes_sent=self.probes_sent,
            probe_errors=self.probe_errors,
            probes_abandoned=self.probes_abandoned,
            lookups=self.lookups,
            lookups_abandoned=self.lookups_abandoned,
            overflow_dropped=self.overflow_dropped,
            device_cap_hits=self.device_cap_hits,
            mac_changes_suppressed=self.mac_changes_suppressed,
            targets_capped=self.targets_capped,
            known_skipped=self.known_skipped,
            stale_dropped=self.stale_dropped,
            mac_changes_capped=self.mac_changes_capped,
            final_states=self.final_states,
            learning=self._learning,
        )
        return out

    # --- ciclo ---------------------------------------------------------------------------

    def _cycle(self) -> None:
        self.scan_once()

    def scan_once(self) -> None:
        """Un análisis completo: interfaces, vecinos, sondeo, nombres, diferencias y registros."""
        self.scans += 1
        mono = self._mono()
        try:
            interfaces = self._api.interfaces()
        except Exception:  # noqa: BLE001 - el análisis se reintenta en el ciclo siguiente
            self._wlog.warning("No se pudieron enumerar las interfaces de red.", exc_info=True)
            self._set_reason("interfaces", "no se pudieron enumerar las interfaces de red")
            return
        self._clear_reason("interfaces")
        scope = compute_scope(interfaces, self._net)
        self.last_scope = scope
        self._apply_scope(scope)
        if not scope.nets:
            return
        own = frozenset(i.ip for i in interfaces)
        gateways = frozenset(str(i.gateway) for i in interfaces if i.gateway is not None)
        observed, stale = self._passive(scope, own)
        if self._net.active_probe and not self._stopping():
            found, silent = self._probe(scope, own)
            # SEC-13: una entrada Stale de la caché cuya IP se sondeó sin respuesta no es un dispositivo visto
            for ip in stale & silent:
                if ip not in found and observed.pop(ip, None) is not None:
                    self.stale_dropped += 1
            observed.update(found)
        self.last_devices_seen = len(observed)
        self._diff(observed, scope, gateways, mono)
        self._submit_devices(observed)

    def _apply_scope(self, scope: Scope) -> None:
        if scope.problems:
            self._set_reason("scope", "; ".join(scope.problems))
        else:
            self._clear_reason("scope")
        if scope.notes:
            self._set_note("scope", "; ".join(scope.notes))
        else:
            self._clear_note("scope")

    def _passive(self, scope: Scope, own: frozenset[IPv4Address]) -> tuple[dict[str, str], set[str]]:
        try:
            table = self._api.neighbours()
        except Exception:  # noqa: BLE001
            self._wlog.warning("No se pudo leer la tabla de vecinos.", exc_info=True)
            self._set_reason("neighbours", "no se pudo leer la tabla de vecinos")
            return {}, set()
        self._clear_reason("neighbours")
        out: dict[str, str] = {}
        stale: set[str] = set()
        for row in table:
            if row.state not in _NEIGHBOUR_STATES or row.ip in own:
                continue
            net = scope.find(row.ip)
            if net is None or row.ip == net.network.network_address or row.ip == net.network.broadcast_address:
                continue
            mac = normalize_mac(row.mac)
            if mac is None or not is_unicast_mac(mac):
                continue
            out[str(row.ip)] = mac
            if row.state == _STATE_STALE:
                stale.add(str(row.ip))
        return out, stale

    # --- sondeo activo -------------------------------------------------------------------

    def _probe(self, scope: Scope, own: frozenset[IPv4Address]) -> tuple[dict[str, str], set[str]]:
        """``(respuestas, IP sondeadas sin respuesta)``."""
        targets, skipped = scan_targets(scope, own)
        if skipped:
            self.targets_capped += skipped
            self._set_note("targets", f"el análisis se limitó a {MAX_SCAN_ADDRESSES} direcciones")
        else:
            self._clear_note("targets")
        if not targets:
            return {}, set()
        abort = threading.Event()  # SEC-14: pasado el plazo, los trabajadores dejan de sacar trabajo
        pacer = RatePacer(
            float(self._net.probe_rate_per_second), self._mono, lambda s: self._sleep(s) or abort.is_set()
        )
        work: queue.SimpleQueue[tuple[IPv4Address, IPv4Address]] = queue.SimpleQueue()
        for item in targets:
            work.put(item)
        found: dict[str, str] = {}
        silent: set[str] = set()
        lock = threading.Lock()

        def worker() -> None:
            while not self._stopping() and not abort.is_set():
                try:
                    dest, src = work.get_nowait()
                except queue.Empty:
                    return
                if not pacer.acquire() or abort.is_set():
                    return
                try:
                    mac = self._api.send_arp(dest, src)
                except Exception:  # noqa: BLE001 - un sondeo fallido no detiene el análisis
                    with lock:
                        self.probe_errors += 1
                    continue
                with lock:
                    self.probes_sent += 1
                    norm = normalize_mac(mac) if mac is not None else None
                    if norm is not None and is_unicast_mac(norm):
                        found[str(dest)] = norm
                    else:
                        silent.add(str(dest))

        threads = [
            threading.Thread(target=worker, name=f"tangie-arp-probe-{n}", daemon=True)
            for n in range(min(MAX_PROBE_WORKERS, len(targets)))
        ]
        for t in threads:
            t.start()
        deadline = (
            time.monotonic()
            + len(targets) * (1.0 / float(self._net.probe_rate_per_second) + _PROBE_LATENCY_ALLOWANCE)
            + _PROBE_JOIN_SLACK_SECONDS
        )
        for t in threads:
            t.join(max(0.0, deadline - time.monotonic()))
        abort.set()
        alive = sum(1 for t in threads if t.is_alive())
        if alive and not self._stopping():
            self.probes_abandoned += alive
            self._set_reason("probe", f"{alive} sondeos ARP no terminaron a tiempo (se abandonan)", "workers_saturated")
        elif not alive:
            self._clear_reason("probe")
        with lock:
            return dict(found), set(silent)

    # --- nombres -----------------------------------------------------------------------------

    def _resolve(self, ips: list[str]) -> dict[str, str]:
        if not self._net.resolve_hostnames or not ips:
            return {}
        pending = ips[:MAX_LOOKUPS_PER_SCAN]
        results = self._resolver.map(
            lambda ip: self._api.ptr_lookup(IPv4Address(ip)),
            pending,
            timeout=PTR_TIMEOUT_SECONDS,
            concurrency=MAX_PTR_WORKERS,
            stop=self._stopping,
        )
        names: dict[str, str] = {}
        busy = False
        for ip, value, error in results:
            if error is None:
                self.lookups += 1
                host = sanitize_hostname(value) if value else None
                if host:
                    names[ip] = host
            elif isinstance(error, WorkerBusy):
                busy = True
            elif isinstance(error, TimeoutError):
                self.lookups_abandoned += 1
            else:
                self.lookups += 1  # el servidor DNS no respondió con un nombre
        if busy:
            self._set_reason(
                "lookups", "consultas de nombres suspendidas: demasiadas siguen bloqueadas", "workers_saturated"
            )
        else:
            self._clear_reason("lookups")
        return names

    # --- diferencias ---------------------------------------------------------------------

    def _change_allowed(self, dev: _Device, mac: str, mono: float) -> bool:
        if dev.window_start is None or mono - dev.window_start >= MAC_CHANGE_WINDOW_SECONDS:
            return True
        return mac not in dev.window_macs and len(dev.window_macs) < MAX_WINDOW_MACS

    def _plan(self, observed: dict[str, str], scope: Scope, gateways: frozenset[str], mono: float) -> list[_Plan]:
        plan: list[_Plan] = []
        changes: list[_Plan] = []
        for ip in sorted(observed, key=lambda s: int(IPv4Address(s))):
            mac = observed[ip]
            dev = self._devices.get(ip)
            if dev is None:
                plan.append(_Plan(3, "new", ip, mac))
                continue
            dev.last_seen = mono
            dev.gone_reported = False
            window_open = dev.window_start is not None and mono - dev.window_start < MAC_CHANGE_WINDOW_SECONDS
            if dev.mac == mac:
                # SEC-07: cerrada la ventana de una ráfaga suprimida, se informa el estado final si difiere
                if dev.burst and not window_open:
                    dev.burst = False
                    if mac != dev.reported_mac:
                        changes.append(_Plan(1, "final", ip, mac, previous=dev.reported_mac))
                continue
            if ip in gateways or self._change_allowed(dev, mac, mono):  # la puerta de enlace nunca se limita
                changes.append(_Plan(0 if ip in gateways else 1, "chg", ip, mac, previous=dev.mac))
            else:
                dev.mac = mac  # la línea base sigue a la realidad; la ráfaga ya se notificó
                dev.burst = True
                self.mac_changes_suppressed += 1
        # SEC-08: como mucho 16 cambios de MAC por análisis (la puerta de enlace primero) y un resumen
        changes.sort(key=lambda p: (p.priority, int(IPv4Address(p.ip))))
        excess = changes[MAX_MAC_CHANGES_PER_SCAN:]
        plan.extend(changes[:MAX_MAC_CHANGES_PER_SCAN])
        if excess:
            for item in excess:
                dev = self._devices[item.ip]
                dev.mac = dev.reported_mac = item.mac
                dev.burst = False
            self.mac_changes_capped += len(excess)
            first = excess[0]
            plan.append(_Plan(
                1, "summary", first.ip, first.mac,
                detail=f"{len(excess)} IP cambiaron de MAC (no detalladas por límite): "
                + ", ".join(p.ip for p in excess[:8]) + (", ..." if len(excess) > 8 else ""),
            ))  # fmt: skip
        # una MAC que responde por muchas IP (posible suplantación ARP)
        by_mac: dict[str, list[str]] = {}
        for ip, mac in observed.items():
            by_mac.setdefault(mac, []).append(ip)
        gateway_macs = {observed[g] for g in gateways if g in observed}
        for mac, ips in sorted(by_mac.items()):
            if len(ips) < MANY_IPS_THRESHOLD:
                continue
            last = self._many_emitted.get(mac)
            if last is not None and set(ips) <= last:
                continue  # solo se repite si el conjunto de IP crece
            ordered = tuple(sorted(ips, key=lambda s: int(IPv4Address(s))))
            shown = ", ".join(ordered[:8]) + (", ..." if len(ordered) > 8 else "")
            detail = (
                f"la MAC {mac} responde por {len(ordered)} direcciones IP en un análisis "
                f"(posible suplantación ARP): {shown}"
            )
            if mac in gateway_macs:
                detail += "; es la MAC de la puerta de enlace (también puede ser ARP proxy del router)"
            plan.append(_Plan(2, "many", ordered[0], mac, detail=detail, ips=ordered))
        # dispositivos que dejaron de verse (solo dentro del alcance actual)
        for dev in self._devices.values():
            if dev.gone_reported or dev.ip in observed:
                continue
            try:
                inside = scope.find(IPv4Address(dev.ip)) is not None
            except ValueError:
                continue
            if inside and mono - dev.last_seen >= self._gone_seconds:
                plan.append(_Plan(4, "gone", dev.ip, dev.mac))
        plan.sort(key=lambda p: (p.priority, int(IPv4Address(p.ip))))
        return plan

    def _learn(self, observed: dict[str, str], mono: float) -> None:
        """SEC-15: sin dispositivos conocidos, el primer análisis es la línea base (sin observaciones)."""
        for ip in sorted(observed, key=lambda s: int(IPv4Address(s))):
            if len(self._devices) >= MAX_DEVICES:
                self.device_cap_hits += 1
                break
            mac = observed[ip]
            self._devices.setdefault(ip, _Device(ip, mac, None, mono, reported_mac=mac))
        self._learning = False
        self._clear_note("learning")

    def _diff(self, observed: dict[str, str], scope: Scope, gateways: frozenset[str], mono: float) -> None:
        if self._learning:
            self._learn(observed, mono)
            return
        plan = self._plan(observed, scope, gateways, mono)
        selected = plan[:MAX_OBS_PER_SCAN]
        dropped = len(plan) - len(selected)
        if dropped:
            self.overflow_dropped += dropped
            self._set_note("overflow", f"{dropped} cambios de la red no cupieron en un análisis (se reintentan)")
        else:
            self._clear_note("overflow")
        names = self._resolve([p.ip for p in selected if p.kind == "new"])
        for item in selected:
            if item.kind == "new":
                self._commit_new(item, names.get(item.ip), mono, gateways)
            elif item.kind == "chg":
                self._commit_change(item, mono, gateways)
            elif item.kind == "final":
                dev = self._devices[item.ip]
                dev.reported_mac = item.mac
                self.final_states += 1
                self._emit(ARP_MAC_CHANGE, self._change_fields(item, gateways, "estado final tras ráfaga suprimida"))
            elif item.kind == "summary":
                self._emit(ARP_MAC_CHANGE, {
                    "Ip": item.ip, "Mac": item.mac, "IsGateway": "false", "Detail": item.detail,
                    "MacRandom": "true" if is_random_mac(item.mac) else "false",
                })  # fmt: skip
            elif item.kind == "many":
                self._many_emitted[item.mac] = frozenset(item.ips) | self._many_emitted.get(item.mac, frozenset())
                self._emit(
                    ARP_MAC_CHANGE,
                    {
                        "Ip": item.ip, "Mac": item.mac, "IsGateway": "false", "Detail": item.detail,
                        "MacRandom": "true" if is_random_mac(item.mac) else "false",
                    },
                )  # fmt: skip
            elif item.kind == "gone":
                dev = self._devices[item.ip]
                dev.gone_reported = True
                self._emit(
                    ARP_DEVICE_GONE,
                    {"Ip": dev.ip, "Mac": dev.mac, "Hostname": dev.hostname or "", "IsGateway": "true" if dev.ip in gateways else "false"},
                )
        if len(self._many_emitted) > 1024:  # acotado: se olvida lo que ya no se observa
            current = set(observed.values())
            self._many_emitted = {m: s for m, s in self._many_emitted.items() if m in current}

    def _commit_new(self, item: _Plan, hostname: str | None, mono: float, gateways: frozenset[str]) -> None:
        if len(self._devices) >= MAX_DEVICES:
            self.device_cap_hits += 1
            self._set_note("device_cap", f"inventario lleno ({MAX_DEVICES} dispositivos): no se registran más")
            return
        self._devices[item.ip] = _Device(item.ip, item.mac, hostname, mono, reported_mac=item.mac)
        self._emit(
            ARP_NEW_DEVICE,
            {
                "Ip": item.ip,
                "Mac": item.mac,
                "Hostname": hostname or "",
                "IsGateway": "true" if item.ip in gateways else "false",
                "MacRandom": "true" if is_random_mac(item.mac) else "false",
            },
        )

    def _change_fields(self, item: _Plan, gateways: frozenset[str], detail: str = "") -> dict[str, str]:
        dev = self._devices[item.ip]
        return {
            "Ip": item.ip,
            "Mac": item.mac,
            "PreviousMac": item.previous,
            "Hostname": dev.hostname or "",
            "IsGateway": "true" if item.ip in gateways else "false",
            "MacRandom": "true" if is_random_mac(item.mac) else "false",
            "PreviousMacRandom": "true" if is_random_mac(item.previous) else "false",
            "Detail": detail,
        }

    def _commit_change(self, item: _Plan, mono: float, gateways: frozenset[str]) -> None:
        dev = self._devices[item.ip]
        if dev.window_start is None or mono - dev.window_start >= MAC_CHANGE_WINDOW_SECONDS:
            dev.window_start = mono
            dev.window_macs = set()
            dev.burst = False
        dev.window_macs.add(item.mac)
        dev.mac = dev.reported_mac = item.mac
        self._emit(ARP_MAC_CHANGE, self._change_fields(item, gateways))

    # --- registros de dispositivos -----------------------------------------------------------------

    def _submit_devices(self, observed: dict[str, str]) -> None:
        seen = self._clock()
        records: list[DeviceRecord] = []
        for ip in sorted(observed, key=lambda s: int(IPv4Address(s))):
            dev = self._devices.get(ip)
            if dev is None:  # no se aceptó en la línea base (desbordamiento): se reintenta
                continue
            try:
                records.append(DeviceRecord(dev.ip, dev.mac, dev.hostname, seen))
            except ValueError:
                self.records_invalid += 1
        self._submit_records(records)


__all__ = [
    "DEVICE_GONE_SECONDS",
    "Interface",
    "NetInventoryCollector",
    "Neighbour",
    "RatePacer",
    "Scope",
    "ScopeNet",
    "Win32NetApi",
    "compute_scope",
    "sanitize_hostname",
]
